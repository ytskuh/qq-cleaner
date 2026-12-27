"""Command-line interface for qq-cleaner."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import sys
import time
from collections import Counter
from pathlib import Path

from . import batches, config, key_extract, media, nt_db, sqlcipher


def fmt_size(n: int | float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} TiB"


def _real_user_home(explicit_user: str | None = None) -> tuple[Path, int | None, int | None]:
    """Resolve the QQ owner's home, uid, gid (works under sudo AND root shells)."""
    if explicit_user:
        pw = pwd.getpwnam(explicit_user)
        return Path(pw.pw_dir), pw.pw_uid, pw.pw_gid

    if os.geteuid() == 0:
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user and sudo_user != "root":
            pw = pwd.getpwnam(sudo_user)
            return Path(pw.pw_dir), pw.pw_uid, pw.pw_gid

        # If running in a plain root shell (e.g. `su`), check if /root has QQ data;
        # otherwise auto-detect the non-root user in /home who owns QQ data.
        root_home = Path.home()
        if (root_home / ".var/app/com.qq.QQ/config/QQ").is_dir() or (root_home / ".config/QQ").is_dir():
            return root_home, None, None

        candidates: list[pwd.struct_passwd] = []
        for pw in pwd.getpwall():
            if pw.pw_uid < 1000 or pw.pw_dir in ("/", "/nonexistent"):
                continue
            h = Path(pw.pw_dir)
            if (h / ".var/app/com.qq.QQ/config/QQ").is_dir() or (h / ".config/QQ").is_dir():
                candidates.append(pw)
        if len(candidates) == 1:
            pw = candidates[0]
            return Path(pw.pw_dir), pw.pw_uid, pw.pw_gid
        if len(candidates) > 1:
            names = ", ".join(c.pw_name for c in candidates)
            raise ValueError(f"检测到多个用户的 QQ 数据目录，请用 --user 指定用户名: {names}")

    return Path.home(), None, None


def _confirm(word: str) -> None:
    if not sys.stdin.isatty():
        raise ValueError("写操作需要在交互终端中确认")
    ans = input(f"输入 {word} 确认，其他输入取消 > ").strip()
    if ans != word:
        raise ValueError("已取消操作")


def _parse_groups(raw_groups: list[str]) -> set[str]:
    result: set[str] = set()
    for item in raw_groups:
        for part in item.split(","):
            g = part.strip()
            if not g:
                continue
            if not nt_db.GROUP_RE.fullmatch(g):
                raise ValueError(f"无效的群号（必须为纯数字）: {g}")
            result.add(g)
    if not result:
        raise ValueError("请至少指定一个数字群号")
    return result


def _resolve_cipher_config(
    db_path: Path,
    home: Path,
    account: str,
    cli_key: str | None,
) -> tuple[sqlcipher.CipherConfig, str | None]:
    """Return (CipherConfig, optional_passphrase) using --key, QQ_DB_KEY, or saved key."""
    key_str = cli_key or os.environ.get("QQ_DB_KEY")
    if key_str:
        cfg = sqlcipher.probe_passphrase(db_path, key_str)
        if cfg is None:
            raise ValueError("提供的密钥无法解密 nt_msg.db（HMAC/SQLite 头校验失败）")
        return cfg, key_str if len(key_str) != 64 else None

    saved = key_extract.load_key(home, account)
    if saved is None:
        raise ValueError(
            "尚未保存数据库密钥。请先运行:\n"
            "  sudo ./qq-cleaner extract-key\n"
            "或手动提供密钥: ./qq-cleaner set-key <你的16位密钥>"
        )
    if saved.passphrase:
        cfg = sqlcipher.probe_passphrase(db_path, saved.passphrase)
        if cfg is not None:
            return cfg, saved.passphrase
    raw_key = bytes.fromhex(saved.raw_key_hex)
    hmac_key = bytes.fromhex(saved.hmac_key_hex) if saved.hmac_key_hex else None
    cfg = sqlcipher.probe_raw_key(db_path, raw_key, hmac_key)
    if cfg is None:
        raise ValueError("已保存的密钥无法解密当前 nt_msg.db，请重新运行 sudo ./qq-cleaner extract-key")
    return cfg, saved.passphrase


def _ensure_decrypted_db(
    acc_dir: Path,
    home: Path,
    cli_key: str | None = None,
    refresh: bool = False,
    verify_hmac: bool = True,
) -> tuple[Path, Path | None]:
    """Decrypt nt_msg.db (and optionally group_info.db) into cache if needed."""
    account = acc_dir.name
    src_msg = acc_dir / "nt_db/nt_msg.db"
    if not src_msg.is_file():
        raise ValueError(f"未找到消息数据库: {src_msg}")

    wal = Path(str(src_msg) + "-wal")
    if wal.is_file() and wal.stat().st_size > 0:
        print(
            f"提示: 检测到 {wal.name} ({fmt_size(wal.stat().st_size)}) 未合并，近期少量消息可能尚未写入主库。"
            "如需最完整记录，可先退出 QQ 再 --refresh。",
            file=sys.stderr,
        )

    cache_dir = home / ".cache/qq-cleaner" / account
    plain_msg = cache_dir / "nt_msg_plain.db"
    meta_path = cache_dir / "meta.json"
    st = src_msg.stat()
    src_sig = {"size": st.st_size, "mtime_ns": st.st_mtime_ns}

    need_decrypt = refresh or not plain_msg.is_file()
    if not need_decrypt and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta.get("nt_msg") != src_sig:
                need_decrypt = True
        except (OSError, ValueError):
            need_decrypt = True
    elif not meta_path.is_file():
        need_decrypt = True

    passphrase: str | None = None
    if need_decrypt:
        cfg, passphrase = _resolve_cipher_config(src_msg, home, account, cli_key)
        print(
            f"正在解密 {src_msg.name} ({fmt_size(st.st_size)}, "
            f"{cfg.kdf_alg.upper()}/{cfg.hmac_alg.upper()}, iter={cfg.kdf_iter})...",
            flush=True,
        )
        t0 = time.monotonic()
        last_pct = -1

        def on_progress(done: int, total: int) -> None:
            nonlocal last_pct
            pct = (done * 100) // max(total, 1)
            if pct >= last_pct + 10 or done == total:
                last_pct = pct
                print(f"\r  解密进度: {pct:3d}% ({done}/{total} 页)", end="", flush=True)

        pages = sqlcipher.decrypt_database(
            src_msg, plain_msg, cfg, verify_hmac=verify_hmac, progress=on_progress
        )
        elapsed = time.monotonic() - t0
        print(f"\n  解密完成: {pages} 页，耗时 {elapsed:.1f}s -> {plain_msg}")
        cache_dir.mkdir(parents=True, exist_ok=True)
        meta_path.write_text(json.dumps({"nt_msg": src_sig}), encoding="utf-8")

    # Best-effort decrypt group_info.db for group names (requires passphrase)
    plain_group = cache_dir / "group_info_plain.db"
    src_group = acc_dir / "nt_db/group_info.db"
    if src_group.is_file() and (refresh or not plain_group.is_file()):
        if passphrase is None:
            saved = key_extract.load_key(home, account)
            passphrase = cli_key or os.environ.get("QQ_DB_KEY") or (saved.passphrase if saved else None)
        if passphrase:
            try:
                gcfg = sqlcipher.probe_passphrase(src_group, passphrase)
                if gcfg is not None:
                    sqlcipher.decrypt_database(src_group, plain_group, gcfg, verify_hmac=verify_hmac)
            except Exception:
                pass

    return plain_msg, plain_group if plain_group.is_file() else None


def cmd_inventory(args: argparse.Namespace, home: Path) -> None:
    acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    nt_data = acc_dir / "nt_data"
    print(f"账号目录: {acc_dir}")
    _, totals = media.scan_media(nt_data)
    grand = 0
    for kind, label in media.TYPES.items():
        ori = totals[kind, "Ori"]
        thumb = totals[kind, "Thumb"]
        grand += ori + thumb
        print(f"  {label:<8} 原件 {fmt_size(ori):>10}   缩略图 {fmt_size(thumb):>10}")
    db_file = acc_dir / "nt_db/nt_msg.db"
    if db_file.is_file():
        print(f"  消息库   nt_msg.db {fmt_size(db_file.stat().st_size):>10}")
    print(f"可管理媒体总计: {fmt_size(grand)}")


def cmd_extract_key(args: argparse.Namespace, home: Path, uid: int | None, gid: int | None) -> None:
    acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    db_path = acc_dir / "nt_db/nt_msg.db"
    if not db_path.is_file():
        raise ValueError(f"未找到数据库: {db_path}")

    pids = [args.pid] if args.pid else key_extract.find_qq_pids_holding_db(db_path)
    if not pids:
        raise ValueError(
            "未找到打开了 nt_msg.db 的 QQ 进程。请确保 QQ 已启动并登录，然后再运行:\n"
            "  sudo ./qq-cleaner extract-key"
        )

    print(f"找到持有 nt_msg.db 的 QQ 进程 PID: {pids}")
    extracted = None
    for pid in pids:
        print(f"正在只读扫描进程 {pid} 内存...", flush=True)
        extracted = key_extract.extract_key_from_pid(pid, db_path)
        if extracted is not None:
            break

    if extracted is None:
        raise ValueError("未能从 QQ 进程内存中提取到已校验的数据库密钥。请确认 QQ 已完全登录。")

    saved_path = key_extract.save_key(home, acc_dir.name, extracted, uid=uid, gid=gid)
    print(f"密钥提取并校验成功！（来源: {extracted.source}）")
    print(f"  加密参数: {extracted.kdf_alg.upper()} / {extracted.hmac_alg.upper()} / iter={extracted.kdf_iter}")
    if extracted.passphrase:
        masked = extracted.passphrase[:2] + "*" * (len(extracted.passphrase) - 4) + extracted.passphrase[-2:]
        print(f"  16位口令: {masked}（可解密该账号下所有数据库）")
    else:
        print("  已获取 32 字节原始 AES 密钥（可解密 nt_msg.db）")
    print(f"已安全保存到: {saved_path} (权限 0600)")


def cmd_set_key(args: argparse.Namespace, home: Path, uid: int | None, gid: int | None) -> None:
    acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    db_path = acc_dir / "nt_db/nt_msg.db"
    cfg = sqlcipher.probe_passphrase(db_path, args.key)
    if cfg is None:
        raise ValueError("密钥校验失败：无法解密 nt_msg.db 第 1 页")
    is_raw_hex = len(args.key.strip().removeprefix("x'").removeprefix("X'").removesuffix("'")) == 64
    extracted = key_extract.ExtractedKey(
        passphrase=None if is_raw_hex else args.key,
        raw_key_hex=cfg.enc_key.hex(),
        hmac_key_hex=cfg.hmac_key.hex(),
        kdf_alg=cfg.kdf_alg,
        hmac_alg=cfg.hmac_alg,
        kdf_iter=cfg.kdf_iter,
        source="manual",
    )
    saved_path = key_extract.save_key(home, acc_dir.name, extracted, uid=uid, gid=gid)
    print(f"密钥校验通过，已保存到 {saved_path} (权限 0600)")


def cmd_decrypt(args: argparse.Namespace, home: Path) -> None:
    acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    plain_msg, plain_group = _ensure_decrypted_db(
        acc_dir, home, cli_key=args.key, refresh=args.refresh, verify_hmac=not args.no_hmac
    )
    print(f"明文消息库就绪: {plain_msg}")
    if plain_group:
        print(f"明文群信息库就绪: {plain_group}")


def _cached_group_names(home: Path, args: argparse.Namespace) -> dict[str, str]:
    """Best-effort read group names from an existing decrypted cache without triggering decryption."""
    try:
        acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    except ValueError:
        return {}
    cache_dir = home / ".cache/qq-cleaner" / acc_dir.name
    plain_msg = cache_dir / "nt_msg_plain.db"
    if not plain_msg.is_file():
        return {}
    import sqlite3
    from contextlib import closing

    names: dict[str, str] = {}
    uri = plain_msg.resolve().as_uri() + "?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
            if "recent_contact_v3_table" in tables:
                cols = {c[1] for c in db.execute('PRAGMA table_info("recent_contact_v3_table")')}
                if {"40010", "40021", "40094"} <= cols:
                    q = (
                        'SELECT "40021", "40094", "40096" FROM "recent_contact_v3_table" WHERE "40010" = 2'
                        if "40096" in cols
                        else 'SELECT "40021", "40094", "" FROM "recent_contact_v3_table" WHERE "40010" = 2'
                    )
                    for peer, name, remark in db.execute(q):
                        g = str(peer).strip() if peer is not None else ""
                        if not nt_db.GROUP_RE.fullmatch(g):
                            continue
                        n = str(name).strip() if name else ""
                        r = str(remark).strip() if remark else ""
                        if r and n and r != n:
                            names[g] = f"{r} ({n})"
                        elif r or n:
                            names[g] = r or n
    except sqlite3.DatabaseError:
        pass
    return names


def cmd_config(args: argparse.Namespace, home: Path) -> None:
    cfg = config.load_config(home, args.config)
    action = args.config_action or "show"

    if action == "init":
        if cfg.exists and not args.force:
            print(f"配置文件已存在: {cfg.path}（如需覆盖请追加 --force）")
            return
        config.write_config(cfg.path, [], default_days=90, default_mode="all")
        print(f"已创建配置文件: {cfg.path}")
        print("你可以直接编辑该文件，或使用 `./qq-cleaner config protect <群号>` 添加白名单群聊。")
        return

    if action == "show":
        names = _cached_group_names(home, args)
        status = "已加载" if cfg.exists else "尚未创建（使用默认值）"
        print(f"配置文件: {cfg.path} ({status})")
        print(f"默认保留天数: {cfg.default_days} 天")
        print(f"默认清理模式: {cfg.default_mode}")
        print(f"白名单保护群 ({len(cfg.protected_groups)} 个):")
        if not cfg.protected_groups:
            print("  （空）")
        for g in cfg.protected_groups:
            label = f"  {g}  {names[g]}" if g in names else f"  {g}"
            print(label)
        return

    if action == "protect":
        to_add = _parse_groups(args.groups)
        names = _cached_group_names(home, args)
        updated = list(cfg.protected_groups)
        added = []
        for g in sorted(to_add):
            if g not in updated:
                updated.append(g)
                added.append(g)
        config.write_config(cfg.path, updated, cfg.default_days, cfg.default_mode, names)
        print(f"已添加 {len(added)} 个白名单群到 {cfg.path}（当前共 {len(updated)} 个）。")
        return

    if action == "unprotect":
        to_remove = _parse_groups(args.groups)
        names = _cached_group_names(home, args)
        updated = [g for g in cfg.protected_groups if g not in to_remove]
        removed = len(cfg.protected_groups) - len(updated)
        config.write_config(cfg.path, updated, cfg.default_days, cfg.default_mode, names)
        print(f"已从 {cfg.path} 移除 {removed} 个白名单群（当前剩余 {len(updated)} 个）。")
        return


def cmd_groups(args: argparse.Namespace, home: Path) -> None:
    cfg = config.load_config(home, args.config)
    days = args.days if args.days is not None else cfg.default_days
    mode = args.mode or cfg.default_mode
    protected_set = set(cfg.protected_groups)

    acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    nt_data = acc_dir / "nt_data"
    plain_msg, plain_group = _ensure_decrypted_db(
        acc_dir, home, cli_key=args.key, refresh=args.refresh, verify_hmac=not args.no_hmac
    )
    print("正在索引消息记录...", flush=True)
    index = nt_db.load_message_index(plain_msg)
    if plain_group:
        for k, v in nt_db.load_group_names(plain_group).items():
            index.group_names.setdefault(k, v)
    print("正在扫描本地媒体目录...", flush=True)
    matches, _ = media.scan_media(nt_data, set(index.refs.keys()))
    cutoff = time.time() - days * 86400
    summaries = media.summarize_groups(index, matches, cutoff, mode=mode)

    print(
        f"\n按本地媒体占用排序（保留期: {days} 天，模式: {mode}，"
        f"共 {len(summaries)} 个群，白名单 {len(protected_set)} 个，显示前 {args.top} 个）:"
    )
    print(f"{'群号':<14} {'总占用':>10} {'可清理':>10} {'共享/保护':>10} {'文件数':>8}  群名称")
    print("-" * 76)
    shown = summaries[: args.top]
    for s in shown:
        if s.total_bytes == 0 and not args.show_empty:
            continue
        tag = "[白名单] " if s.group in protected_set else ""
        print(
            f"{s.group:<14} {fmt_size(s.total_bytes):>10} {fmt_size(s.cleanable_bytes):>10} "
            f"{fmt_size(s.shared_bytes):>10} {s.file_count:>8,}  {tag}{s.name}"
        )
    non_wl_cleanable = sum(s.cleanable_bytes for s in summaries if s.group not in protected_set)
    print(f"\n非白名单群可清理估算合计: {fmt_size(non_wl_cleanable)}（配置文件: {cfg.path}）")
    print("统计: " + "，".join(f"{k} {v:,}" for k, v in index.stats.items()))


def cmd_clean(args: argparse.Namespace, home: Path) -> None:
    cfg = config.load_config(home, args.config)
    days = args.days if args.days is not None else cfg.default_days
    mode = args.mode or cfg.default_mode
    protected_set = set(cfg.protected_groups)
    if args.exclude:
        protected_set.update(_parse_groups(args.exclude))

    if args.all_except_protected:
        if not cfg.exists and not protected_set and not args.allow_empty_whitelist:
            raise ValueError(
                f"尚未找到白名单配置文件 {cfg.path}。\n"
                "为防止误清重要群聊，请先运行 `./qq-cleaner config init` 或 "
                "`./qq-cleaner config protect <群号>` 设置白名单，\n"
                "或显式追加 --allow-empty-whitelist 确认清理所有群。"
            )
    else:
        explicit_groups = _parse_groups(args.group)
        overlap = sorted(explicit_groups & protected_set)
        if overlap and not args.ignore_whitelist:
            raise ValueError(
                "以下群号位于白名单保护中，已拒绝清理: "
                + ", ".join(overlap)
                + "\n如确实要清理，请先移出白名单或追加 --ignore-whitelist。"
            )

    acc_dir = media.find_account_dir(home, args.account, args.qq_dir)
    nt_data = acc_dir / "nt_data"
    plain_msg, _ = _ensure_decrypted_db(
        acc_dir, home, cli_key=args.key, refresh=args.refresh, verify_hmac=not args.no_hmac
    )
    print("正在索引所有群聊与私聊消息（用于保护共享媒体）...", flush=True)
    index = nt_db.load_message_index(plain_msg)

    if args.all_except_protected:
        target_groups = index.groups - protected_set
        if not target_groups:
            raise ValueError("所有群均在白名单中，没有可清理的目标群。")
    else:
        target_groups = explicit_groups

    print("正在扫描本地媒体目录...", flush=True)
    matches, _ = media.scan_media(nt_data, set(index.refs.keys()))
    cutoff = time.time() - days * 86400
    if args.all_except_protected:
        print(
            f"正在核对除白名单（{len(protected_set)} 个群）外的全部 {len(target_groups)} 个群，"
            f"超过 {days} 天的媒体（模式: {mode}）...",
            flush=True,
        )
    else:
        group_labels = [
            f"{g} ({index.group_names[g]})" if g in index.group_names else g
            for g in sorted(target_groups)
        ]
        print(
            f"正在核对群 {', '.join(group_labels)} 超过 {days} 天的媒体（模式: {mode}）...",
            flush=True,
        )
    plan = media.plan_cleanup(
        nt_data,
        index,
        matches,
        target_groups,
        cutoff,
        mode=mode,
        verify_md5=not args.skip_md5,
    )

    counts: Counter[str] = Counter()
    sizes: Counter[str] = Counter()
    for f in plan.files:
        label = media.TYPES[f.category] + ("缩略图" if f.variant == "Thumb" else "原件")
        counts[label] += 1
        sizes[label] += f.blocks

    print("\n=== 清理预览 ===")
    for label, count in sorted(counts.items()):
        print(f"  {label:<12} {count:>8,} 个   {fmt_size(sizes[label]):>10}")
    total_size = sum(f.blocks for f in plan.files)
    print(f"候选总计: {len(plan.files):,} 个文件，约 {fmt_size(total_size)}")
    if plan.skipped:
        print("跳过统计: " + "，".join(f"{k} {v:,}" for k, v in plan.skipped.items()))
    if args.details:
        for f in sorted(plan.files, key=lambda x: x.rel):
            print(f"  {f.rel}  ({fmt_size(f.blocks)})")

    if not args.isolate or not plan.files:
        print("\n当前为预览模式，未移动或删除任何文件。确认无误后可追加 --isolate 执行安全隔离。")
        return

    batches.ensure_qq_stopped()
    vault = home / ".local/share/qq-cleaner/batches"
    word = sorted(target_groups)[0] if len(target_groups) == 1 else "ISOLATE"
    print(f"\n即将将上述 {len(plan.files):,} 个文件移入安全隔离区（可随时 restore 恢复，不会立即删除）。")
    _confirm(word)
    batch_id = batches.isolate_plan(vault, nt_data, plan)
    print(f"\n隔离完成！批次号: {batch_id}")
    print(f"  请打开 QQ 检查聊天记录是否正常。")
    print(f"  如需恢复: ./qq-cleaner restore {batch_id}")
    print(f"  确认永久删除释放空间: ./qq-cleaner purge {batch_id}")


def cmd_batches(args: argparse.Namespace, home: Path) -> None:
    vault = home / ".local/share/qq-cleaner/batches"
    if not vault.is_dir():
        print("没有隔离批次。")
        return
    names = sorted(p.name for p in vault.iterdir() if batches.BATCH_RE.fullmatch(p.name))
    if not names:
        print("没有隔离批次。")
        return
    for name in names:
        account, groups, files = batches.read_batch(vault, name)
        total = sum(f.blocks for f in files)
        print(f"{name}  账号={account}  群={','.join(groups)}  {len(files):,} 个文件 ({fmt_size(total)})")


def cmd_finish_batch(args: argparse.Namespace, home: Path, purge: bool) -> None:
    vault = home / ".local/share/qq-cleaner/batches"
    account, groups, files = batches.read_batch(vault, args.batch)
    acc_dir = media.find_account_dir(home, account, args.qq_dir)
    nt_data = acc_dir / "nt_data"
    action = "永久删除隔离文件" if purge else "恢复文件到 QQ 目录"
    total = sum(f.blocks for f in files)
    print(f"{action}: 批次 {args.batch}，群 {','.join(groups)}，{len(files):,} 个文件 ({fmt_size(total)})")
    batches.ensure_qq_stopped()
    if purge:
        print("警告: 永久删除后无法从隔离区恢复！")
    _confirm("PURGE" if purge else "RESTORE")
    conflicts = batches.finish_batch(vault, nt_data, args.batch, files, purge=purge)
    if conflicts:
        sys.exit(f"已恢复 {len(files) - conflicts} 个文件，另有 {conflicts} 个同名冲突保留在隔离区。")
    print(f"已完成{action}。")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qq-cleaner",
        description="Linux QQ NT 本地数据库解密与指定群聊过期媒体安全清理工具",
    )
    parser.add_argument("--account", help="存在多个 nt_qq_* 账号目录时指定")
    parser.add_argument("--user", help="在 root shell 下手动指定 QQ 所属的 Linux 用户名")
    parser.add_argument("--qq-dir", type=Path, help="手动指定 QQ 数据根目录（默认自动检测 Flatpak/原生）")
    parser.add_argument("--config", type=Path, help="指定白名单配置文件路径（默认 ~/.config/qq-cleaner/config.toml）")

    sub = parser.add_subparsers(dest="command")

    sub.add_parser("inventory", help="查看本地 QQ 媒体与数据库磁盘占用（默认命令）")

    p_cfg = sub.add_parser("config", help="管理白名单配置文件（受保护群号、默认保留天数）")
    cfg_sub = p_cfg.add_subparsers(dest="config_action")
    p_cfg_init = cfg_sub.add_parser("init", help="创建默认配置文件 ~/.config/qq-cleaner/config.toml")
    p_cfg_init.add_argument("--force", action="store_true", help="覆盖已有配置文件")
    cfg_sub.add_parser("show", help="查看当前配置与白名单群列表")
    p_cfg_add = cfg_sub.add_parser("protect", help="将群号加入保护白名单")
    p_cfg_add.add_argument("groups", nargs="+", help="群号（空格或逗号分隔）")
    p_cfg_rm = cfg_sub.add_parser("unprotect", help="将群号从保护白名单移除")
    p_cfg_rm.add_argument("groups", nargs="+", help="群号（空格或逗号分隔）")

    p_ext = sub.add_parser("extract-key", help="从运行中的 QQ 进程内存只读提取并保存数据库密钥（通常需 sudo）")
    p_ext.add_argument("--pid", type=int, help="手动指定 QQ 进程 PID（默认自动查找）")

    p_set = sub.add_parser("set-key", help="手动校验并保存数据库密钥（16位口令或64位十六进制原始密钥）")
    p_set.add_argument("key", help="数据库密钥")

    p_dec = sub.add_parser("decrypt", help="将加密的 nt_msg.db 解密到缓存目录")
    p_dec.add_argument("--key", help="临时指定密钥（不覆盖已保存密钥）")
    p_dec.add_argument("--refresh", action="store_true", help="强制重新解密")
    p_dec.add_argument("--no-hmac", action="store_true", help="跳过逐页 HMAC 校验以加快解密速度")

    p_grp = sub.add_parser("groups", help="解密并按群聊统计本地媒体占用与可清理空间")
    p_grp.add_argument("--days", type=int, default=None, help="统计超过多少天的可清理媒体（默认读取配置或 90）")
    p_grp.add_argument("--mode", choices=["all", "thumb", "ori"], default=None, help="统计范围（默认读取配置或 all）")
    p_grp.add_argument("--top", type=int, default=30, help="显示占用最高的前 N 个群（默认 30）")
    p_grp.add_argument("--show-empty", action="store_true", help="也显示本地媒体占用为 0 的群")
    p_grp.add_argument("--key", help="临时指定密钥")
    p_grp.add_argument("--refresh", action="store_true", help="强制重新解密数据库")
    p_grp.add_argument("--no-hmac", action="store_true", help="解密时跳过逐页 HMAC 校验")

    p_cln = sub.add_parser("clean", help="预览或隔离清理指定群聊（或除白名单外全部群）超过期限的本地媒体")
    target = p_cln.add_mutually_exclusive_group(required=True)
    target.add_argument("--group", "-g", action="append", help="目标群号，可多次指定或用逗号分隔")
    target.add_argument(
        "--all", "-A", "--all-except-protected",
        dest="all_except_protected", action="store_true",
        help="清理配置文件白名单之外的所有群聊",
    )
    p_cln.add_argument("--exclude", "-x", action="append", help="本次额外排除的群号（可多次指定或逗号分隔）")
    p_cln.add_argument("--days", "-d", type=int, default=None, help="清理超过多少天的消息媒体（默认读取配置或 90）")
    p_cln.add_argument("--mode", choices=["all", "thumb", "ori"], default=None, help="清理范围: all/thumb/ori（默认读取配置或 all）")
    p_cln.add_argument("--details", action="store_true", help="列出每个候选文件的相对路径")
    p_cln.add_argument("--isolate", action="store_true", help="确认后将候选文件移入可恢复隔离区（默认仅预览）")
    p_cln.add_argument("--skip-md5", action="store_true", help="跳过原件逐字节 MD5 校验以加快预览速度")
    p_cln.add_argument("--allow-empty-whitelist", action="store_true", help="允许在尚未配置白名单时执行 --all")
    p_cln.add_argument("--ignore-whitelist", action="store_true", help="强制清理位于白名单中的指定 --group")
    p_cln.add_argument("--key", help="临时指定密钥")
    p_cln.add_argument("--refresh", action="store_true", help="强制重新解密数据库")
    p_cln.add_argument("--no-hmac", action="store_true", help="解密时跳过逐页 HMAC 校验")

    sub.add_parser("batches", help="列出当前所有安全隔离批次")

    p_res = sub.add_parser("restore", help="从隔离区恢复指定批次（不覆盖已有文件）")
    p_res.add_argument("batch", help="批次号")

    p_prg = sub.add_parser("purge", help="永久删除指定隔离批次以释放磁盘空间")
    p_prg.add_argument("batch", help="批次号")

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    home, uid, gid = _real_user_home(args.user)

    cmd = args.command or "inventory"
    if cmd == "inventory":
        cmd_inventory(args, home)
    elif cmd == "config":
        cmd_config(args, home)
    elif cmd == "extract-key":
        cmd_extract_key(args, home, uid, gid)
    elif cmd == "set-key":
        cmd_set_key(args, home, uid, gid)
    elif cmd == "decrypt":
        cmd_decrypt(args, home)
    elif cmd == "groups":
        if args.days is not None and not 1 <= args.days <= 36500:
            parser.error("--days 必须在 1 到 36500 之间")
        cmd_groups(args, home)
    elif cmd == "clean":
        if args.days is not None and not 1 <= args.days <= 36500:
            parser.error("--days 必须在 1 到 36500 之间")
        cmd_clean(args, home)
    elif cmd == "batches":
        cmd_batches(args, home)
    elif cmd == "restore":
        cmd_finish_batch(args, home, purge=False)
    elif cmd == "purge":
        cmd_finish_batch(args, home, purge=True)


def run() -> None:
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, EOFError) as exc:
        sys.exit(f"已停止: {exc}")
    except KeyboardInterrupt:
        sys.exit("\n已中断。")
