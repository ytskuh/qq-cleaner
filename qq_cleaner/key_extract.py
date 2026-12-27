"""Extract QQ NT SQLCipher key from a running Linux QQ process (read-only).

Finds the exact QQ process holding nt_msg.db open via /proc/<pid>/fd, then scans
its writable memory (/proc/<pid>/mem) for:
  1. SQLCipher's keyspec string: x'<64-hex-enc_key><32-hex-salt>'
  2. SQLCipher's hmac_salt (salt XOR 0x3a) and salt -> codec_ctx -> cipher_ctx
     to recover the raw 32-byte AES key, 32-byte HMAC key, and ASCII passphrase.

Every candidate is cryptographically verified against page 1 of nt_msg.db.
"""

from __future__ import annotations

import json
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from .sqlcipher import (
    HMAC_SALT_MASK,
    KEY_SIZE,
    CipherConfig,
    inspect_header,
    probe_passphrase,
    probe_raw_key_page1,
)


HEX_64 = re.compile(rb"[0-9a-fA-F]{64}")
ASCII_PASS_RE = re.compile(rb"[\x21-\x7e]{8,64}")


@dataclass(frozen=True, slots=True)
class ExtractedKey:
    passphrase: str | None
    raw_key_hex: str
    hmac_key_hex: str | None
    kdf_alg: str
    hmac_alg: str
    kdf_iter: int
    source: str


def find_qq_pids_holding_db(db_path: Path) -> list[int]:
    """Return PIDs that currently have db_path open (checking /proc/<pid>/fd)."""
    target_stat = db_path.stat()
    target_id = (target_stat.st_dev, target_stat.st_ino)
    pids: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        fd_dir = Path(f"/proc/{pid}/fd")
        try:
            for fd_entry in fd_dir.iterdir():
                try:
                    st = os.stat(fd_entry)
                except OSError:
                    continue
                if (st.st_dev, st.st_ino) == target_id:
                    pids.append(pid)
                    break
        except OSError:
            continue
    return pids


def _iter_rw_regions(pid: int) -> list[tuple[int, int]]:
    regions: list[tuple[int, int]] = []
    maps_path = Path(f"/proc/{pid}/maps")
    with maps_path.open("r", encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) < 2:
                continue
            perms = parts[1]
            if not perms.startswith("rw"):
                continue
            pathname = parts[5] if len(parts) >= 6 else ""
            if pathname.startswith(("/dev/", "/memfd:", "/SYSV")):
                continue
            start_s, end_s = parts[0].split("-")
            start, end = int(start_s, 16), int(end_s, 16)
            if 0 < end - start <= 512 * 1024 * 1024:
                regions.append((start, end))
    regions.sort()
    return regions


def _read_mem(mem_fd: int, addr: int, size: int) -> bytes | None:
    try:
        return os.pread(mem_fd, size, addr)
    except OSError:
        return None


def _region_end(addr: int, regions: list[tuple[int, int]]) -> int | None:
    lo, hi = 0, len(regions) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = regions[mid]
        if s <= addr < e:
            return e
        if addr < s:
            hi = mid - 1
        else:
            lo = mid + 1
    return None


def _read_mem_safe(
    mem_fd: int, addr: int, size: int, regions: list[tuple[int, int]]
) -> bytes | None:
    end = _region_end(addr, regions)
    if end is None:
        return None
    clamped = min(size, end - addr)
    if clamped <= 0:
        return None
    return _read_mem(mem_fd, addr, clamped)


def _test_buffer_for_key(
    buf: bytes,
    page1: bytes,
    header_offset: int,
    page_size: int,
    salt: bytes,
    db_path: Path,
    need_pass: bool,
    need_raw: bool,
) -> tuple[str | None, CipherConfig | None, str | None]:
    """Check if buf starts with a valid passphrase or 32-byte raw AES key."""
    found_pass: str | None = None
    found_cfg: CipherConfig | None = None
    source: str | None = None

    if need_raw and len(buf) >= KEY_SIZE:
        cand32 = buf[:KEY_SIZE]
        if len(set(cand32)) >= 8:
            cfg = probe_raw_key_page1(page1, header_offset, page_size, salt, cand32)
            if cfg is not None:
                found_cfg = cfg
                source = "cipher_ctx_raw"

    if need_pass and len(buf) >= 8:
        nul = buf.find(b"\x00")
        head = buf[:nul] if 8 <= nul <= 64 else buf[:16]
        if ASCII_PASS_RE.fullmatch(head):
            cfg = probe_passphrase(db_path, head)
            if cfg is not None:
                found_pass = head.decode("ascii")
                found_cfg = cfg
                source = "cipher_ctx"
        elif len(buf) >= 16 and ASCII_PASS_RE.fullmatch(buf[:16]):
            cfg = probe_passphrase(db_path, buf[:16])
            if cfg is not None:
                found_pass = buf[:16].decode("ascii")
                found_cfg = cfg
                source = "cipher_ctx"

    return found_pass, found_cfg, source


def extract_key_from_pid(pid: int, db_path: Path, verbose: bool = True) -> ExtractedKey | None:
    """Scan /proc/<pid>/mem (read-only) to extract and verify the SQLCipher key."""
    header_offset, page_size, salt = inspect_header(db_path)
    with db_path.open("rb") as f:
        f.seek(header_offset)
        page1 = f.read(page_size)
    if len(page1) != page_size:
        raise ValueError("无法读取完整的数据库第 1 页")

    hmac_salt = bytes(b ^ HMAC_SALT_MASK for b in salt)
    salt_hex_lower = salt.hex().encode("ascii")
    salt_hex_upper = salt.hex().upper().encode("ascii")
    regions = _iter_rw_regions(pid)
    if not regions:
        return None

    mem_path = f"/proc/{pid}/mem"
    try:
        mem_fd = os.open(mem_path, os.O_RDONLY)
    except PermissionError as exc:
        raise PermissionError(
            f"无法读取 /proc/{pid}/mem（Linux ptrace_scope 限制）。"
            "请使用 sudo 或 root 权限运行 extract-key 命令。"
        ) from exc

    try:
        salt_addrs: list[int] = []
        hmac_salt_addrs: list[int] = []
        found_cfg: CipherConfig | None = None
        found_source: str = ""
        found_pass: str | None = None

        chunk_size = 4 * 1024 * 1024
        overlap = 128

        # Pass 1: Search for keyspec, hmac_salt (salt^0x3a), and salt.
        for start, end in regions:
            pos = start
            prev_tail = b""
            while pos < end:
                to_read = min(chunk_size, end - pos)
                data = _read_mem(mem_fd, pos, to_read)
                if not data:
                    prev_tail = b""
                    pos += to_read
                    continue
                buf = prev_tail + data
                base = pos - len(prev_tail)

                if found_cfg is None:
                    for needle in (salt_hex_lower, salt_hex_upper):
                        idx = buf.find(needle)
                        while idx != -1:
                            if idx >= 64:
                                cand = buf[idx - 64 : idx]
                                if HEX_64.fullmatch(cand):
                                    raw_key = bytes.fromhex(cand.decode("ascii"))
                                    cfg = probe_raw_key_page1(
                                        page1, header_offset, page_size, salt, raw_key
                                    )
                                    if cfg is not None:
                                        found_cfg = cfg
                                        found_source = "keyspec"
                                        break
                            idx = buf.find(needle, idx + 1)
                        if found_cfg is not None:
                            break

                idx = buf.find(hmac_salt)
                while idx != -1:
                    addr = base + idx
                    if not hmac_salt_addrs or hmac_salt_addrs[-1] != addr:
                        hmac_salt_addrs.append(addr)
                    idx = buf.find(hmac_salt, idx + 1)

                idx = buf.find(salt)
                while idx != -1:
                    addr = base + idx
                    if not salt_addrs or salt_addrs[-1] != addr:
                        salt_addrs.append(addr)
                    idx = buf.find(salt, idx + 1)

                prev_tail = data[-overlap:] if len(data) >= overlap else data
                pos += to_read

        if verbose:
            print(
                f"  扫描 {len(regions)} 个可写内存区: "
                f"salt 命中 {len(salt_addrs)} 处, hmac_salt 命中 {len(hmac_salt_addrs)} 处, "
                f"keyspec={'已命中' if found_cfg else '未命中'}",
                flush=True,
            )

        # Pass 2: Walk codec_ctx -> cipher_ctx (check BOTH inline bytes and pointers up to 2 levels)
        anchor_addrs = hmac_salt_addrs + salt_addrs[:128]
        if anchor_addrs and (found_pass is None or found_cfg is None):
            ptr_needles = {struct.pack("<Q", a) for a in anchor_addrs}
            ctx_addrs: list[int] = []
            for start, end in regions:
                pos = start
                while pos < end:
                    to_read = min(chunk_size, end - pos)
                    data = _read_mem(mem_fd, pos, to_read)
                    if not data:
                        pos += to_read
                        continue
                    if len(data) >= 8:
                        for needle in ptr_needles:
                            idx = data.find(needle)
                            while idx != -1:
                                if (idx & 7) == 0:
                                    ctx_addrs.append(pos + idx)
                                idx = data.find(needle, idx + 1)
                    pos += to_read

            if verbose:
                print(f"  定位到候选 codec_ctx 指针 {len(ctx_addrs)} 处", flush=True)

            # BFS pointer walk up to 3 levels from each candidate codec_ctx
            visited: set[int] = set()
            frontier: list[tuple[int, int]] = [(max(0, a - 256), 768) for a in ctx_addrs[:64]]
            for depth in range(3):
                next_frontier: list[tuple[int, int]] = []
                for addr, win_size in frontier:
                    if addr in visited:
                        continue
                    visited.add(addr)
                    buf = _read_mem_safe(mem_fd, addr, win_size, regions)
                    if not buf:
                        continue
                    # Test raw 32-byte key at every 8-byte offset in this buffer
                    if found_cfg is None and len(buf) >= KEY_SIZE:
                        for off in range(0, len(buf) - KEY_SIZE + 1, 8):
                            cand32 = buf[off : off + KEY_SIZE]
                            if len(set(cand32)) >= 8:
                                cfg = probe_raw_key_page1(
                                    page1, header_offset, page_size, salt, cand32
                                )
                                if cfg is not None:
                                    found_cfg = cfg
                                    found_source = f"ctx_l{depth}_raw"
                                    break
                    # Test ASCII passphrase at offset 0 of pointer targets (depth >= 1)
                    if found_pass is None and depth >= 1:
                        p, c, src = _test_buffer_for_key(
                            buf[:64],
                            page1, header_offset, page_size, salt, db_path,
                            need_pass=True, need_raw=False,
                        )
                        if p:
                            found_pass = p
                            if c:
                                found_cfg = c
                                found_source = f"ctx_l{depth}_pass"
                    if found_pass and found_cfg:
                        break
                    # Collect child heap pointers for next BFS level
                    if depth < 2 and len(buf) >= 8:
                        for off in range(0, len(buf) - 7, 8):
                            ptr = struct.unpack_from("<Q", buf, off)[0]
                            if ptr not in visited and _region_end(ptr, regions) is not None:
                                next_frontier.append((ptr, 512 if depth == 0 else 128))
                if found_pass and found_cfg:
                    break
                frontier = next_frontier[:2048]

            if verbose and found_cfg is None:
                print(
                    f"  BFS 遍历了 {len(visited)} 个堆地址仍未匹配第 1 页 SQLite 头",
                    flush=True,
                )
                for i, ctx_addr in enumerate(ctx_addrs[:4]):
                    blk = _read_mem_safe(mem_fd, max(0, ctx_addr - 64), 256, regions)
                    if blk and len(blk) >= 64:
                        ints = struct.unpack_from(f"<{len(blk)//4}I", blk, 0)
                        interesting = [
                            x for x in ints
                            if x in (16, 20, 32, 48, 64, 80, 4000, 4096, 64000, 256000)
                        ]
                        print(f"  诊断 ctx[{i}] 常见整数: {interesting}", flush=True)

        if found_cfg is not None:
            return ExtractedKey(
                passphrase=found_pass,
                raw_key_hex=found_cfg.enc_key.hex(),
                hmac_key_hex=found_cfg.hmac_key.hex() if found_cfg.hmac_key else None,
                kdf_alg=found_cfg.kdf_alg,
                hmac_alg=found_cfg.hmac_alg,
                kdf_iter=found_cfg.kdf_iter,
                source=found_source or "cipher_ctx",
            )
        return None
    finally:
        os.close(mem_fd)


def key_file_path(home: Path, account: str) -> Path:
    return home / ".local/share/qq-cleaner/keys" / f"{account}.json"


def save_key(
    home: Path,
    account: str,
    key: ExtractedKey,
    uid: int | None = None,
    gid: int | None = None,
) -> Path:
    path = key_file_path(home, account)
    path.parent.mkdir(parents=True, exist_ok=True)
    if uid is not None and gid is not None:
        for d in (home / ".local/share/qq-cleaner", path.parent):
            try:
                os.chown(d, uid, gid)
            except OSError:
                pass
    payload = {
        "version": 1,
        "account": account,
        "passphrase": key.passphrase,
        "raw_key_hex": key.raw_key_hex,
        "hmac_key_hex": key.hmac_key_hex,
        "kdf_alg": key.kdf_alg,
        "hmac_alg": key.hmac_alg,
        "kdf_iter": key.kdf_iter,
        "source": key.source,
    }
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    if uid is not None and gid is not None:
        try:
            os.chown(tmp, uid, gid)
        except OSError:
            pass
    os.replace(tmp, path)
    return path


def load_key(home: Path, account: str) -> ExtractedKey | None:
    path = key_file_path(home, account)
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("version") != 1 or data.get("account") != account:
        raise ValueError(f"密钥文件格式或账号不匹配: {path}")
    return ExtractedKey(
        passphrase=data.get("passphrase"),
        raw_key_hex=data["raw_key_hex"],
        hmac_key_hex=data.get("hmac_key_hex"),
        kdf_alg=data.get("kdf_alg", "sha512"),
        hmac_alg=data.get("hmac_alg", "sha1"),
        kdf_iter=int(data.get("kdf_iter", 4000)),
        source=data.get("source", "saved"),
    )
