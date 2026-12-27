"""Reversible same-filesystem isolation batches using Linux renameat2(RENAME_NOREPLACE)."""

from __future__ import annotations

import ctypes
import fcntl
import json
import os
import re
import secrets
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .media import (
    ACCOUNT_RE,
    CleanupPlan,
    MediaFile,
    classify_rel,
    fingerprint,
    is_regular_owned,
    open_dir_safe,
)
from .nt_db import GROUP_RE


BATCH_RE = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{8}")
MANIFEST = "manifest.json"
_renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
_renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
RENAME_NOREPLACE = 1


def qq_running() -> bool:
    """Check if Flatpak com.qq.QQ or native QQ is currently running."""
    try:
        res = subprocess.run(
            ["/usr/bin/flatpak", "ps", "--columns=application"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0 and "com.qq.QQ" in res.stdout.split():
            return True
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    # Also check /proc for native /opt/QQ/qq or /app/extra/QQ/qq
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            cmd = Path(f"/proc/{entry}/cmdline").read_bytes()
        except OSError:
            continue
        if b"/QQ/qq\x00" in cmd:
            return True
    return False


def ensure_qq_stopped() -> None:
    if qq_running():
        raise ValueError("检测到 QQ 正在运行。请先从系统托盘完全退出 QQ，再执行隔离/恢复/删除操作。")


@contextmanager
def locked_nt_data(nt_data: Path) -> Iterator[None]:
    with open_dir_safe(nt_data) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ensure_qq_stopped()
        yield


def _move_noreplace(src_fd: int, dst_fd: int, name: str) -> None:
    raw = os.fsencode(name)
    if _renameat2(src_fd, raw, dst_fd, raw, RENAME_NOREPLACE) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _same_file(file: MediaFile, fd: int, name: str, moved: bool = False) -> bool:
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if moved:
        return is_regular_owned(info) and fingerprint(info) == file.identity
    return file.unchanged(info)


def _create_batch(vault: Path, nt_data: Path, groups: list[str], plan: CleanupPlan) -> Path:
    batch = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(4)
    with open_dir_safe(vault, create=True) as fd:
        if os.fstat(fd).st_dev != nt_data.stat().st_dev:
            raise ValueError("隔离目录与 QQ 数据不在同一文件系统，无法原子移动")
        os.mkdir(batch, mode=0o700, dir_fd=fd)
    folder = vault / batch
    manifest_data = {
        "version": 2,
        "account": nt_data.parent.name,
        "groups": groups,
        "files": [[f.rel, list(f.identity), f.blocks] for f in plan.files],
    }
    with open_dir_safe(folder) as fd:
        handle = os.open(MANIFEST, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(manifest_data, stream)
            stream.flush()
            os.fsync(handle)
        os.fsync(fd)
    return folder


def isolate_plan(vault: Path, nt_data: Path, plan: CleanupPlan) -> str:
    """Atomically move planned files from nt_data into a new isolation batch."""
    with locked_nt_data(nt_data):
        for orig in plan.originals:
            path = nt_data / orig.rel
            with open_dir_safe(path.parent) as fd:
                if not _same_file(orig, fd, path.name):
                    raise ValueError("预览后原件已变化，请重新扫描")
        folder = _create_batch(vault, nt_data, plan.target_groups, plan)
        print(f"已创建隔离批次 {folder.name}（中断后可用 restore {folder.name} 恢复）", flush=True)
        for i, f in enumerate(plan.files):
            if i % 1000 == 0:
                ensure_qq_stopped()
            path = nt_data / f.rel
            with open_dir_safe(path.parent) as src, open_dir_safe((folder / f.rel).parent, True) as dst:
                if not _same_file(f, src, path.name):
                    raise ValueError(f"文件已变化，已中止: {f.rel}")
                _move_noreplace(src, dst, path.name)
    return folder.name


def read_batch(vault: Path, batch: str) -> tuple[str, list[str], list[MediaFile]]:
    if not BATCH_RE.fullmatch(batch):
        raise ValueError(f"批次号格式错误: {batch}")
    folder = vault / batch
    with open_dir_safe(folder) as fd:
        handle = os.open(MANIFEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(handle, "rb") as stream:
            if not is_regular_owned(os.fstat(handle)):
                raise ValueError("隔离清单异常")
            doc = json.loads(stream.read().decode("utf-8"))
    version = doc.get("version")
    account = doc.get("account", "")
    if not ACCOUNT_RE.fullmatch(account):
        raise ValueError("隔离清单账号无效")
    if version == 2:
        groups = doc.get("groups", [])
    elif version == 1:
        groups = [doc.get("group", "")]
    else:
        raise ValueError("不支持的隔离清单版本")
    if not groups or not all(isinstance(g, str) and GROUP_RE.fullmatch(g) for g in groups):
        raise ValueError("隔离清单群号无效")

    remaining: list[MediaFile] = []
    for rel, identity, blocks in doc["files"]:
        parsed = classify_rel(rel)
        if not parsed or len(identity) != 4 or not all(type(x) is int for x in identity):
            raise ValueError(f"隔离清单条目异常: {rel}")
        md5, category, month, variant = parsed
        mf = MediaFile(rel, md5, category, month, variant, tuple(identity), 0, int(blocks))
        path = folder / rel
        try:
            with open_dir_safe(path.parent) as fd:
                if not _same_file(mf, fd, path.name, moved=True):
                    raise ValueError(f"隔离文件被替换或修改: {rel}")
        except FileNotFoundError:
            continue
        remaining.append(mf)
    return account, groups, remaining


def finish_batch(vault: Path, nt_data: Path, batch: str, files: list[MediaFile], purge: bool) -> int:
    """Restore or permanently delete files in a batch. Returns conflict count (restore only)."""
    if not BATCH_RE.fullmatch(batch):
        raise ValueError(f"批次号格式错误: {batch}")
    folder = vault / batch
    with locked_nt_data(nt_data):
        account, _, current = read_batch(vault, batch)
        if account != nt_data.parent.name or files != current:
            raise ValueError("隔离批次状态已变化，请重试")
        conflicts = 0
        for i, f in enumerate(files):
            if i % 1000 == 0:
                ensure_qq_stopped()
            path = folder / f.rel
            with open_dir_safe(path.parent) as src:
                if not _same_file(f, src, path.name, moved=True):
                    raise ValueError(f"隔离文件已变化: {f.rel}")
                if purge:
                    os.unlink(path.name, dir_fd=src)
                else:
                    with open_dir_safe((nt_data / f.rel).parent, create=True) as dst:
                        try:
                            _move_noreplace(src, dst, path.name)
                        except FileExistsError:
                            conflicts += 1
        if conflicts:
            return conflicts
        with open_dir_safe(folder) as base:
            for current_dir, dirs, names, fd in os.fwalk(".", topdown=False, dir_fd=base):
                if names and not (current_dir == "." and names == [MANIFEST]):
                    raise ValueError(f"隔离区存在未知文件，未删除目录: {names}")
                for d in dirs:
                    os.rmdir(d, dir_fd=fd)
            os.unlink(MANIFEST, dir_fd=base)
        with open_dir_safe(vault) as parent:
            os.rmdir(batch, dir_fd=parent)
        return 0
