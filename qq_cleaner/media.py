"""Safe local QQ NT media scanner, classifier, MD5 verifier, and cleanup planner."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections import Counter, defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .nt_db import MessageIndex


ACCOUNT_RE = re.compile(r"nt_qq_[a-fA-F0-9]{32}")
MONTH_RE = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])")
TYPES = {"Pic": "图片", "Emoji/emoji-recv": "接收表情", "Video": "视频"}
NAME_RE = re.compile(r"([a-f0-9]{32})(?:_(0|720))?\.(jpg|jpeg|png|gif|webp|mp4|mov)", re.I)
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def open_dir_safe(path: Path, create: bool = False) -> Iterator[int]:
    """Open each path component with O_NOFOLLOW so symlinks are never traversed."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"目录必须是绝对路径: {path}")
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def find_qq_base_dir(home: Path, qq_dir: Path | None = None) -> Path:
    """Locate QQ config directory (Flatpak preferred, fallback to native ~/.config/QQ)."""
    if qq_dir is not None:
        if not qq_dir.is_dir():
            raise ValueError(f"指定的 QQ 目录不存在: {qq_dir}")
        return qq_dir
    candidates = [
        home / ".var/app/com.qq.QQ/config/QQ",
        home / ".config/QQ",
    ]
    for cand in candidates:
        if cand.is_dir():
            return cand
    raise ValueError("未找到 QQ NT 数据目录（检查了 ~/.var/app/com.qq.QQ/config/QQ 和 ~/.config/QQ）")


def find_account_dir(home: Path, account: str | None = None, qq_dir: Path | None = None) -> Path:
    """Return the account root directory (e.g. .../QQ/nt_qq_<hash>)."""
    base = find_qq_base_dir(home, qq_dir)
    with open_dir_safe(base) as fd:
        accounts = sorted(n for n in os.listdir(fd) if ACCOUNT_RE.fullmatch(n))
    if account is None:
        if not accounts:
            raise ValueError(f"在 {base} 中未找到 nt_qq_* 账号目录")
        if len(accounts) > 1:
            raise ValueError("检测到多个 QQ 账号，请用 --account 指定: " + ", ".join(accounts))
        account = accounts[0]
    if account not in accounts:
        raise ValueError(f"未找到指定账号目录: {account}")
    acc_dir = base / account
    with open_dir_safe(acc_dir / "nt_data"):
        pass
    return acc_dir


def classify_rel(rel: str) -> tuple[str, str, str, str] | None:
    """Parse relative path under nt_data -> (md5_hex, category, month, variant) or None."""
    if not isinstance(rel, str) or rel.startswith("/") or len(rel.split("/")) not in (4, 5):
        return None
    category, month, variant, name = rel.rsplit("/", 3)
    if category not in TYPES or not MONTH_RE.fullmatch(month) or variant not in ("Thumb", "Ori"):
        return None
    m = NAME_RE.fullmatch(name)
    if not m or (variant == "Thumb") != bool(m[2]):
        return None
    ext = m[3].lower()
    if category == "Video" and variant == "Thumb":
        if ext != "png" or m[2] != "0":
            return None
    elif (ext in ("mp4", "mov")) != (category == "Video"):
        return None
    return m[1].lower(), category, month, variant


def fingerprint(info: os.stat_result) -> tuple[int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def is_regular_owned(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.getuid()
        and info.st_size > 0
    )


def file_md5(stream) -> str:
    return hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()


@dataclass(frozen=True, slots=True)
class MediaFile:
    rel: str
    md5: str
    category: str
    month: str
    variant: str
    identity: tuple[int, int, int, int]
    ctime_ns: int
    blocks: int

    def unchanged(self, info: os.stat_result) -> bool:
        return (
            is_regular_owned(info)
            and fingerprint(info) == self.identity
            and info.st_ctime_ns == self.ctime_ns
        )


def iter_media_dirs(nt_data: Path) -> Iterator[tuple[str, list[str], int]]:
    """Safely walk only Pic, Emoji/emoji-recv, Video monthly Ori/Thumb folders."""
    with open_dir_safe(nt_data) as base:
        for current, dirs, files, fd in os.fwalk(".", dir_fd=base, follow_symlinks=False):
            rel = current.removeprefix("./")
            if rel == ".":
                dirs[:] = [d for d in dirs if d in {"Pic", "Video", "Emoji"}]
            elif rel == "Emoji":
                dirs[:] = [d for d in dirs if d == "emoji-recv"]
            elif rel in TYPES:
                dirs[:] = [d for d in dirs if MONTH_RE.fullmatch(d)]
            elif MONTH_RE.fullmatch(rel.split("/")[-1]):
                dirs[:] = [d for d in dirs if d in {"Thumb", "Ori"}]
            else:
                dirs.clear()
                yield rel, files, fd


def scan_media(
    nt_data: Path,
    filter_keys: set[str] | None = None,
) -> tuple[dict[str, list[MediaFile]], Counter[tuple[str, str]]]:
    """Scan local media under nt_data. Returns (by_md5, totals_by_category_variant)."""
    by_md5: dict[str, list[MediaFile]] = defaultdict(list)
    totals: Counter[tuple[str, str]] = Counter()
    for rel, files, fd in iter_media_dirs(nt_data):
        for name in files:
            full_rel = f"{rel}/{name}"
            parsed = classify_rel(full_rel)
            if parsed is None:
                continue
            md5, category, month, variant = parsed
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not is_regular_owned(info):
                continue
            size = info.st_blocks * 512
            totals[category, variant] += size
            if filter_keys is None or md5 in filter_keys:
                by_md5[md5].append(
                    MediaFile(
                        rel=full_rel,
                        md5=md5,
                        category=category,
                        month=month,
                        variant=variant,
                        identity=fingerprint(info),
                        ctime_ns=info.st_ctime_ns,
                        blocks=size,
                    )
                )
    return by_md5, totals


def verify_original_md5(nt_data: Path, file: MediaFile) -> bool:
    """Verify file is unchanged and its actual content MD5 matches file.md5."""
    path = nt_data / file.rel
    with open_dir_safe(path.parent) as fd:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            handle = os.open(path.name, flags, dir_fd=fd)
        except FileNotFoundError:
            return False
        with os.fdopen(handle, "rb") as stream:
            return (
                file.unchanged(os.fstat(stream.fileno()))
                and file_md5(stream) == file.md5
                and file.unchanged(os.fstat(stream.fileno()))
            )


@dataclass
class CleanupPlan:
    target_groups: list[str]
    files: list[MediaFile]
    originals: list[MediaFile]
    skipped: Counter[str]


def _file_kind(category: str) -> str:
    return "video" if category == "Video" else "image"


def _location_matches(category: str, month: str, locations: set[tuple[str, str]]) -> bool:
    kind = _file_kind(category)
    return (kind, month) in locations or ("any", month) in locations


def plan_cleanup(
    nt_data: Path,
    index: MessageIndex,
    matches: dict[str, list[MediaFile]],
    target_groups: set[str],
    cutoff_ts: float,
    mode: str = "all",
    verify_md5: bool = True,
) -> CleanupPlan:
    """Build a verified cleanup plan for target_groups older than cutoff_ts.

    mode:
      - "all": clean both Thumb and Ori
      - "thumb": clean only Thumb
      - "ori": clean only Ori
    """
    if mode not in ("all", "thumb", "ori"):
        raise ValueError(f"无效的清理模式: {mode}")
    missing = [g for g in sorted(target_groups) if g not in index.groups]
    if missing:
        raise ValueError("消息库中未找到以下群号: " + ", ".join(missing))

    result = CleanupPlan(sorted(target_groups), [], [], Counter())
    cutoff_ns = int(cutoff_ts * 1_000_000_000)

    for key, ref in index.refs.items():
        if not (ref.owners & target_groups):
            continue
        local = matches.get(key)
        if not local:
            result.skipped["无本地文件"] += 1
            continue
        # Protect if shared with any non-target group, private chat, or reply/forward
        if ref.protected or not ref.owners.issubset(target_groups):
            result.skipped["被其他会话/私聊/回复共享"] += 1
            continue
        # Protect if any message reference or local file timestamp is newer than cutoff
        if ref.latest >= cutoff_ts or any(
            max(f.ctime_ns, f.identity[3]) >= cutoff_ns for f in local
        ):
            result.skipped["保留期内（消息或文件较新）"] += 1
            continue

        # Group local files by (category, month) and verify against DB (kind, month)
        by_loc: dict[tuple[str, str], list[MediaFile]] = defaultdict(list)
        for f in local:
            by_loc[f.category, f.month].append(f)

        matched_any = False
        for (category, month), group_files in by_loc.items():
            if not _location_matches(category, month, ref.locations):
                continue
            matched_any = True
            oris = [f for f in group_files if f.variant == "Ori"]
            thumbs = [f for f in group_files if f.variant == "Thumb"]

            # Verify original MD5 if present
            if oris:
                if len(oris) != 1:
                    result.skipped["同月存在多个原件"] += 1
                    continue
                ori = oris[0]
                if verify_md5 and not verify_original_md5(nt_data, ori):
                    result.skipped["原件 MD5 校验失败"] += 1
                    continue
                if mode in ("all", "ori"):
                    result.originals.append(ori)
                    result.files.append(ori)
                if mode in ("all", "thumb"):
                    result.files.extend(thumbs)
            else:
                # Only thumbnails exist locally (very common in QQ group browsing)
                if mode in ("all", "thumb") and thumbs:
                    result.files.extend(thumbs)
                else:
                    result.skipped["无符合模式的本地文件"] += 1

        if not matched_any:
            result.skipped["消息月份或媒体类型不符"] += 1

    return result


@dataclass
class GroupSummary:
    group: str
    name: str
    msg_count: int
    total_bytes: int
    cleanable_bytes: int
    shared_bytes: int
    file_count: int


def summarize_groups(
    index: MessageIndex,
    matches: dict[str, list[MediaFile]],
    cutoff_ts: float,
    mode: str = "all",
) -> list[GroupSummary]:
    """Compute per-group storage summary (fast: uses metadata/filename match, no disk MD5)."""
    total_bytes: Counter[str] = Counter()
    cleanable_bytes: Counter[str] = Counter()
    shared_bytes: Counter[str] = Counter()
    file_counts: Counter[str] = Counter()
    cutoff_ns = int(cutoff_ts * 1_000_000_000)

    for key, ref in index.refs.items():
        local = matches.get(key)
        if not local:
            continue
        group_owners = ref.owners & index.groups
        if not group_owners:
            continue
        is_shared = ref.protected or len(ref.owners) > 1
        is_old_msg = ref.latest < cutoff_ts

        for f in local:
            if not _location_matches(f.category, f.month, ref.locations):
                continue
            if mode == "thumb" and f.variant != "Thumb":
                continue
            if mode == "ori" and f.variant != "Ori":
                continue
            is_old_file = max(f.ctime_ns, f.identity[3]) < cutoff_ns
            for g in group_owners:
                total_bytes[g] += f.blocks
                file_counts[g] += 1
                if is_shared:
                    shared_bytes[g] += f.blocks
                elif is_old_msg and is_old_file:
                    cleanable_bytes[g] += f.blocks

    summaries = [
        GroupSummary(
            group=g,
            name=index.group_names.get(g, ""),
            msg_count=index.group_msg_counts[g],
            total_bytes=total_bytes[g],
            cleanable_bytes=cleanable_bytes[g],
            shared_bytes=shared_bytes[g],
            file_count=file_counts[g],
        )
        for g in index.groups
    ]
    summaries.sort(key=lambda s: (-s.total_bytes, -s.cleanable_bytes, s.group))
    return summaries
