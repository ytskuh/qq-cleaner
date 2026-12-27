"""User configuration and protected-group whitelist management (TOML)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .nt_db import GROUP_RE


DEFAULT_CONFIG_REL = Path(".config/qq-cleaner/config.toml")


@dataclass
class CleanerConfig:
    path: Path
    exists: bool = False
    default_days: int = 90
    default_mode: str = "all"
    protected_groups: list[str] = field(default_factory=list)


def default_config_path(home: Path) -> Path:
    return home / DEFAULT_CONFIG_REL


def resolve_config_path(home: Path, explicit: Path | None = None) -> Path:
    if explicit is not None:
        return explicit.expanduser()
    local = Path.cwd() / "config.toml"
    user_cfg = default_config_path(home)
    if user_cfg.is_file():
        return user_cfg
    if local.is_file():
        return local
    return user_cfg


def _normalize_group(val: object) -> str:
    s = str(val).strip()
    if not GROUP_RE.fullmatch(s):
        raise ValueError(f"配置文件中的群号无效（必须为纯数字）: {val!r}")
    return s


def load_config(home: Path, explicit: Path | None = None) -> CleanerConfig:
    path = resolve_config_path(home, explicit)
    if not path.is_file():
        if explicit is not None:
            raise ValueError(f"指定的配置文件不存在: {path}")
        return CleanerConfig(path=path, exists=False)

    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    days = int(raw.get("default_days", 90))
    if not 1 <= days <= 36500:
        raise ValueError(f"配置文件中的 default_days 无效: {days}")
    mode = str(raw.get("default_mode", "all"))
    if mode not in ("all", "thumb", "ori"):
        raise ValueError(f"配置文件中的 default_mode 无效: {mode}")

    raw_groups = raw.get("protected_groups", [])
    if not isinstance(raw_groups, list):
        raise ValueError("配置文件中的 protected_groups 必须是数组")
    seen: set[str] = set()
    groups: list[str] = []
    for item in raw_groups:
        g = _normalize_group(item)
        if g not in seen:
            seen.add(g)
            groups.append(g)

    return CleanerConfig(
        path=path,
        exists=True,
        default_days=days,
        default_mode=mode,
        protected_groups=groups,
    )


def render_config_toml(
    protected_groups: list[str],
    default_days: int = 90,
    default_mode: str = "all",
    group_names: dict[str, str] | None = None,
) -> str:
    lines = [
        "# qq-cleaner 配置文件",
        "# 在 protected_groups 中填写需要永久保护（不清理）的群号，支持用 # 添加备注。",
        "# 使用 `./qq-cleaner clean --all` 时，会清理除白名单外的所有群聊过期媒体。",
        "",
        f"default_days = {default_days}",
        f'default_mode = "{default_mode}"',
        "",
        "protected_groups = [",
    ]
    if not protected_groups:
        lines.append('    # "123456789",  # 示例：取消注释并替换为要保护的群号')
    else:
        for g in protected_groups:
            name = (group_names or {}).get(g, "")
            comment = f"  # {name}" if name else ""
            lines.append(f'    "{g}",{comment}')
    lines.append("]")
    lines.append("")
    return "\n".join(lines)


def write_config(
    path: Path,
    protected_groups: list[str],
    default_days: int = 90,
    default_mode: str = "all",
    group_names: dict[str, str] | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = render_config_toml(protected_groups, default_days, default_mode, group_names)
    path.write_text(content, encoding="utf-8")
    return path
