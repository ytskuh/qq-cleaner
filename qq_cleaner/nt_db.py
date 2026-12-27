"""Parse decrypted QQ NT SQLite databases (nt_msg.db and optional group_info.db).

Reads group_msg_table, c2c_msg_table, and any other *_msg_table to build a
complete reverse index of media MD5 references across all chats, ensuring media
shared with other groups, private chats, replies, or forwards is never deleted.
"""

from __future__ import annotations

import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator


DIGEST = re.compile(r"[a-fA-F0-9]{32}")
GROUP_RE = re.compile(r"[1-9][0-9]{0,19}")


def _check(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        _check(pos < len(data), "截断的 varint")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            _check(value < (1 << 64), "无效 varint")
            return value, pos
    raise ValueError("超长 varint")


def _pb_fields(data: bytes) -> Iterator[tuple[int, int, int | bytes]]:
    """Yield (field_number, wire_type, value) from protobuf wire bytes."""
    pos = 0
    n = len(data)
    while pos < n:
        tag, pos = _varint(data, pos)
        number, wire = divmod(tag, 8)
        _check(0 < number < (1 << 29), "无效 protobuf 字段")
        if wire == 0:
            value, pos = _varint(data, pos)
            yield number, wire, value
        elif wire == 2:
            length, pos = _varint(data, pos)
            end = pos + length
            _check(end <= n, "截断的 length-delimited 字段")
            yield number, wire, data[pos:end]
            pos = end
        elif wire == 1:
            end = pos + 8
            _check(end <= n, "截断的 64-bit 字段")
            yield number, wire, data[pos:end]
            pos = end
        elif wire == 5:
            end = pos + 4
            _check(end <= n, "截断的 32-bit 字段")
            yield number, wire, data[pos:end]
            pos = end
        else:
            raise ValueError(f"未知 protobuf wire 类型: {wire}")


def _media_id(value: int | bytes) -> str | None:
    if isinstance(value, bytes):
        if len(value) == 16:
            hx = value.hex()
            return None if hx == "0" * 32 else hx
        if len(value) == 32:
            text = value.decode("ascii", errors="replace")
            if DIGEST.fullmatch(text):
                hx = text.lower()
                return None if hx == "0" * 32 else hx
    return None


def _extract_nested_md5s(data: bytes, depth: int = 0) -> set[str]:
    """Conservatively scan nested reply/forward blobs for MD5s to mark protected."""
    found: set[str] = set()
    if depth > 4 or not data:
        return found
    for m in re.finditer(rb"[a-fA-F0-9]{32}", data):
        hx = m.group(0).decode("ascii").lower()
        if hx != "0" * 32:
            found.add(hx)
    try:
        for _, wire, val in _pb_fields(data):
            if wire == 2 and isinstance(val, bytes):
                if len(val) == 16:
                    hx = val.hex()
                    if hx != "0" * 32:
                        found.add(hx)
                elif len(val) > 16:
                    found.update(_extract_nested_md5s(val, depth + 1))
    except ValueError:
        pass
    return found


def parse_media_elements(body: bytes) -> tuple[list[tuple[str, str]], set[str]]:
    """Parse QQ NT MsgBody (column 40800).

    Returns:
      - items: list of (kind, md5_hex) where kind is "image", "video", or "any"
      - protected: set of md5_hex found in unknown/malformed elements
    """
    _check(isinstance(body, bytes), "消息体不是 BLOB")
    items: list[tuple[str, str]] = []
    protected: set[str] = set()
    if not body:
        return items, protected

    for field_num, wire, element in _pb_fields(body):
        if field_num != 40800 or wire != 2 or not isinstance(element, bytes):
            continue
        elem_types: list[int] = []
        ids: set[str] = set()
        raw_sub_blobs: list[bytes] = []

        for num, sub_wire, val in _pb_fields(element):
            if num == 45002 and sub_wire == 0 and isinstance(val, int):
                elem_types.append(val)
            elif num in (45406, 45424) and sub_wire == 2:
                mid = _media_id(val)
                if mid:
                    ids.add(mid)
            elif num == 45526 and sub_wire == 2 and isinstance(val, bytes):
                try:
                    for v_num, v_wire, v_val in _pb_fields(val):
                        if v_num == 45530 and v_wire == 2:
                            mid = _media_id(v_val)
                            if mid:
                                ids.add(mid)
                except ValueError:
                    pass
            elif sub_wire == 2 and isinstance(val, bytes):
                raw_sub_blobs.append(val)

        if len(elem_types) != 1:
            for blob in raw_sub_blobs:
                protected.update(_extract_nested_md5s(blob))
            continue

        etype = elem_types[0]
        if etype in (2, 5):  # 2 = Pic/Emoji, 5 = Video
            # QQ NT PicElement often carries BOTH 45406 (original MD5) and 45424 (converted MD5).
            kind = "video" if etype == 5 else "image"
            for mid in ids:
                items.append((kind, mid))
        elif etype == 7:  # ReplyElement: attribute quoted media to this chat so it follows chat ownership
            for blob in raw_sub_blobs:
                for mid in _extract_nested_md5s(blob):
                    items.append(("any", mid))
        elif etype not in (1, 6):  # Not plain text (1) or system face (6)
            for blob in raw_sub_blobs:
                protected.update(_extract_nested_md5s(blob))

    return items, protected


def parse_sub_messages(
    blob: bytes,
    outer_ts: int,
    depth: int = 0,
) -> tuple[list[tuple[str, str, int]], set[str]]:
    """Recursively parse column 40900 (merged forwarded SubMsg list).

    Returns:
      - items: list of (kind, md5_hex, sub_timestamp)
      - protected: set of md5_hex from unknown elements
    """
    items: list[tuple[str, str, int]] = []
    protected: set[str] = set()
    if not blob or depth > 8:
        return items, protected

    try:
        for field_num, wire, val in _pb_fields(blob):
            if field_num != 40900 or wire != 2 or not isinstance(val, bytes):
                continue
            sub_ts = outer_ts
            sub_elems: list[bytes] = []
            nested_subs: list[bytes] = []
            try:
                for s_num, s_wire, s_val in _pb_fields(val):
                    if s_num == 40050 and s_wire == 0 and isinstance(s_val, int):
                        if 946684800 <= s_val < 4102444800:
                            sub_ts = s_val
                    elif s_num == 40800 and s_wire == 2 and isinstance(s_val, bytes):
                        # Re-wrap as field 40800 so parse_media_elements can parse it directly
                        sub_elems.append(s_val)
                    elif s_num == 40900 and s_wire == 2 and isinstance(s_val, bytes):
                        nested_subs.append(s_val)
            except ValueError:
                continue

            for el in sub_elems:
                # Re-encode minimal field 40800 wrapper
                tag = (40800 << 3) | 2
                hdr = bytearray()
                for v in (tag, len(el)):
                    while v > 0x7F:
                        hdr.append((v & 0x7F) | 0x80)
                        v >>= 7
                    hdr.append(v)
                try:
                    el_items, el_prot = parse_media_elements(bytes(hdr) + el)
                    for kind, key in el_items:
                        items.append((kind, key, sub_ts))
                    protected.update(el_prot)
                except ValueError:
                    continue

            for nsub in nested_subs:
                # Re-wrap as field 40900 for recursion
                tag = (40900 << 3) | 2
                hdr = bytearray()
                for v in (tag, len(nsub)):
                    while v > 0x7F:
                        hdr.append((v & 0x7F) | 0x80)
                        v >>= 7
                    hdr.append(v)
                n_items, n_prot = parse_sub_messages(bytes(hdr) + nsub, outer_ts, depth + 1)
                items.extend(n_items)
                protected.update(n_prot)
    except ValueError:
        pass

    return items, protected


@dataclass(slots=True)
class MediaRef:
    owners: set[str] = field(default_factory=set)
    # Set of (kind, "YYYY-MM") where kind is "image" or "video"
    locations: set[tuple[str, str]] = field(default_factory=set)
    # Latest message timestamp (Unix seconds) across all references
    latest: int = 0
    # Latest message timestamp per owner
    owner_latest: dict[str, int] = field(default_factory=dict)
    # Earliest message timestamp per owner
    owner_earliest: dict[str, int] = field(default_factory=dict)
    # Sample (owner, msg_id) for audit/debugging
    witnesses: dict[str, int] = field(default_factory=dict)
    # Protected flag (quoted reply, forward, ambiguous, or non-group/private)
    protected: bool = False


@dataclass
class MessageIndex:
    refs: dict[str, MediaRef] = field(default_factory=lambda: defaultdict(MediaRef))
    groups: set[str] = field(default_factory=set)
    group_msg_counts: Counter[str] = field(default_factory=Counter)
    stats: Counter[str] = field(default_factory=Counter)
    group_names: dict[str, str] = field(default_factory=dict)


def _peer_number(row: sqlite3.Row, peer_cols: list[str]) -> str:
    numbers = {
        str(row[k])
        for k in peer_cols
        if row[k] not in (None, 0, "0", "")
    }
    _check(len(numbers) == 1, "群号缺失或字段不一致")
    peer = numbers.pop()
    _check(GROUP_RE.fullmatch(peer), "非法群号")
    return peer


def _iter_table_rows(
    db: sqlite3.Connection,
    table: str,
    select_cols: str,
    stats: Counter[str],
) -> Iterator[sqlite3.Row]:
    """Read all rows from table, falling back to chunked indexed reads on >1GiB lock-byte pages.

    QQ NT prepends a 1024-byte header before SQLCipher page 1, shifting the 1 GiB
    SQLite lock-byte page by 1 page (page 262144 vs 262145). When standard SQLite
    opens a >1 GiB decrypted DB, ~1-5 rows referencing that single page trigger
    DatabaseError during a linear scan, while 99.999%+ of rows remain intact.
    """
    seen_ids: set[int] = set()
    try:
        for row in db.execute(f'SELECT {select_cols} FROM "{table}"'):
            seen_ids.add(row["40001"])
            yield row
        return
    except sqlite3.DatabaseError:
        pass

    # Fallback: read all 40001 primary keys via covering secondary index, then chunk-fetch.
    try:
        all_ids = [r[0] for r in db.execute(f'SELECT "40001" FROM "{table}"')]
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"无法读取表 {table} 的索引: {exc}") from None

    remaining_ids = sorted(mid for mid in all_ids if mid not in seen_ids)
    step = 5000
    for i in range(0, len(remaining_ids), step):
        chunk = remaining_ids[i : i + step]
        lo, hi = chunk[0], chunk[-1]
        try:
            rows = db.execute(
                f'SELECT {select_cols} FROM "{table}" WHERE "40001" BETWEEN ? AND ?',
                (lo, hi),
            ).fetchall()
            for row in rows:
                if row["40001"] not in seen_ids:
                    seen_ids.add(row["40001"])
                    yield row
        except sqlite3.DatabaseError:
            for mid in chunk:
                if mid in seen_ids:
                    continue
                try:
                    row = db.execute(
                        f'SELECT {select_cols} FROM "{table}" WHERE "40001" = ?',
                        (mid,),
                    ).fetchone()
                    if row is not None:
                        seen_ids.add(mid)
                        yield row
                except sqlite3.DatabaseError:
                    stats["跳过1GiB边界损坏行"] += 1


def load_message_index(db_path: Path) -> MessageIndex:
    """Read a plaintext SQLite nt_msg.db (read-only) and build a full MessageIndex."""
    _check(db_path.is_file() and not db_path.is_symlink(), f"未找到明文消息库: {db_path}")
    index = MessageIndex()
    uri = db_path.resolve().as_uri() + "?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA query_only=ON")
            tables = {
                row[0]
                for row in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
            }
            _check("group_msg_table" in tables, "数据库中未找到 group_msg_table")

            # Load group names from recent_contact_v3_table if present in nt_msg.db
            if "recent_contact_v3_table" in tables:
                rc_cols = {
                    col[1] for col in db.execute('PRAGMA table_info("recent_contact_v3_table")')
                }
                if {"40010", "40021", "40094"} <= rc_cols:
                    has_remark = "40096" in rc_cols
                    q = (
                        'SELECT "40021", "40094", "40096" FROM "recent_contact_v3_table" WHERE "40010" = 2'
                        if has_remark
                        else 'SELECT "40021", "40094", "" FROM "recent_contact_v3_table" WHERE "40010" = 2'
                    )
                    try:
                        for peer, name, remark in db.execute(q):
                            if peer is None:
                                continue
                            g = str(peer).strip()
                            if not GROUP_RE.fullmatch(g):
                                continue
                            n = str(name).strip() if name else ""
                            r = str(remark).strip() if remark else ""
                            if r and n and r != n:
                                index.group_names[g] = f"{r} ({n})"
                            elif r or n:
                                index.group_names[g] = r or n
                    except sqlite3.DatabaseError:
                        pass

            # Process group_msg_table, c2c_msg_table, and any other *_msg_table
            msg_tables = ["group_msg_table"]
            if "c2c_msg_table" in tables:
                msg_tables.append("c2c_msg_table")
            for t in sorted(tables):
                if t.endswith("_msg_table") and t not in msg_tables:
                    msg_tables.append(t)

            for table in msg_tables:
                cols = {col[1] for col in db.execute(f'PRAGMA table_info("{table}")')}
                if not {"40001", "40050", "40800"} <= cols:
                    continue
                is_group = table == "group_msg_table"
                peer_cols = [c for c in ("40021", "40030") if c in cols] if is_group else []
                if is_group and not peer_cols:
                    raise ValueError("group_msg_table 缺少群号列 (40021/40030)")

                has_sub = "40900" in cols
                base_cols = ["40001", "40050", "40800"] + (["40900"] if has_sub else [])
                select_cols = ", ".join(f'"{c}"' for c in base_cols + peer_cols)
                stat_label = "群消息" if is_group else ("私聊消息" if table == "c2c_msg_table" else f"其他表({table})")

                for row in _iter_table_rows(db, table, select_cols, index.stats):
                    index.stats[stat_label] += 1
                    try:
                        peer = _peer_number(row, peer_cols) if is_group else f"__non_group_{table}__"
                        msg_id = row["40001"]
                        ts = row["40050"]
                        body = row["40800"]
                        sub_blob = row["40900"] if has_sub else None
                        _check(
                            isinstance(msg_id, int)
                            and isinstance(ts, int)
                            and 946684800 <= ts < 4102444800,
                            "无效消息编号或时间戳",
                        )
                        if is_group:
                            index.groups.add(peer)
                            index.group_msg_counts[peer] += 1
                        items_with_ts: list[tuple[str, str, int]] = []
                        prot: set[str] = set()
                        if body:
                            b_items, b_prot = parse_media_elements(body)
                            for kind, key in b_items:
                                items_with_ts.append((kind, key, ts))
                            prot.update(b_prot)
                        if isinstance(sub_blob, bytes) and sub_blob:
                            s_items, s_prot = parse_sub_messages(sub_blob, ts)
                            items_with_ts.extend(s_items)
                            prot.update(s_prot)
                        if not items_with_ts and not prot:
                            continue
                    except ValueError:
                        index.stats["跳过异常消息行"] += 1
                        continue

                    outer_month = datetime.fromtimestamp(ts).strftime("%Y-%m")
                    for pkey in prot:
                        index.refs[pkey].protected = True
                    for kind, key, item_ts in items_with_ts:
                        ref = index.refs[key]
                        ref.owners.add(peer)
                        ref.locations.add((kind, outer_month))
                        if item_ts != ts:
                            ref.locations.add((kind, datetime.fromtimestamp(item_ts).strftime("%Y-%m")))
                        eff_ts = max(ts, item_ts)
                        if eff_ts > ref.latest:
                            ref.latest = eff_ts
                        if eff_ts > ref.owner_latest.get(peer, 0):
                            ref.owner_latest[peer] = eff_ts
                        if peer not in ref.owner_earliest or eff_ts < ref.owner_earliest[peer]:
                            ref.owner_earliest[peer] = eff_ts
                        ref.witnesses.setdefault(peer, msg_id)
                        if not is_group:
                            ref.protected = True
    except sqlite3.DatabaseError as exc:
        raise ValueError(f"打开明文消息库失败: {exc}") from None

    return index


def load_group_names(group_db_path: Path) -> dict[str, str]:
    """Best-effort read of group_code -> group_name from a decrypted group_info.db."""
    names: dict[str, str] = {}
    if not group_db_path.is_file():
        return names
    uri = group_db_path.resolve().as_uri() + "?mode=ro&immutable=1"
    try:
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            tables = [
                r[0]
                for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")
            ]
            for table in tables:
                cols = {c[1] for c in db.execute(f'PRAGMA table_info("{table}")')}
                # QQ NT group_info.db commonly uses numeric or named columns
                code_col = next((c for c in ("groupCode", "group_code", "40030", "40021") if c in cols), None)
                name_col = next((c for c in ("groupName", "group_name", "remarkName", "remark") if c in cols), None)
                if code_col and name_col:
                    for code, name in db.execute(f'SELECT "{code_col}", "{name_col}" FROM "{table}"'):
                        if code is not None and name:
                            s = str(code).strip()
                            if GROUP_RE.fullmatch(s):
                                names[s] = str(name).strip()
    except sqlite3.DatabaseError:
        pass
    return names
