"""Unit tests for QQ NT database parser (nt_db.py)."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from qq_cleaner import nt_db


def pb_varint(val: int) -> bytes:
    out = bytearray()
    while val > 0x7F:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def pb_field(num: int, val: int | bytes) -> bytes:
    if isinstance(val, int):
        return pb_varint(num << 3) + pb_varint(val)
    return pb_varint((num << 3) | 2) + pb_varint(len(val)) + val


def pb_elem(etype: int, payload: bytes) -> bytes:
    return pb_field(40800, pb_field(45002, etype) + payload)


class NtDbTest(unittest.TestCase):
    def test_parse_pic_video_dual_md5_and_reply(self) -> None:
        img_md5 = "11223344556677889900aabbccddeeff"
        img_md5_2 = "223344556677889900aabbccddeeff11"
        vid_md5 = "ffeeddccbbaa00998877665544332211"
        rep_md5 = "abcdef0123456789abcdef0123456789"

        body = (
            pb_elem(2, pb_field(45406, bytes.fromhex(img_md5)) + pb_field(45424, img_md5_2.encode()))
            + pb_elem(5, pb_field(45526, pb_field(45530, vid_md5.upper().encode())))
            + pb_elem(7, pb_field(47001, pb_field(1, rep_md5.encode())))
        )
        items, protected = nt_db.parse_media_elements(body)
        self.assertIn(("image", img_md5), items)
        self.assertIn(("image", img_md5_2), items)
        self.assertIn(("video", vid_md5), items)
        self.assertIn(("any", rep_md5), items)
        self.assertEqual(protected, set())

    def test_parse_sub_messages_40900(self) -> None:
        sub_md5 = "0934050473844be215e9951558cb052c"
        inner_ts = 1700000000
        outer_ts = 1710000000
        sub_msg = pb_field(40900, pb_field(40050, inner_ts) + pb_elem(2, pb_field(45406, bytes.fromhex(sub_md5))))
        items, protected = nt_db.parse_sub_messages(sub_msg, outer_ts)
        self.assertEqual(items, [("image", sub_md5, inner_ts)])
        self.assertEqual(protected, set())

    def test_load_message_index_and_c2c_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "nt_msg_plain.db"
            ts_old = int(datetime(2024, 3, 10, 12, 0).timestamp())
            md5_group_only = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            md5_shared_c2c = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

            conn = sqlite3.connect(db_path)
            conn.executescript(
                """
                CREATE TABLE group_msg_table (
                    "40001" INTEGER, "40050" INTEGER, "40800" BLOB,
                    "40021" TEXT, "40030" INTEGER
                );
                CREATE TABLE c2c_msg_table (
                    "40001" INTEGER, "40050" INTEGER, "40800" BLOB
                );
                CREATE TABLE recent_contact_v3_table (
                    "40010" INTEGER, "40021" TEXT, "40094" TEXT, "40096" TEXT
                );
                INSERT INTO recent_contact_v3_table VALUES (2, '123456', '测试大群', '');
                """
            )
            conn.execute(
                "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?)",
                (1, ts_old, pb_elem(2, pb_field(45424, md5_group_only.encode())), "123456", 123456),
            )
            conn.execute(
                "INSERT INTO group_msg_table VALUES (?, ?, ?, ?, ?)",
                (2, ts_old, pb_elem(2, pb_field(45424, md5_shared_c2c.encode())), "123456", 123456),
            )
            conn.execute(
                "INSERT INTO c2c_msg_table VALUES (?, ?, ?)",
                (3, ts_old, pb_elem(2, pb_field(45406, bytes.fromhex(md5_shared_c2c)))),
            )
            conn.commit()
            conn.close()

            index = nt_db.load_message_index(db_path)
            self.assertEqual(index.groups, {"123456"})
            self.assertEqual(index.group_names, {"123456": "测试大群"})
            self.assertFalse(index.refs[md5_group_only].protected)
            self.assertEqual(index.refs[md5_group_only].owners, {"123456"})
            self.assertTrue(index.refs[md5_shared_c2c].protected)

    def test_load_group_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gdb = Path(tmp) / "group_info_plain.db"
            conn = sqlite3.connect(gdb)
            conn.execute("CREATE TABLE group_info (groupCode TEXT, groupName TEXT)")
            conn.execute("INSERT INTO group_info VALUES ('123456', '测试交流群')")
            conn.commit()
            conn.close()
            names = nt_db.load_group_names(gdb)
            self.assertEqual(names, {"123456": "测试交流群"})


if __name__ == "__main__":
    unittest.main()
