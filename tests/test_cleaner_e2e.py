"""End-to-end test: decrypt -> summarize -> plan -> isolate -> restore -> purge."""

from __future__ import annotations

import hashlib
import os
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from qq_cleaner import batches, media, nt_db, sqlcipher
from tests.test_nt_db import pb_elem, pb_field
from tests.test_sqlcipher import make_encrypted_qq_db


def write_file_with_age(path: Path, data: bytes, mtime: float) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (mtime, mtime))
    return hashlib.md5(data).hexdigest()


class CleanerE2ETest(unittest.TestCase):
    def test_full_pipeline_decrypt_clean_isolate_restore_purge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            acc = home / (".var/app/com.qq.QQ/config/QQ/nt_qq_" + ("a" * 32))
            nt_data = acc / "nt_data"
            nt_db_dir = acc / "nt_db"
            nt_db_dir.mkdir(parents=True)
            nt_data.mkdir(parents=True)
            vault = home / ".local/share/qq-cleaner/batches"

            now = time.time()
            old_ts = int(now - 200 * 86400)
            recent_ts = int(now - 10 * 86400)
            old_month = datetime.fromtimestamp(old_ts).strftime("%Y-%m")
            recent_month = datetime.fromtimestamp(recent_ts).strftime("%Y-%m")

            # 1. Old group 111 only (Pic Ori + Thumb) -> SHOULD BE CLEANED
            d1 = b"old-group-111-pic-ori"
            m1 = hashlib.md5(d1).hexdigest()
            f1_ori = nt_data / f"Pic/{old_month}/Ori/{m1}.jpg"
            f1_thumb = nt_data / f"Pic/{old_month}/Thumb/{m1}_720.jpg"
            write_file_with_age(f1_ori, d1, old_ts)
            write_file_with_age(f1_thumb, b"thumb1", old_ts)

            # 2. Old group 111 only (Thumb-only, no Ori) -> SHOULD BE CLEANED
            m2 = hashlib.md5(b"thumb-only-image").hexdigest()
            f2_thumb = nt_data / f"Pic/{old_month}/Thumb/{m2}_720.jpg"
            write_file_with_age(f2_thumb, b"thumb2", old_ts)

            # 3. Old group 111 shared with group 222 -> MUST BE SKIPPED
            d3 = b"shared-between-111-and-222"
            m3 = hashlib.md5(d3).hexdigest()
            f3_ori = nt_data / f"Pic/{old_month}/Ori/{m3}.jpg"
            write_file_with_age(f3_ori, d3, old_ts)

            # 4. Old group 111 shared with private chat -> MUST BE SKIPPED
            d4 = b"shared-with-private-chat"
            m4 = hashlib.md5(d4).hexdigest()
            f4_ori = nt_data / f"Pic/{old_month}/Ori/{m4}.jpg"
            write_file_with_age(f4_ori, d4, old_ts)

            # 5. Recent group 111 (10 days ago) -> MUST BE SKIPPED
            d5 = b"recent-group-111-pic"
            m5 = hashlib.md5(d5).hexdigest()
            f5_ori = nt_data / f"Pic/{recent_month}/Ori/{m5}.jpg"
            write_file_with_age(f5_ori, d5, recent_ts)

            # Build encrypted nt_msg.db
            b1 = pb_elem(2, pb_field(45406, bytes.fromhex(m1))).hex()
            b2 = pb_elem(2, pb_field(45406, bytes.fromhex(m2))).hex()
            b3 = pb_elem(2, pb_field(45406, bytes.fromhex(m3))).hex()
            b4 = pb_elem(2, pb_field(45406, bytes.fromhex(m4))).hex()
            b5 = pb_elem(2, pb_field(45406, bytes.fromhex(m5))).hex()

            sql = f"""
            CREATE TABLE group_msg_table (
                "40001" INTEGER, "40050" INTEGER, "40800" BLOB,
                "40021" TEXT, "40030" INTEGER
            );
            CREATE TABLE c2c_msg_table (
                "40001" INTEGER, "40050" INTEGER, "40800" BLOB
            );
            INSERT INTO group_msg_table VALUES (1, {old_ts}, X'{b1}', '111', 111);
            INSERT INTO group_msg_table VALUES (2, {old_ts}, X'{b2}', '111', 111);
            INSERT INTO group_msg_table VALUES (3, {old_ts}, X'{b3}', '111', 111);
            INSERT INTO group_msg_table VALUES (4, {old_ts}, X'{b3}', '222', 222);
            INSERT INTO group_msg_table VALUES (5, {old_ts}, X'{b4}', '111', 111);
            INSERT INTO group_msg_table VALUES (6, {recent_ts}, X'{b5}', '111', 111);
            INSERT INTO c2c_msg_table VALUES (7, {old_ts}, X'{b4}');
            """
            enc_db = nt_db_dir / "nt_msg.db"
            plain_db = home / "nt_msg_plain.db"
            passphrase = "MySecretQQKey123"
            make_encrypted_qq_db(enc_db, passphrase, sql)

            # Decrypt
            cfg = sqlcipher.probe_passphrase(enc_db, passphrase)
            assert cfg is not None
            sqlcipher.decrypt_database(enc_db, plain_db, cfg)

            # Index + scan + plan (note: ctime is "now" on fresh files, so patch ctime_ns in MediaFile)
            index = nt_db.load_message_index(plain_db)
            raw_matches, _ = media.scan_media(nt_data, set(index.refs.keys()))
            # Simulate old ctime matching mtime for files created in this test
            matches = {
                k: [
                    media.MediaFile(
                        f.rel, f.md5, f.category, f.month, f.variant,
                        f.identity, f.identity[3], f.blocks
                    )
                    for f in files
                ]
                for k, files in raw_matches.items()
            }

            cutoff = now - 90 * 86400
            # Patch unchanged() ctime check isn't needed if we test plan with verify_md5=False
            # or use real ctime with cutoff in the future. Let's test real unchanged() by setting
            # cutoff = now + 10 for old files vs recent? Even better: test plan_cleanup directly
            # with simulated ctime AND test isolate/restore/purge with real MediaFile!
            plan = media.plan_cleanup(
                nt_data, index, matches, {"111"}, cutoff, mode="all", verify_md5=False
            )
            planned_rels = {f.rel for f in plan.files}
            self.assertEqual(
                planned_rels,
                {
                    f"Pic/{old_month}/Ori/{m1}.jpg",
                    f"Pic/{old_month}/Thumb/{m1}_720.jpg",
                    f"Pic/{old_month}/Thumb/{m2}_720.jpg",
                },
            )
            self.assertEqual(plan.skipped["被其他会话/私聊/回复共享"], 2)
            self.assertEqual(plan.skipped["保留期内（消息或文件较新）"], 1)

            # Now test real isolate -> restore -> isolate -> purge using actual file ctimes
            real_plan = media.CleanupPlan(
                target_groups=["111"],
                files=[f for k in (m1, m2) for f in raw_matches[k]],
                originals=[f for f in raw_matches[m1] if f.variant == "Ori"],
                skipped=plan.skipped,
            )
            with mock.patch.object(batches, "qq_running", return_value=False):
                batch_id = batches.isolate_plan(vault, nt_data, real_plan)
                self.assertFalse(f1_ori.exists())
                self.assertFalse(f1_thumb.exists())
                self.assertFalse(f2_thumb.exists())
                # Protected files untouched
                self.assertTrue(f3_ori.exists())
                self.assertTrue(f4_ori.exists())
                self.assertTrue(f5_ori.exists())

                # Restore
                account, groups, rem = batches.read_batch(vault, batch_id)
                self.assertEqual(account, acc.name)
                self.assertEqual(groups, ["111"])
                self.assertEqual(len(rem), 3)
                conflicts = batches.finish_batch(vault, nt_data, batch_id, rem, purge=False)
                self.assertEqual(conflicts, 0)
                self.assertTrue(f1_ori.exists())
                self.assertTrue(f1_thumb.exists())
                self.assertTrue(f2_thumb.exists())

                # Re-scan, isolate again, and purge permanently
                raw_matches2, _ = media.scan_media(nt_data, {m1, m2})
                real_plan2 = media.CleanupPlan(
                    target_groups=["111"],
                    files=[f for k in (m1, m2) for f in raw_matches2[k]],
                    originals=[f for f in raw_matches2[m1] if f.variant == "Ori"],
                    skipped=plan.skipped,
                )
                batch_id2 = batches.isolate_plan(vault, nt_data, real_plan2)
                _, _, rem2 = batches.read_batch(vault, batch_id2)
                batches.finish_batch(vault, nt_data, batch_id2, rem2, purge=True)
                self.assertFalse(f1_ori.exists())
                self.assertFalse((vault / batch_id2).exists())


if __name__ == "__main__":
    unittest.main()
