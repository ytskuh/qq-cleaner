"""Unit tests for pure-Python QQ NT SQLCipher 4 decryptor."""

from __future__ import annotations

import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from qq_cleaner import sqlcipher


def make_encrypted_qq_db(
    dst: Path,
    passphrase: str,
    sql_script: str,
    kdf_alg: str = "sha512",
    hmac_alg: str = "sha1",
    kdf_iter: int = 4000,
    with_qq_header: bool = True,
) -> tuple[bytes, bytes, bytes]:
    """Create a real SQLite DB, set its reserve byte, and encrypt it in SQLCipher format."""
    page_size = 4096
    res_sz = sqlcipher.reserve_size(hmac_alg)
    plain_path = dst.with_suffix(".plain.tmp")
    # Initialize an empty 1-page SQLite DB, set reserved bytes per page (byte 20),
    # then populate tables so SQLite places all B-tree cells within usable_size.
    conn = sqlite3.connect(plain_path)
    try:
        conn.execute(f"PRAGMA page_size = {page_size}")
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    finally:
        conn.close()

    init_raw = bytearray(plain_path.read_bytes())
    assert len(init_raw) == page_size
    init_raw[20] = res_sz
    # Update page 1 B-tree header cell-content-area start (offset 100 + 5) to usable_size
    struct.pack_into(">H", init_raw, 105, page_size - res_sz)
    plain_path.write_bytes(bytes(init_raw))

    conn = sqlite3.connect(plain_path)
    try:
        conn.executescript(sql_script)
        conn.commit()
    finally:
        conn.close()

    raw = bytearray(plain_path.read_bytes())
    plain_path.unlink()
    assert len(raw) % page_size == 0
    assert raw[20] == res_sz

    salt = os.urandom(16)
    enc_key, hmac_key = sqlcipher.derive_keys_from_passphrase(
        passphrase.encode("utf-8"), salt, kdf_alg, kdf_iter
    )

    out = bytearray()
    if with_qq_header:
        hdr = bytearray(1024)
        hdr[0:16] = sqlcipher.QQ_HEADER_MAGIC
        struct.pack_into(">HH", hdr, 16, 1024, page_size)
        hdr[32:40] = b"QQ_NT DB"
        out.extend(hdr)

    total_pages = len(raw) // page_size
    for pgno in range(1, total_pages + 1):
        page = bytes(raw[(pgno - 1) * page_size : pgno * page_size])
        iv = os.urandom(16)
        enc_page = sqlcipher.encrypt_page_for_test(
            page, pgno, enc_key, hmac_key, hmac_alg, res_sz, salt, iv
        )
        out.extend(enc_page)

    dst.write_bytes(bytes(out))
    return salt, enc_key, hmac_key


class SqlcipherTest(unittest.TestCase):
    def test_roundtrip_qq_nt_sha512_hmac_sha1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            enc_db = root / "nt_msg.db"
            dec_db = root / "nt_msg_plain.db"
            passphrase = "A1b2C3d4E5f6G7h8"
            salt, enc_key, hmac_key = make_encrypted_qq_db(
                enc_db,
                passphrase,
                """
                CREATE TABLE group_msg_table ("40001" INTEGER, "40050" INTEGER, "40800" BLOB);
                INSERT INTO group_msg_table VALUES (1001, 1700000000, X'deadbeef');
                """,
            )

            off, ps, parsed_salt = sqlcipher.inspect_header(enc_db)
            self.assertEqual(off, 1024)
            self.assertEqual(ps, 4096)
            self.assertEqual(parsed_salt, salt)

            # Passphrase probe
            cfg = sqlcipher.probe_passphrase(enc_db, passphrase)
            self.assertIsNotNone(cfg)
            assert cfg is not None
            self.assertEqual(cfg.kdf_alg, "sha512")
            self.assertEqual(cfg.hmac_alg, "sha1")
            self.assertEqual(cfg.kdf_iter, 4000)
            self.assertEqual(cfg.enc_key, enc_key)
            self.assertEqual(cfg.hmac_key, hmac_key)

            # Raw 64-hex key probe
            cfg_hex = sqlcipher.probe_passphrase(enc_db, f"x'{enc_key.hex()}'")
            self.assertIsNotNone(cfg_hex)
            assert cfg_hex is not None
            self.assertEqual(cfg_hex.enc_key, enc_key)

            # Wrong passphrase fails
            self.assertIsNone(sqlcipher.probe_passphrase(enc_db, "WrongPassphrase!"))

            # Full decrypt and open with stdlib sqlite3
            pages = sqlcipher.decrypt_database(enc_db, dec_db, cfg, verify_hmac=True)
            self.assertGreaterEqual(pages, 2)
            conn = sqlite3.connect(dec_db)
            try:
                rows = conn.execute('SELECT "40001", "40050", "40800" FROM group_msg_table').fetchall()
            finally:
                conn.close()
            self.assertEqual(rows, [(1001, 1700000000, b"\xde\xad\xbe\xef")])

    def test_tampered_page_fails_hmac(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            enc_db = root / "nt_msg.db"
            dec_db = root / "nt_msg_plain.db"
            passphrase = "TestKey123456789"
            make_encrypted_qq_db(
                enc_db,
                passphrase,
                "CREATE TABLE t(x INT); INSERT INTO t VALUES (42);",
            )
            cfg = sqlcipher.probe_passphrase(enc_db, passphrase)
            assert cfg is not None

            # Flip a byte in page 2
            data = bytearray(enc_db.read_bytes())
            data[1024 + 4096 + 100] ^= 0xFF
            enc_db.write_bytes(bytes(data))

            with self.assertRaisesRegex(ValueError, "HMAC"):
                sqlcipher.decrypt_database(enc_db, dec_db, cfg, verify_hmac=True)
            self.assertFalse(dec_db.exists())

    def test_zero_lock_byte_page_preserved(self) -> None:
        zeros = b"\x00" * 4096
        out = sqlcipher.verify_and_decrypt_page(
            zeros, 262144, b"\x11" * 32, b"\x22" * 32, "sha1", 48, verify_hmac=True
        )
        self.assertEqual(out, zeros)


if __name__ == "__main__":
    unittest.main()
