"""Pure-Python SQLCipher 4 decryptor for QQ NT databases (nt_msg.db, etc.).

QQ NT prepends a 1024-byte custom header ("SQLite header 3\\0..." + "QQ_NT DB...")
before a SQLCipher database (typically 4096-byte pages, AES-256-CBC).

Uses Python's stdlib hashlib/hmac + cryptography (OpenSSL backend) so no
external sqlcipher binary is required.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


QQ_HEADER_MAGIC = b"SQLite header 3\x00"
SQLITE_MAGIC = b"SQLite format 3\x00"
SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32
HMAC_SALT_MASK = 0x3A
FAST_KDF_ITER = 2

CIPHER_PROFILES: tuple[tuple[str, str, int], ...] = (
    ("sha512", "sha1", 4000),      # QQ NT Linux/Windows standard
    ("sha512", "sha512", 256000),  # SQLCipher 4 default
    ("sha512", "sha512", 4000),
    ("sha1", "sha1", 4000),
    ("sha1", "sha1", 64000),       # SQLCipher 3 default
    ("sha256", "sha256", 4000),
    ("sha512", "sha256", 4000),
    ("sha256", "sha1", 4000),
    ("sha1", "sha512", 4000),
)

HMAC_SIZES = {"sha1": 20, "sha256": 32, "sha512": 64}
ALL_HASH_ALGS = ("sha1", "sha256", "sha512")


@dataclass(frozen=True, slots=True)
class CipherConfig:
    header_offset: int
    page_size: int
    kdf_alg: str
    hmac_alg: str
    kdf_iter: int
    reserve_sz: int
    enc_key: bytes
    hmac_key: bytes
    use_hmac: bool = True
    pgno_endian: str = "<"


def reserve_size(hmac_alg: str) -> int:
    """SQLCipher reserve bytes per page: IV (16) + HMAC, padded to 16-byte AES block."""
    raw = IV_SIZE + HMAC_SIZES[hmac_alg]
    return ((raw + 15) // 16) * 16


def inspect_header(path: Path) -> tuple[int, int, bytes]:
    """Return (sqlcipher_offset, page_size, salt) for a QQ NT or raw SQLCipher DB."""
    with path.open("rb") as f:
        head = f.read(1024 + SALT_SIZE)
    if len(head) < SALT_SIZE:
        raise ValueError(f"数据库文件过小: {path}")
    if head[:16] == SQLITE_MAGIC:
        raise ValueError("该数据库已经是明文 SQLite，无需解密")
    if head[:16] == QQ_HEADER_MAGIC:
        header_offset = struct.unpack(">H", head[16:18])[0]
        page_size = struct.unpack(">H", head[18:20])[0]
        if header_offset == 0:
            header_offset = 1024
        if page_size == 1:
            page_size = 65536
        if page_size < 512 or (page_size & (page_size - 1)) != 0:
            page_size = 4096
        with path.open("rb") as f:
            f.seek(header_offset)
            salt = f.read(SALT_SIZE)
        if len(salt) != SALT_SIZE:
            raise ValueError(f"数据库在偏移 {header_offset} 处截断")
        return header_offset, page_size, salt
    return 0, 4096, head[:SALT_SIZE]


def derive_keys_from_passphrase(
    passphrase: bytes,
    salt: bytes,
    kdf_alg: str,
    kdf_iter: int,
) -> tuple[bytes, bytes]:
    enc_key = hashlib.pbkdf2_hmac(kdf_alg, passphrase, salt, kdf_iter, dklen=KEY_SIZE)
    hmac_salt = bytes(b ^ HMAC_SALT_MASK for b in salt)
    hmac_key = hashlib.pbkdf2_hmac(kdf_alg, enc_key, hmac_salt, FAST_KDF_ITER, dklen=KEY_SIZE)
    return enc_key, hmac_key


def derive_hmac_key_from_raw(enc_key: bytes, salt: bytes, kdf_alg: str) -> bytes:
    hmac_salt = bytes(b ^ HMAC_SALT_MASK for b in salt)
    return hashlib.pbkdf2_hmac(kdf_alg, enc_key, hmac_salt, FAST_KDF_ITER, dklen=KEY_SIZE)


def verify_and_decrypt_page(
    page: bytes,
    pgno: int,
    enc_key: bytes,
    hmac_key: bytes,
    hmac_alg: str,
    reserve_sz: int,
    verify_hmac: bool = True,
    use_hmac: bool = True,
    pgno_endian: str = "<",
) -> bytes:
    """Verify HMAC (optional) and AES-256-CBC decrypt a single 1-indexed SQLCipher page."""
    page_size = len(page)
    # SQLite lock-byte page (at 1 GiB) and unallocated sparse pages are all zeros on disk.
    if pgno > 1 and not any(page):
        return page
    start = SALT_SIZE if pgno == 1 else 0
    end = page_size - reserve_sz
    encrypted = page[start:end]
    iv = page[end : end + IV_SIZE]

    if verify_hmac and use_hmac:
        hmac_len = HMAC_SIZES[hmac_alg]
        stored_hmac = page[end + IV_SIZE : end + IV_SIZE + hmac_len]
        mac = hmac.new(hmac_key, digestmod=hmac_alg)
        mac.update(encrypted)
        mac.update(iv)
        mac.update(struct.pack(f"{pgno_endian}I", pgno))
        if not hmac.compare_digest(mac.digest(), stored_hmac):
            raise ValueError(f"第 {pgno} 页 HMAC 校验失败")

    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(encrypted) + decryptor.finalize()
    if pgno == 1:
        return SQLITE_MAGIC + plain + b"\x00" * reserve_sz
    return plain + b"\x00" * reserve_sz


def _sqlite_header_block_valid(block16: bytes, page_size: int, reserve_sz: int) -> bool:
    """Check decrypted bytes [16:32] of SQLite page 1."""
    if len(block16) != 16:
        return False
    ps = struct.unpack(">H", block16[0:2])[0]
    if ps == 1:
        ps = 65536
    if ps != page_size:
        return False
    # File format write/read versions: 1 (legacy) or 2 (WAL)
    if block16[2] not in (1, 2) or block16[3] not in (1, 2):
        return False
    # Reserved bytes per page (offset 20 -> block16[4])
    if block16[4] > 128:
        return False
    # Fixed SQLite payload fractions: 64, 32, 32
    if block16[5] != 64 or block16[6] != 32 or block16[7] != 32:
        return False
    return True


def _detect_hmac_params(
    page1: bytes,
    salt: bytes,
    enc_key: bytes,
    reserve_sz: int,
    hmac_key: bytes | None = None,
) -> tuple[str, str, bytes, bool, str]:
    """Given a verified enc_key and reserve_sz, detect (kdf_alg, hmac_alg, hmac_key, use_hmac, endian)."""
    if reserve_sz == IV_SIZE:
        return ("none", "none", b"", False, "<")
    end = len(page1) - reserve_sz
    encrypted = page1[SALT_SIZE:end]
    iv = page1[end : end + IV_SIZE]

    # Candidate HMAC algorithms that fit inside reserve_sz
    hmac_algs = [a for a in ALL_HASH_ALGS if reserve_size(a) == reserve_sz]
    if not hmac_algs:
        hmac_algs = [a for a in ALL_HASH_ALGS if IV_SIZE + HMAC_SIZES[a] <= reserve_sz]

    for endian in ("<", ">"):
        pgno_bytes = struct.pack(f"{endian}I", 1)
        if hmac_key is not None and len(hmac_key) == KEY_SIZE:
            for halg in hmac_algs:
                hlen = HMAC_SIZES[halg]
                stored = page1[end + IV_SIZE : end + IV_SIZE + hlen]
                mac = hmac.new(hmac_key, digestmod=halg)
                mac.update(encrypted)
                mac.update(iv)
                mac.update(pgno_bytes)
                if hmac.compare_digest(mac.digest(), stored):
                    return ("direct", halg, hmac_key, True, endian)
        for kalg in ("sha512", "sha1", "sha256"):
            hkey = derive_hmac_key_from_raw(enc_key, salt, kalg)
            for halg in hmac_algs:
                hlen = HMAC_SIZES[halg]
                stored = page1[end + IV_SIZE : end + IV_SIZE + hlen]
                mac = hmac.new(hkey, digestmod=halg)
                mac.update(encrypted)
                mac.update(iv)
                mac.update(pgno_bytes)
                if hmac.compare_digest(mac.digest(), stored):
                    return (kalg, halg, hkey, True, endian)

    # Key decrypted SQLite header cleanly, but HMAC didn't match standard derivation -> disable HMAC check
    return ("none", "none", b"", False, "<")


def probe_raw_key_page1(
    page1: bytes,
    header_offset: int,
    page_size: int,
    salt: bytes,
    enc_key: bytes,
    hmac_key: bytes | None = None,
) -> CipherConfig | None:
    """Ultra-fast 1-block AES-256-CBC probe of enc_key against cached page1."""
    if len(enc_key) != KEY_SIZE or len(page1) != page_size:
        return None
    ct_block = page1[SALT_SIZE : SALT_SIZE + 16]
    aes = algorithms.AES(enc_key)
    for res_sz in (48, 80, 64, 32, 16, 40, 56, 72):
        iv = page1[page_size - res_sz : page_size - res_sz + IV_SIZE]
        dec = Cipher(aes, modes.CBC(iv)).decryptor()
        plain16 = dec.update(ct_block) + dec.finalize()
        if _sqlite_header_block_valid(plain16, page_size, res_sz):
            kalg, halg, hkey, use_hmac, endian = _detect_hmac_params(
                page1, salt, enc_key, res_sz, hmac_key=hmac_key
            )
            return CipherConfig(
                header_offset=header_offset,
                page_size=page_size,
                kdf_alg=kalg,
                hmac_alg=halg,
                kdf_iter=0,
                reserve_sz=res_sz,
                enc_key=enc_key,
                hmac_key=hkey,
                use_hmac=use_hmac,
                pgno_endian=endian,
            )
    return None


def probe_raw_key(
    path: Path,
    enc_key: bytes,
    hmac_key: bytes | None = None,
) -> CipherConfig | None:
    """Verify a raw 32-byte AES key (and optional 32-byte HMAC key) against page 1."""
    if len(enc_key) != KEY_SIZE:
        return None
    header_offset, page_size, salt = inspect_header(path)
    with path.open("rb") as f:
        f.seek(header_offset)
        page1 = f.read(page_size)
    return probe_raw_key_page1(page1, header_offset, page_size, salt, enc_key, hmac_key)


def probe_passphrase(path: Path, passphrase: str | bytes) -> CipherConfig | None:
    """Try standard QQ NT / SQLCipher profiles against page 1 of path."""
    raw_pass = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
    header_offset, page_size, salt = inspect_header(path)
    with path.open("rb") as f:
        f.seek(header_offset)
        page1 = f.read(page_size)
    if len(page1) != page_size:
        raise ValueError(f"无法读取完整的第 1 页 ({len(page1)} < {page_size})")

    stripped = raw_pass.strip()
    if stripped.startswith((b"x'", b"X'")) and stripped.endswith(b"'"):
        stripped = stripped[2:-1]
    if len(stripped) == 64:
        try:
            raw_key = bytes.fromhex(stripped.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            raw_key = None
        if raw_key is not None:
            cfg = probe_raw_key_page1(page1, header_offset, page_size, salt, raw_key)
            if cfg is not None:
                return cfg

    tried_kdf: set[tuple[str, int]] = set()
    for kdf_alg, _, kdf_iter in CIPHER_PROFILES:
        if (kdf_alg, kdf_iter) in tried_kdf:
            continue
        tried_kdf.add((kdf_alg, kdf_iter))
        enc_key, hmac_key = derive_keys_from_passphrase(raw_pass, salt, kdf_alg, kdf_iter)
        cfg = probe_raw_key_page1(page1, header_offset, page_size, salt, enc_key, hmac_key)
        if cfg is not None:
            return CipherConfig(
                header_offset=cfg.header_offset,
                page_size=cfg.page_size,
                kdf_alg=kdf_alg,
                hmac_alg=cfg.hmac_alg,
                kdf_iter=kdf_iter,
                reserve_sz=cfg.reserve_sz,
                enc_key=enc_key,
                hmac_key=cfg.hmac_key,
                use_hmac=cfg.use_hmac,
                pgno_endian=cfg.pgno_endian,
            )
    return None


def decrypt_database(
    src: Path,
    dst: Path,
    config: CipherConfig,
    verify_hmac: bool = True,
    progress: Callable[[int, int], None] | None = None,
) -> int:
    """Decrypt src into dst atomically (via temp file + rename). Returns page count."""
    file_size = src.stat().st_size
    data_size = file_size - config.header_offset
    if data_size < config.page_size:
        raise ValueError(f"数据库大小异常: {file_size}")
    total_pages = data_size // config.page_size

    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(f".{dst.name}.tmp.{os.getpid()}")
    page_size = config.page_size
    batch_pages = 512
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as out, src.open("rb") as inp:
            inp.seek(config.header_offset)
            pgno = 1
            while pgno <= total_pages:
                count = min(batch_pages, total_pages - pgno + 1)
                chunk = inp.read(count * page_size)
                if len(chunk) < count * page_size:
                    count = len(chunk) // page_size
                if count == 0:
                    break
                out_buf = bytearray(count * page_size)
                for i in range(count):
                    page = chunk[i * page_size : (i + 1) * page_size]
                    plain = verify_and_decrypt_page(
                        page,
                        pgno + i,
                        config.enc_key,
                        config.hmac_key,
                        config.hmac_alg,
                        config.reserve_sz,
                        verify_hmac=verify_hmac,
                        use_hmac=config.use_hmac,
                        pgno_endian=config.pgno_endian,
                    )
                    out_buf[i * page_size : (i + 1) * page_size] = plain
                out.write(out_buf)
                pgno += count
                if progress is not None:
                    progress(pgno - 1, total_pages)
        os.replace(tmp, dst)
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise
    return total_pages


def encrypt_page_for_test(
    page: bytes,
    pgno: int,
    enc_key: bytes,
    hmac_key: bytes,
    hmac_alg: str,
    reserve_sz: int,
    salt: bytes,
    iv: bytes,
) -> bytes:
    """Encrypt a single SQLite page in SQLCipher 4 format (used by unit tests)."""
    page_size = len(page)
    start = SALT_SIZE if pgno == 1 else 0
    end = page_size - reserve_sz
    plain = page[start:end]
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    encrypted = encryptor.update(plain) + encryptor.finalize()
    mac = hmac.new(hmac_key, digestmod=hmac_alg)
    mac.update(encrypted)
    mac.update(iv)
    mac.update(struct.pack("<I", pgno))
    digest = mac.digest()
    pad_len = reserve_sz - IV_SIZE - len(digest)
    prefix = salt if pgno == 1 else b""
    return prefix + encrypted + iv + digest + b"\x00" * pad_len
