from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"FBD1"
VERSION = 1
KEY_SIZE = 32
NONCE_SIZE = 12
SHARE_SIZE = 32
RUN_ID_SIZE = 16
TAG_SIZE = 16
GCM_TAG_SIZE = 16

# AAD binds context to prevent cross-piece substitution.
# aad = MAGIC || version || run_id || total(u16) || index(u16)
AAD_PREFIX = MAGIC + bytes([VERSION])


class FragileError(Exception):
    """Base error for fragile-by-design."""


class RecoveryError(FragileError):
    """Raised when recovery cannot be completed safely."""


class PayloadError(FragileError):
    """Raised when an embedded payload is malformed."""


@dataclass(frozen=True)
class ChunkManifest:
    run_id: bytes
    total: int
    index: int
    orig_size: int
    name: str
    chunk_offset: int
    chunk_len: int
    chunk_data: bytes


def _rand(n: int) -> bytes:
    return os.urandom(n)


def new_key() -> bytes:
    return _rand(KEY_SIZE)


def new_run_id() -> bytes:
    return _rand(RUN_ID_SIZE)


def new_nonce() -> bytes:
    return _rand(NONCE_SIZE)


def xor_split(key: bytes, n: int) -> list[bytes]:
    if len(key) != KEY_SIZE:
        raise ValueError("key must be 32 bytes")
    if n < 2:
        raise ValueError("n must be >= 2")
    shares = [_rand(KEY_SIZE) for _ in range(n - 1)]
    last = bytes(a ^ b for a, b in zip(key, _xor_many(shares)))
    shares.append(last)
    # sanity: combine(shares) == key
    return shares


def _xor_many(items: list[bytes]) -> bytes:
    out = bytearray(KEY_SIZE)
    for item in items:
        if len(item) != KEY_SIZE:
            raise ValueError("share must be 32 bytes")
        for i, b in enumerate(item):
            out[i] ^= b
    return bytes(out)


def xor_combine(shares: list[bytes]) -> bytes:
    if len(shares) < 2:
        raise ValueError("at least 2 shares required")
    return _xor_many(shares)


def _mask4(share: bytes) -> bytes:
    if len(share) != SHARE_SIZE:
        raise ValueError("share must be 32 bytes")
    return hashlib.sha256(share).digest()[:4]


def encode_blob(share: bytes, nonce: bytes, ct: bytes) -> bytes:
    if len(share) != SHARE_SIZE:
        raise ValueError("share must be 32 bytes")
    if len(nonce) != NONCE_SIZE:
        raise ValueError("nonce must be 12 bytes")
    if not isinstance(ct, (bytes, bytearray)):
        raise TypeError("ct must be bytes")
    body = bytes(share) + bytes(nonce) + bytes(ct)
    payload_len = len(body)
    if payload_len > 0xFFFFFFFF:
        raise ValueError("payload too large")
    masked_len = bytes(a ^ b for a, b in zip(struct.pack(">I", payload_len), _mask4(share)))
    return masked_len + body


def decode_blob(blob: bytes) -> tuple[bytes, bytes, bytes]:
    min_len = 4 + SHARE_SIZE + NONCE_SIZE + GCM_TAG_SIZE
    if len(blob) < min_len:
        raise PayloadError("payload is truncated")
    masked_len = blob[:4]
    share = blob[4 : 4 + SHARE_SIZE]
    payload_len = struct.unpack(">I", bytes(a ^ b for a, b in zip(masked_len, _mask4(share))))[0]
    expected_total = 4 + payload_len
    if expected_total < min_len or expected_total > len(blob):
        # Do not reveal specifics; caller will present a generic error.
        raise PayloadError("payload length is invalid")
    body = blob[4:expected_total]
    # body = share(32) || nonce(12) || ct
    nonce = body[SHARE_SIZE : SHARE_SIZE + NONCE_SIZE]
    ct = body[SHARE_SIZE + NONCE_SIZE :]
    if len(ct) < GCM_TAG_SIZE:
        raise PayloadError("ciphertext is truncated")
    return share, nonce, ct


def _aad() -> bytes:
    # Constant AAD binds scheme identity; the authenticated plaintext carries
    # run_id/total/index which are verified after decryption.
    return AAD_PREFIX


def pack_manifest(m: ChunkManifest) -> bytes:
    name_bytes = m.name.encode("utf-8")
    if len(name_bytes) > 0xFFFF:
        raise ValueError("filename too long")
    if len(m.run_id) != RUN_ID_SIZE:
        raise ValueError("run_id must be 16 bytes")
    if not (1 <= m.total <= 0xFFFF):
        raise ValueError("total out of range")
    if not (0 <= m.index < m.total):
        raise ValueError("index out of range")
    if m.orig_size < 0 or m.chunk_offset < 0 or m.chunk_len < 0:
        raise ValueError("sizes must be non-negative")
    if m.chunk_len != len(m.chunk_data):
        raise ValueError("chunk_len mismatch")
    return b"".join([
        MAGIC,
        bytes([VERSION, 0x00]),  # version, flags
        m.run_id,
        struct.pack(">HH", m.total, m.index),
        struct.pack(">Q", m.orig_size),
        struct.pack(">H", len(name_bytes)),
        name_bytes,
        struct.pack(">Q", m.chunk_offset),
        struct.pack(">Q", m.chunk_len),
        m.chunk_data,
    ])


def unpack_manifest(data: bytes) -> ChunkManifest:
    # Fixed header before variable name: 4+1+1+16+2+2+8+2 = 36 bytes, then name, then 8+8+data
    min_fixed = 4 + 1 + 1 + RUN_ID_SIZE + 2 + 2 + 8 + 2 + 8 + 8
    if len(data) < min_fixed:
        raise PayloadError("decrypted payload is truncated")
    off = 0
    magic = data[off : off + 4]; off += 4
    if magic != MAGIC:
        raise PayloadError("invalid payload magic")
    version = data[off]; off += 1
    _flags = data[off]; off += 1
    if version != VERSION:
        raise PayloadError("unsupported payload version")
    run_id = data[off : off + RUN_ID_SIZE]; off += RUN_ID_SIZE
    total, index = struct.unpack(">HH", data[off : off + 4]); off += 4
    (orig_size,) = struct.unpack(">Q", data[off : off + 8]); off += 8
    (name_len,) = struct.unpack(">H", data[off : off + 2]); off += 2
    if len(data) < off + name_len + 16:
        raise PayloadError("decrypted payload is truncated")
    try:
        name = data[off : off + name_len].decode("utf-8")
    except UnicodeDecodeError as e:
        raise PayloadError("invalid filename encoding") from e
    off += name_len
    (chunk_offset,) = struct.unpack(">Q", data[off : off + 8]); off += 8
    (chunk_len,) = struct.unpack(">Q", data[off : off + 8]); off += 8
    chunk_data = data[off:]
    if len(chunk_data) != chunk_len:
        raise PayloadError("chunk length mismatch")
    if total < 2 or index >= total:
        raise PayloadError("invalid chunk index/total")
    if chunk_offset + chunk_len > orig_size and not (orig_size == 0 and chunk_offset == 0 and chunk_len == 0):
        # allow empty file case
        if not (chunk_offset <= orig_size and chunk_len <= orig_size - chunk_offset):
            raise PayloadError("chunk bounds are invalid")
    # stricter bound check
    if chunk_offset > orig_size or chunk_len > orig_size - chunk_offset:
        raise PayloadError("chunk bounds are invalid")
    return ChunkManifest(
        run_id=run_id,
        total=total,
        index=index,
        orig_size=orig_size,
        name=name,
        chunk_offset=chunk_offset,
        chunk_len=chunk_len,
        chunk_data=bytes(chunk_data),
    )


def encrypt_manifest(key: bytes, manifest: ChunkManifest) -> tuple[bytes, bytes]:
    if len(key) != KEY_SIZE:
        raise ValueError("key must be 32 bytes")
    nonce = new_nonce()
    pt = pack_manifest(manifest)
    ct = AESGCM(key).encrypt(nonce, pt, _aad())
    return nonce, ct


def decrypt_manifest(key: bytes, nonce: bytes, ct: bytes) -> ChunkManifest:
    if len(key) != KEY_SIZE:
        raise RecoveryError("invalid key")
    if len(nonce) != NONCE_SIZE:
        raise RecoveryError("invalid nonce")
    try:
        pt = AESGCM(key).decrypt(nonce, ct, _aad())
    except Exception as e:
        raise RecoveryError("decryption failed") from e
    return unpack_manifest(pt)
