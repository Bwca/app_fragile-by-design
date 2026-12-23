from __future__ import annotations

import hashlib
import struct

from PIL import Image

from .crypto import PayloadError


def _to_rgb_bytes(image: Image.Image) -> tuple[bytearray, int, int]:
    img = image.convert("RGB")
    return bytearray(img.tobytes()), img.size[0], img.size[1]


def embed_bytes(image: Image.Image, data: bytes) -> Image.Image:
    """Embed raw bytes into image LSBs (3 bits per RGB pixel, MSB-first per byte)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    buf, width, height = _to_rgb_bytes(image)
    capacity_bits = width * height * 3
    total_bits = len(data) * 8
    if total_bits > capacity_bits:
        raise ValueError(
            f"Carrier too small: needs {total_bits} bits, has {capacity_bits} bits "
            f"({width}x{height} RGB)"
        )

    mv = memoryview(data)
    # Each pixel contributes 3 channels (R,G,B) in order.
    for bit_idx in range(total_bits):
        byte = mv[bit_idx >> 3]
        bit = (byte >> (7 - (bit_idx & 7))) & 1
        buf[bit_idx] = (buf[bit_idx] & 0xFE) | bit

    return Image.frombytes("RGB", (width, height), bytes(buf))


def _unmask_payload_len(masked_len: bytes, share: bytes) -> int:
    mask = hashlib.sha256(share).digest()[:4]
    return struct.unpack(">I", bytes(a ^ b for a, b in zip(masked_len, mask)))[0]


def extract_bytes(image: Image.Image, *, max_payload: int | None = None) -> bytes:
    """Extract an opaque blob embedded by embed_bytes."""
    buf, width, height = _to_rgb_bytes(image)
    capacity_bytes_total = (width * height * 3) // 8

    out = bytearray()
    cur = 0
    bits_in_cur = 0
    needed_total: int | None = None  # total bytes including 4-byte masked_len

    for channel_val in buf:
        bit = channel_val & 1
        cur = ((cur << 1) | bit) & 0xFF
        bits_in_cur += 1
        if bits_in_cur != 8:
            continue
        out.append(cur)
        cur = 0
        bits_in_cur = 0

        if needed_total is None and len(out) == 36:
            masked_len = bytes(out[:4])
            share = bytes(out[4:36])
            payload_len = _unmask_payload_len(masked_len, share)
            needed_total = 4 + payload_len
            if needed_total < 36:
                raise PayloadError("invalid embedded payload")
            if max_payload is not None and needed_total > max_payload:
                raise PayloadError("embedded payload is too large")
            if needed_total > capacity_bytes_total:
                raise PayloadError("embedded payload exceeds carrier capacity")

        if needed_total is not None and len(out) >= needed_total:
            return bytes(out[:needed_total])

    if needed_total is None:
        raise PayloadError("carrier does not contain a valid payload")
    raise PayloadError("carrier is truncated")
