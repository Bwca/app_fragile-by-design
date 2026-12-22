from __future__ import annotations

import struct

from PIL import Image

from .crypto import PayloadError


def _to_rgb(image: Image.Image) -> Image.Image:
    if image.mode != "RGB":
        return image.convert("RGB")
    return image.copy()


def embed_bytes(image: Image.Image, data: bytes) -> Image.Image:
    """Embed data into image LSBs.

    Format stored in pixels: [u32_be length][data bytes]
    The length field is already masked/opaque at the crypto layer; this layer
    treats it as opaque bytes.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    img = _to_rgb(image)
    width, height = img.size
    capacity_bits = width * height * 3
    total_bits = len(data) * 8
    if total_bits > capacity_bits:
        raise ValueError(
            f"Carrier too small: needs {total_bits} bits, has {capacity_bits} bits "
            f"({width}x{height} RGB)"
        )

    pixels = img.load()
    bit_idx = 0
    total = total_bits
    # Iterate bits MSB-first per byte
    for y in range(height):
        for x in range(width):
            if bit_idx >= total:
                return img
            r, g, b = pixels[x, y]
            if bit_idx < total:
                byte = data[bit_idx >> 3]
                bit = (byte >> (7 - (bit_idx & 7))) & 1
                r = (r & 0xFE) | bit
                bit_idx += 1
            if bit_idx < total:
                byte = data[bit_idx >> 3]
                bit = (byte >> (7 - (bit_idx & 7))) & 1
                g = (g & 0xFE) | bit
                bit_idx += 1
            if bit_idx < total:
                byte = data[bit_idx >> 3]
                bit = (byte >> (7 - (bit_idx & 7))) & 1
                b = (b & 0xFE) | bit
                bit_idx += 1
            pixels[x, y] = (r, g, b)
    return img


def extract_bytes(image: Image.Image, *, max_payload: int | None = None) -> bytes:
    """Extract an opaque blob embedded by embed_bytes.

    We first read 4 bytes (masked length) to know the total payload length.
    The caller (crypto.decode_blob) will validate/unmask it.
    """
    img = image.convert("RGB")
    width, height = img.size
    pixels = img.load()

    bits: list[int] = []
    needed_bits: int | None = None

    def flush_bytes(bit_list: list[int]) -> bytes:
        usable = (len(bit_list) // 8) * 8
        out = bytearray(usable // 8)
        for i in range(0, usable, 8):
            val = 0
            for j in range(8):
                val = (val << 1) | bit_list[i + j]
            out[i // 8] = val
        return bytes(out)

    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            bits.append(r & 1)
            bits.append(g & 1)
            bits.append(b & 1)

            # We need masked_len(4) + share(32) before we can know total length.
            if needed_bits is None and len(bits) >= (4 + 32) * 8:
                header = flush_bytes(bits[: (4 + 32) * 8])
                masked_len = header[:4]
                share = header[4:36]
                # Unmask length (mirrors crypto._mask4). Kept here so the stego
                # layer can determine how many bits to read without exposing
                # plaintext metadata on the wire.
                import hashlib
                mask = hashlib.sha256(share).digest()[:4]
                payload_len = struct.unpack(">I", bytes(a ^ b for a, b in zip(masked_len, mask)))[0]
                total_len = 4 + payload_len
                if total_len < 36:
                    raise PayloadError("invalid embedded payload")
                if max_payload is not None and total_len > max_payload:
                    raise PayloadError("embedded payload is too large")
                capacity = (width * height * 3) // 8
                if total_len > capacity:
                    raise PayloadError("embedded payload exceeds carrier capacity")
                needed_bits = total_len * 8

            if needed_bits is not None and len(bits) >= needed_bits:
                return flush_bytes(bits[:needed_bits])

    if needed_bits is None:
        raise PayloadError("carrier does not contain a valid payload")
    raise PayloadError("carrier is truncated")
