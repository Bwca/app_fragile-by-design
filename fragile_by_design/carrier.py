from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

from PIL import Image

IMAGE_EXTS = {".png", ".jpg", ".jpeg"}


@dataclass(frozen=True)
class CarrierImage:
    path: Path
    image: Image.Image


def is_image_file(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in IMAGE_EXTS


def list_images(directory: Path) -> list[Path]:
    if not directory.is_dir():
        raise ValueError(f"not a directory: {directory}")
    files = [p for p in directory.iterdir() if is_image_file(p)]
    files.sort(key=lambda p: p.name)
    return files


def load_carriers(directory: Path) -> list[CarrierImage]:
    paths = list_images(directory)
    out = []
    for p in paths:
        with Image.open(p) as img:
            out.append(CarrierImage(path=p, image=img.copy()))
    return out


def capacity_bytes(width: int, height: int) -> int:
    # 3 bits per pixel, floor to whole bytes
    return (width * height * 3) // 8


def ensure_capacity(image: Image.Image, payload_len: int, *, source: str = "image") -> None:
    w, h = image.size
    cap = capacity_bytes(w, h)
    if payload_len > cap:
        raise ValueError(
            f"{source} is too small: needs {payload_len} bytes of capacity, has {cap} bytes ({w}x{h})"
        )


def random_name(prefix: str = "carrier", length: int = 12) -> str:
    import secrets

    token = secrets.token_hex(length // 2)
    return f"{prefix}_{token}.png"


def generate_noise_carrier(payload_len: int, *, min_dim: int = 64) -> Image.Image:
    """Generate a random-noise RGB PNG large enough to hold payload_len bytes."""
    if payload_len <= 0:
        raise ValueError("payload_len must be positive")
    # bits needed = payload_len*8, pixels needed = ceil(bits/3)
    pixels_needed = math.ceil((payload_len * 8) / 3)
    side = math.ceil(math.sqrt(pixels_needed))
    side = max(side, min_dim)
    # ensure capacity
    while capacity_bytes(side, side) < payload_len:
        side += 1
    # Random RGB pixels (CSPRNG). Noise look is intentional/acceptable per spec.
    raw = os.urandom(side * side * 3)
    return Image.frombytes("RGB", (side, side), raw)


def save_png(image: Image.Image, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Save as PNG, no extra metadata.
    image.save(path, format="PNG")
