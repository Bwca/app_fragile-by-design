from __future__ import annotations

import math
import os
import struct
from pathlib import Path

from PIL import Image

from .carrier import (
    ensure_capacity,
    generate_noise_carrier,
    list_images,
    load_carriers,
    random_name,
    save_png,
)
from .crypto import (
    ChunkManifest,
    FragileError,
    PayloadError,
    RecoveryError,
    decode_blob,
    decrypt_manifest,
    encode_blob,
    encrypt_manifest,
    new_key,
    new_run_id,
    xor_combine,
    xor_split,
)
from .stego import embed_bytes, extract_bytes


class HideError(FragileError):
    pass


def _split_chunks(data: bytes, n: int) -> list[bytes]:
    if n < 2:
        raise HideError("at least 2 pieces are required")
    size = len(data)
    # Even contiguous split: first (size % n) chunks get q+1, rest get q.
    q, r = divmod(size, n)
    chunks = []
    off = 0
    for i in range(n):
        take = q + (1 if i < r else 0)
        chunks.append(data[off : off + take])
        off += take
    assert off == size
    assert len(chunks) == n
    return chunks


def _parse_size(value: str) -> int:
    # Accept plain integer bytes, or suffixes K/M/G (base 1024).
    s = str(value).strip().upper()
    if not s:
        raise HideError("chunk size is empty")
    mult = 1
    if s.endswith("K"):
        mult = 1024
        s = s[:-1]
    elif s.endswith("M"):
        mult = 1024 * 1024
        s = s[:-1]
    elif s.endswith("G"):
        mult = 1024 * 1024 * 1024
        s = s[:-1]
    try:
        n = int(s)
    except ValueError as e:
        raise HideError(f"invalid chunk size: {value}") from e
    if n <= 0:
        raise HideError("chunk size must be positive")
    return n * mult


def _determine_n(
    *,
    file_size: int,
    chunks: int | None,
    chunk_size: str | int | None,
    carrier_count: int | None,
    generate: int | None,
) -> int:
    if chunks is not None and chunk_size is not None:
        raise HideError("use either --chunks or --chunk-size, not both")
    if chunks is not None:
        if chunks < 2:
            raise HideError("at least 2 pieces are required")
        n = chunks
    elif chunk_size is not None:
        cs = _parse_size(chunk_size) if isinstance(chunk_size, str) else int(chunk_size)
        if cs <= 0:
            raise HideError("chunk size must be positive")
        n = math.ceil(file_size / cs) if file_size > 0 else 2
        if n < 2:
            n = 2
    elif generate is not None:
        n = generate
    elif carrier_count is not None:
        n = carrier_count
    else:
        raise HideError("cannot determine number of pieces")
    if n < 2:
        raise HideError("at least 2 pieces are required")
    if n > 65535:
        raise HideError("too many pieces (max 65535)")
    return n


def hide_file(
    *,
    input_path: Path,
    output_dir: Path,
    images_dir: Path | None = None,
    generate: int | None = None,
    chunks: int | None = None,
    chunk_size: str | int | None = None,
) -> list[Path]:
    if not input_path.is_file():
        raise HideError(f"input file not found: {input_path}")
    if (images_dir is None) == (generate is None):
        raise HideError("specify exactly one of --images or --generate")

    data = input_path.read_bytes()
    name = input_path.name

    carriers = []
    if images_dir is not None:
        carriers = load_carriers(images_dir)
        if len(carriers) < 2:
            raise HideError("need at least 2 carrier images")
    if generate is not None:
        if generate < 2:
            raise HideError("need at least 2 generated carriers")

    n = _determine_n(
        file_size=len(data),
        chunks=chunks,
        chunk_size=chunk_size,
        carrier_count=len(carriers) if carriers else None,
        generate=generate,
    )

    if generate is not None and generate != n:
        raise HideError(f"--generate ({generate}) conflicts with requested piece count ({n})")

    if carriers and len(carriers) != n:
        raise HideError(
            f"carrier count ({len(carriers)}) does not match requested pieces ({n}); "
            "provide exactly N carrier images or adjust --chunks/--chunk-size"
        )

    parts = _split_chunks(data, n)
    key = new_key()
    run_id = new_run_id()
    shares = xor_split(key, n)

    blobs: list[bytes] = []
    offset = 0
    for i, chunk in enumerate(parts):
        manifest = ChunkManifest(
            run_id=run_id,
            total=n,
            index=i,
            orig_size=len(data),
            name=name,
            chunk_offset=offset,
            chunk_len=len(chunk),
            chunk_data=chunk,
        )
        nonce, ct = encrypt_manifest(key, manifest)
        blob = encode_blob(shares[i], nonce, ct)
        blobs.append(blob)
        offset += len(chunk)

    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for i, blob in enumerate(blobs):
        if carriers:
            carrier_img = carriers[i].image
            source = str(carriers[i].path)
        else:
            carrier_img = generate_noise_carrier(len(blob))
            source = "generated carrier"

        ensure_capacity(carrier_img, len(blob), source=source)
        stego = embed_bytes(carrier_img, blob)
        out_path = output_dir / random_name("carrier")
        # Avoid accidental collision.
        while out_path.exists():
            out_path = output_dir / random_name("carrier")
        save_png(stego, out_path)
        written.append(out_path)

    return written


def recover_file(*, input_dir: Path, output: Path, force: bool = False) -> Path:
    if not input_dir.is_dir():
        raise RecoveryError(f"input directory not found: {input_dir}")
    paths = list_images(input_dir)
    if len(paths) < 2:
        raise RecoveryError("recovery failed: need at least 2 carrier images")

    blobs = []
    for p in paths:
        try:
            with Image.open(p) as img:
                raw = extract_bytes(img.copy())
            share, nonce, ct = decode_blob(raw)
            blobs.append((share, nonce, ct))
        except (PayloadError, OSError, ValueError, struct.error) as e:
            # Generic to avoid leaking structure.
            raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)") from e

    try:
        key = xor_combine([b[0] for b in blobs])
    except Exception as e:
        raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)") from e

    manifests = []
    for share, nonce, ct in blobs:
        try:
            manifests.append(decrypt_manifest(key, nonce, ct))
        except FragileError as e:
            raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)") from e

    # Verify consistency.
    first = manifests[0]
    for m in manifests[1:]:
        if (
            m.run_id != first.run_id
            or m.total != first.total
            or m.orig_size != first.orig_size
            or m.name != first.name
        ):
            raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)")

    total = first.total
    if len(manifests) != total:
        raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)")

    by_index = {}
    for m in manifests:
        if m.index in by_index:
            raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)")
        by_index[m.index] = m
    if set(by_index.keys()) != set(range(total)):
        raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)")

    ordered = [by_index[i] for i in range(total)]

    # Determine output path.
    safe_name = Path(first.name).name
    if not safe_name or safe_name in {".", ".."}:
        safe_name = "recovered.bin"
    if output.exists() and output.is_dir():
        out_path = output / safe_name
    else:
        # Treat as file path; ensure parent exists.
        out_path = output
        out_path.parent.mkdir(parents=True, exist_ok=True)

    if out_path.exists() and not force:
        raise RecoveryError(f"output already exists: {out_path} (use --force to overwrite)")

    # No partial output in final location: write to temp, then atomic replace.
    tmp = out_path.with_name(out_path.name + ".tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            offset = 0
            for m in ordered:
                if m.chunk_offset != offset:
                    raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)")
                f.write(m.chunk_data)
                offset += m.chunk_len
            if offset != first.orig_size:
                raise RecoveryError("recovery failed: incomplete or invalid set (all original pieces are required)")
        os.replace(tmp, out_path)
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass

    return out_path



