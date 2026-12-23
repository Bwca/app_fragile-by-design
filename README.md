# fragile-by-design

Hide a file inside carrier images with an **all-or-nothing** guarantee.

`fragile-by-design` encrypts a file, splits it into pieces, and embeds those pieces into carrier images. Recovery requires **every** piece. If any image is missing, the original file (and its metadata) is unrecoverable.

This project is inspired by stegosafe-cli's LSB steganography approach, but it is intentionally different: it uses an **n-of-n** design (no redundancy) instead of k-of-n Shamir recovery.

## What it does

- Input: any file.
- Splits the file into `N` chunks and encrypts each chunk with **AES-256-GCM** (authenticated encryption) under a shared master key.
- Splits the master key into `N` XOR shares (n-of-n), one per piece.
- Embeds one opaque piece per carrier image (LSB in RGB PNG).
- Recovery: needs all `N` carriers, reconstructs the key, decrypts/verifies each chunk, and restores the original file byte-identically.

## Guarantee (the point)

- **All or nothing:** missing any 1 of `N` pieces => recovery fails. The master key cannot be reconstructed from an incomplete set (XOR n-of-n sharing), so nothing can be decrypted.
- **No partial output:** on failure, no recovered file is written.
- **Metadata hidden:** filename/size/index/total are inside the encrypted payload; carriers contain no plaintext magic or readable metadata.

## Practical limits (current mode)

- **Recommended max input size:** ~100 MB (current implementation keeps chunk data in memory during hide/recover; fine for small/medium secrets, not tuned for very large archives).
- **Hard format limit:** 65,535 pieces max (`u16` index/total). Piece count = carrier count.
- **Carrier capacity:** ~3 bits per pixel (`width * height * 3 / 8` bytes per image). User-supplied carriers must be large enough for their chunk.
- **Storage overhead (generated carriers):** random-noise PNG carriers are roughly ~8× the payload size overall (uncompressible noise pixels + PNG overhead). Large inputs become very large carrier sets.
- **Fragility compounds with piece count:** more pieces = higher chance that one lost/corrupted carrier destroys recoverability. For large data, prefer fewer/larger chunks (and keep backups of the full set if loss would be unacceptable).

For gigabyte-scale data (e.g. disk/container images), this "data hidden in image pixels" mode is the wrong fit; a key-splitting mode (encrypt data separately, hide only key shares in images) would be the right next step.

## Not a guarantee

- **Not undetectable.** LSB steganography can be detected by statistical analysis. The goal is confidentiality + all-or-nothing recoverability, not invisibility.
- **Not lossless-media tolerant.** Output carriers are PNGs. Recompression (JPEG), resizing, screenshots, or chat-app image processing will destroy payloads. Transfer as files.
- **No redundancy.** Unlike k-of-n schemes, losing one piece means losing the data by design.
- **Cover choice matters.** With user-supplied images, payload is embedded sequentially from the first pixel and unused pixels remain unchanged, which can leak payload length and is more detectable on natural/public covers. Generated noise carriers avoid "original cover" comparison but are themselves conspicuous.

## Requirements

- Python 3.10+
- Dependencies: `cryptography`, `Pillow`

## Install (local)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

### Hide a file (generate carrier images)

```bash
fragile hide -i secret.pdf -o out/ --generate 3
```

Generates 3 random-noise PNG carriers. You need all 3 to recover.

### Hide a file (use your own carrier images)

```bash
fragile hide -i secret.pdf -o out/ --images ./photos/
```

Uses images from `./photos/` as carriers (one piece per image). Output carriers are written as PNGs with opaque names.

### Chunking controls

```bash
# explicit piece count
fragile hide -i secret.pdf -o out/ --generate 4 --chunks 4

# derive piece count from chunk size (K/M/G suffix supported)
fragile hide -i secret.pdf -o out/ --generate 4 --chunk-size 1M
```

Notes:
- Minimum 2 pieces (enforced).
- With `--images`, the number of carrier images must match the requested piece count.

### Recover

```bash
fragile recover -i out/ -o ./restored/
```

Recovery requires the complete original set. If anything is missing/tampered/wrong, it fails with no output.
The input directory must contain only the carrier images from that set (extra images will cause failure).
If the output file already exists, recovery refuses to overwrite unless `--force` is given.

## How it works (summary)

1. Read file bytes.
2. Generate a random 256-bit master key `K` and a per-run id.
3. Split the file into `N` chunks.
4. For each chunk, encrypt a self-describing payload with AES-256-GCM under `K` (random nonce, authenticated).
5. Split `K` into `N` XOR shares (`s_1..s_{N-1}` random, `s_N = K ^ s_1 ^ ... ^ s_{N-1}`).
6. Embed one opaque blob (`share + nonce + ciphertext`) per carrier image using LSB.
7. Recovery XORs all shares to reconstruct `K`, decrypts/verifies all chunks, and reassembles the file.

See [`SPEC.md`](SPEC.md) for the detailed format and failure model.

## Development

```bash
pytest
```

## Disclaimer

This tool is provided for lawful, legitimate use only (e.g. personal backup/recovery experiments). You are responsible for how you use it. The authors are not responsible for misuse, data loss, or damages. Do not rely on this tool as your only backup of important data.

## License

MIT — see [`LICENSE`](LICENSE).
