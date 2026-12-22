# fragile-by-design — Specification (v0 draft)

## 1. Purpose

A new CLI tool that hides a file inside carrier images such that recovery is **all-or-nothing**: the original file can be recovered only when **every** carrier image in the set is present. If any piece is missing, recovery is catastrophically unrecoverable (no partial plaintext, no metadata).

This is a clean-slate successor in spirit to `fork_stegosafe-cli`, but with a fundamentally different guarantee:

| | fork_stegosafe-cli | fragile-by-design |
|---|---|---|
| Input | Text string (`-s`) | Arbitrary file |
| Protection | AES-256-GCM + Shamir 3-of-5 | AES-256-GCM + n-of-n XOR key split |
| Redundancy | Yes (any 3 of 5 recover) | **No** (all N required) |
| Missing piece | Recoverable if threshold met | **Catastrophic: nothing recoverable** |
| Metadata visibility | Plaintext structure/length cues | **No plaintext metadata** (opaque blobs) |
| Carriers | User-supplied images only | User-supplied **or procedurally generated** |

## 2. Goals / Non-goals

### Goals
- Hide an arbitrary file in `N` carrier images (`N >= 2`).
- **All-or-nothing**: missing any 1 of N pieces makes the file and its metadata unrecoverable.
- **No poking-eye metadata**: an observer inspecting a single carrier cannot learn the filename, original size, chunk index, total piece count, or that it belongs to a set. No magic bytes / readable fields in plaintext.
- Support carrier images supplied by the user, or procedurally generated carriers.
- Deterministic, clear failure on incomplete/wrong/tampered sets (no silent garbage).

### Non-goals
- Not steganographically undetectable. LSB embedding is statistically detectable (same as fork). The guarantee is confidentiality/integrity/all-or-nothing, not invisibility.
- Not a replacement for the fork's k-of-n recovery product.
- Not resistant to lossy transformation. Carriers must remain lossless PNG bytes (no JPEG recompression, no screenshot, no resize).
- No passphrase / second factor in v1 (the key lives only in the n-of-n shares). Possession of the complete set == ability to recover.

## 3. Threat model & guarantee

- **Adversary sees one carrier (or any strict subset):** learns nothing about file contents, filename, size, index, or total. The master key `K` is information-theoretically unrecoverable from fewer than `N` XOR shares (each share is uniform random; XOR of all N is required). Without `K`, AES-256-GCM ciphertext is indistinguishable and undecryptable.
- **Adversary sees all N carriers:** can recover the file (by design; possession of the full set is the secret). This is equivalent to the fork's model for the threshold set, except the threshold is N.
- **Tampering / corruption / wrong set:** detected by AES-256-GCM authentication (per-chunk tag). Recovery fails with a clear error; no partial output.
- **Residual leaks (accepted):**
  - LSB steganalysis may indicate *something* is embedded.
  - An observer holding multiple files can count them (but a single file reveals no total).
  - Generated carriers look like random noise (visually obvious as generated images, not as stego).
  - Carrier image dimensions / file sizes may loosely correlate with payload size.

## 4. Core cryptographic design

### 4.1 Primitives
- **Cipher:** AES-256-GCM (authenticated encryption). 32-byte key, 12-byte nonce, 16-byte tag.
- **RNG:** OS CSPRNG (`secrets.token_bytes`).
- **Key split:** n-of-n XOR secret sharing (information-theoretic perfect sharing for threshold = n).
- **KDF (optional/internal):** not required for v1; per-chunk nonces are random. (A future version may derive per-chunk keys via HKDF from `K` + `run_id` + `index`.)

### 4.2 All-or-nothing construction

For a run producing `N` pieces (`N >= 2`):

1. Read input file bytes `F` and capture metadata `M = {filename, size}`.
2. Generate master key `K` (32 bytes, random).
3. Generate `run_id` (16 bytes, random) — binds pieces of the same run.
4. Split `F` into `N` plaintext chunks `p_0..p_{N-1}` (contiguous, in order; see §5).
5. Create n-of-n XOR shares of `K`:
   - `s_0..s_{N-2}` = random 32 bytes each
   - `s_{N-1} = K ^ s_0 ^ ... ^ s_{N-2}`
   - Property: `XOR(s_0..s_{N-1}) == K`; any missing share leaves `K` uniform.
6. For each chunk `i` in `0..N-1`:
   - Build plaintext payload `P_i` (self-describing; see §6.2).
   - Generate random nonce `nonce_i` (12 bytes).
   - `ct_i = AES256GCM_Encrypt(K, nonce_i, P_i, aad = A_i)` (see §6.2 for AAD).
7. For each piece `i`, form opaque blob `B_i = encode(share=s_i, nonce=nonce_i, ct=ct_i)` (see §6.1) and embed `B_i` into carrier image `i`.
8. Output `N` carrier PNGs. (No sidecar manifest.)

### 4.3 Recovery

1. Collect input carrier images (directory or explicit list). Require count >= 2.
2. Extract one opaque blob `B_i` from each image.
3. Decode each blob to `(s_i, nonce_i, ct_i)`.
4. Reconstruct `K = XOR(s_0..s_{N-1})` over all provided blobs (order of blobs does not matter).
5. Decrypt every `ct_i` with `K`/`nonce_i`. Any GCM failure => abort with generic error (incomplete/wrong/tampered set). No partial output.
6. Parse decrypted payloads; verify they all agree on `run_id`, `total`, `filename`, `orig_size`.
7. Verify the index set is exactly `{0, ..., total-1}` with no gaps/dupes and that the number of blobs == `total`.
8. Reassemble chunks in index order, verify reassembled size == `orig_size`, write output file as `filename` (or user-specified path).

> Note: when a piece is missing, step 4 produces a wrong `K` and step 5 fails authentication. The tool cannot know the "true" total from the incomplete set (by design), so the error is intentionally generic.

## 5. Chunking

Invariant: **1 piece per carrier image, N pieces = N images, all N required.**

Supported controls (v1):
- `--chunks N` / `--parts N` — split into exactly `N` pieces (N >= 2). Default mode when generating.
- `--chunk-size <bytes>` — derive `N = ceil(file_size / chunk_size)` (N >= 2 enforced; if file is smaller than chunk-size, still enforce N>=2 by splitting into 2).
- When `--images <dir>` is used without explicit chunking, `N` = number of usable images found in the directory.

Chunking is over the **plaintext file bytes** (contiguous). Chunk `i` gets `ceil(size/N)` bytes except the last which gets the remainder. (Alternatively equal split by size; exact rule pinned in implementation, but must be deterministic.)

Constraints:
- `N >= 2` always.
- `N <= 65535` (index field is u16; practical limit is far lower).
- Every chunk must fit in its carrier image (see §7).

## 6. Binary format (inside the stego payload)

All multi-byte integers are big-endian.

### 6.1 Opaque outer blob (what is embedded)

```
masked_len : 4 bytes
share      : 32 bytes
nonce      : 12 bytes
ct         : remaining bytes (ciphertext + 16-byte GCM tag)
```

- `masked_len` = `u32_be(len(share || nonce || ct)) XOR mask4`, where `mask4 = SHA256(share)[:4]`.
- Rationale: hides the payload length from casual inspection; no magic, no plaintext length. The extractor reads masked_len, reads share, unmasks length, reads the rest.
- The entire blob is high-entropy/random-looking.

> Implementation note: the existing fork stores a plaintext 4-byte length. This is a deliberate hardening.

### 6.2 Encrypted inner payload (plaintext before GCM)

Each piece encrypts its own self-describing payload:

```
magic        : 4 bytes  = b"FBD1"
version      : 1 byte   = 0x01
flags        : 1 byte   = 0x00 (reserved)
run_id       : 16 bytes (random, same across all pieces of a run)
total        : u16      (N)
index        : u16      (0-based)
orig_size    : u64      (original file size in bytes)
name_len     : u16
name         : name_len bytes (UTF-8 basename)
chunk_offset : u64      (byte offset of this chunk in original file)
chunk_len    : u64
chunk_data   : chunk_len bytes
```

- `magic` is **internal only** (inside ciphertext) — used to confirm successful decryption produced a valid payload, not as a plaintext file signature.
- `run_id` binds pieces to the same run; mixing pieces from different runs is detected.
- Redundant metadata (total/name/orig_size repeated per piece) enables verification and keeps each decrypted piece self-describing.

**AAD (associated data, authenticated but not encrypted):** `magic || version || run_id || u16_be(total) || u16_be(index)` (binds context; prevents cross-piece substitution). AAD is not stored separately (it is reconstructed from the decrypted payload for verification) — alternatively keep AAD minimal/fixed; final choice pinned at implementation but must bind index+total+run_id.

## 7. Carrier images & embedding

### 7.1 Steganography
- LSB embedding in RGB channels, 3 bits per pixel, MSB-first within each byte (same bit-walk as fork).
- Output format: **PNG only** (lossless). Never JPEG.
- Embedding target: pixel data only; no metadata EXIF tricks.

### 7.2 User-supplied carriers
- `--images <dir>`: accept `.png`, `.jpg`, `.jpeg` as *sources*; output is always re-encoded as PNG.
- Validate capacity per image before writing: required bits = `32 + len(blob)*8` (masked length prefix + blob). Image capacity = `width * height * 3`.
- Error clearly if any image is too small or if image count < 2 or mismatched with requested chunking.

### 7.3 Procedurally generated carriers
- `--generate N` (N >= 2): generate `N` random-noise PNG carriers sized to fit their piece.
- Generation: random RGB pixels (`CSPRNG`/`os.urandom`), dimensions chosen to comfortably fit payload (square-ish, minimum dimension e.g. 64px; scale up for large payloads).
- Each generated image is visually distinct (independent random pixels).
- Output filenames are **opaque/random** (no `piece_1_of_3`, no index/total in name) to avoid leaking order/count via filenames. E.g. random hex tokens.
- When using `--generate` with `--chunk-size`, N is derived from file size.

### 7.4 Output naming
- Generated: opaque random names (e.g. `carrier_<random>.png`).
- From user-supplied inputs: also write to output dir with opaque/random names by default (do not copy original filenames that might leak order). (Exact rule TBD, but must not leak index/total.)

## 8. CLI (draft)

Binary/entry name: `fragile` (or `python -m fragile_by_design` / `fragile-by-design`).

```
fragile hide   -i <file>  -o <out_dir>  (--images <dir> | --generate <N>)  [--chunks N | --chunk-size <bytes>]
fragile recover -i <dir>  -o <out_path_or_dir>
```

- `hide`:
  - `-i/--input` (required): path to file to hide.
  - `-o/--output` (required): output directory for carrier PNGs (created if missing).
  - `--images <dir>`: source carrier images.
  - `--generate <N>`: generate N carriers (N >= 2).
  - `--chunks <N>`: number of pieces (default: number of carriers / generated N).
  - `--chunk-size <bytes>`: alternative to --chunks; derives N.
  - (Exactly one of `--images` or `--generate` required.)
- `recover`:
  - `-i/--input` (required): directory containing carrier PNGs (all pieces).
  - `-o/--output` (required): output file path or directory to write recovered file into.
  - Reads all PNGs in dir; attempts recovery; on success writes the original filename (or the explicit output path).

Exit codes: `0` success, non-zero on any failure.

## 9. Failure modes (user-facing, no leaks)

- Missing pieces / wrong set / wrong count: `Recovery failed: incomplete or invalid set (all original pieces are required).`
- Tampered/corrupted image or wrong blob: same generic failure (GCM auth fail) — do not distinguish "missing" vs "tampered" in a way that leaks structure.
- Not enough images to hide (`<2`): hard error.
- Carrier too small: hard error before writing.
- Output would overwrite: refuse unless `--force` (TBD).

Never print partial plaintext, never write partial output files.

## 10. Security properties (summary)

- **Confidentiality:** AES-256-GCM. Key is 256-bit random.
- **All-or-nothing:** n-of-n XOR share of `K`. Missing any share => `K` has 256 bits of entropy remaining (information-theoretic). No partial decrypt.
- **Integrity/authenticity:** GCM tag per chunk + internal manifest verification (run_id/total/index/size/name consistency).
- **Metadata privacy:** filename/size/index/total/run_id are inside encrypted payload; no plaintext magic/length (masked). 
- **No silent corruption:** any failure => non-zero exit, no output.

## 11. Dependencies / implementation notes

- Python 3.10+ (or 3.8+; match fork style but prefer modern).
- Dependencies: `cryptography` (AESGCM), `Pillow` (images). `numpy` optional (fork used it but not required for LSB; may be handy for generated noise, but `os.urandom` suffices).
- Single-package layout under this repo, e.g. `fragile_by_design/` or a single script + tests.
- Reuse the fork's proven primitives where sensible (AES-GCM pattern, LSB bit walk) but **do not** copy its unsafe/legacy behaviors (no zero-padding, no silent `errors='ignore'`, no plaintext length/header, no duplicated ciphertext).

## 12. Open questions / to confirm

1. **Chunking UX:** support both `--chunks N` and `--chunk-size <bytes>` in v1? (Recommended: yes; both map cleanly to "1 piece per image".)
2. **CLI name:** `fragile` command / module name `fragile_by_design`?
3. **Generated carrier look:** pure random RGB noise (recommended, simplest) vs procedural pattern. User said "doesn't really matter" — default to random noise.
4. **Output naming for user-supplied carriers:** always opaque random names in out dir (recommended) to avoid leaking order.
5. **AAD exact construction:** bind `index+total+run_id` (recommended) — finalize in implementation.
6. **Max N / practical limits:** cap at 65535 by format; warn on very large N.
7. **`--force` overwrite behavior** and recover output path semantics (file path vs dir).
8. **Minimum Python version / packaging** (single script vs small package).

## 13. Acceptance criteria (v1)

- `hide` + `recover` round-trip restores a file byte-identically.
- Works with `--generate N` and with `--images <dir>`.
- N>=2 enforced.
- Removing any 1 carrier from an N-piece set makes recovery fail with no output.
- Swapping in a carrier from a different run makes recovery fail.
- No plaintext filename/size/index/total/magic in carrier files (spot-check: strings/structural fields absent).
- Corrupting a carrier makes recovery fail (GCM).
- Clear errors, non-zero exit, no partial files.
