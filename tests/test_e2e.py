from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from PIL import Image

from fragile_by_design.core import HideError, hide_file, recover_file
from fragile_by_design.crypto import RecoveryError


def _make_random_file(path: Path, size: int, seed: int = 0) -> bytes:
    rng = seed.to_bytes(8, "little", signed=False)
    # deterministic-ish content without importing random
    data = (rng * ((size // len(rng)) + 2))[:size]
    # mix in some structure
    data = bytes((b ^ (i * 31 % 256)) for i, b in enumerate(data))
    path.write_bytes(data)
    return data


def _make_carrier_images(dir_path: Path, count: int, size=(320, 240)) -> list[Path]:
    dir_path.mkdir(parents=True, exist_ok=True)
    paths = []
    for i in range(count):
        # deterministic but different images
        raw = bytes(((i * 17 + x * 7 + y * 13) % 256) for y in range(size[1]) for x in range(size[0]) for _ in range(3))
        img = Image.frombytes("RGB", size, raw)
        p = dir_path / f"src_{i}.png"
        img.save(p, format="PNG")
        paths.append(p)
    return paths


class TestE2E(unittest.TestCase):
    def test_roundtrip_generated_carriers(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            original = _make_random_file(src, 50_000, seed=1)
            out = td / "out"
            restored_dir = td / "restored"
            restored_dir.mkdir()

            written = hide_file(input_path=src, output_dir=out, generate=3)
            self.assertEqual(len(written), 3)
            self.assertTrue(all(p.suffix == ".png" for p in written))

            recovered = recover_file(input_dir=out, output=restored_dir)
            self.assertEqual(recovered.name, "secret.bin")
            self.assertEqual(recovered.read_bytes(), original)

    def test_roundtrip_user_supplied_images(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "photo.jpg.bin"
            original = _make_random_file(src, 12_345, seed=2)
            carriers_dir = td / "carriers"
            _make_carrier_images(carriers_dir, 3)
            out = td / "out"
            restored_dir = td / "restored"
            restored_dir.mkdir()

            written = hide_file(input_path=src, output_dir=out, images_dir=carriers_dir)
            self.assertEqual(len(written), 3)

            recovered = recover_file(input_dir=out, output=restored_dir)
            self.assertEqual(recovered.read_bytes(), original)

    def test_missing_one_piece_fails_no_output(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.txt"
            original = _make_random_file(src, 2048, seed=3)
            out = td / "out"
            hide_file(input_path=src, output_dir=out, generate=4)

            # remove one piece
            pieces = sorted(out.glob("*.png"))
            self.assertEqual(len(pieces), 4)
            pieces[0].unlink()

            restored = td / "restored" / "secret.txt"
            restored.parent.mkdir()
            with self.assertRaises(RecoveryError):
                recover_file(input_dir=out, output=restored)
            self.assertFalse(restored.exists())

    def test_tampered_carrier_fails(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            _make_random_file(src, 4096, seed=4)
            out = td / "out"
            hide_file(input_path=src, output_dir=out, generate=3)

            pieces = sorted(out.glob("*.png"))
            # tamper with one carrier's bytes (flip some pixels)
            img = Image.open(pieces[1]).convert("RGB")
            px = img.load()
            w, h = img.size
            for i in range(min(200, w * h)):
                x = i % w
                y = i // w
                r, g, b = px[x, y]
                px[x, y] = (r ^ 1, g ^ 2, b ^ 3)
            img.save(pieces[1], format="PNG")

            restored = td / "restored.bin"
            with self.assertRaises(RecoveryError):
                recover_file(input_dir=out, output=restored)
            self.assertFalse(restored.exists())

    def test_mixed_runs_fail(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            _make_random_file(src, 1024, seed=5)
            out1 = td / "out1"
            out2 = td / "out2"
            hide_file(input_path=src, output_dir=out1, generate=2)
            hide_file(input_path=src, output_dir=out2, generate=2)

            mixed = td / "mixed"
            mixed.mkdir()
            p1 = sorted(out1.glob("*.png"))[0]
            p2 = sorted(out2.glob("*.png"))[0]
            # copy into mixed dir
            (mixed / p1.name).write_bytes(p1.read_bytes())
            (mixed / p2.name).write_bytes(p2.read_bytes())

            restored = td / "restored.bin"
            with self.assertRaises(RecoveryError):
                recover_file(input_dir=mixed, output=restored)
            self.assertFalse(restored.exists())

    def test_minimum_two_pieces_enforced(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            _make_random_file(src, 100, seed=6)
            out = td / "out"
            with self.assertRaises(HideError):
                hide_file(input_path=src, output_dir=out, generate=1)
            with self.assertRaises(HideError):
                hide_file(input_path=src, output_dir=out, generate=0)

    def test_chunk_size_mode(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            original = _make_random_file(src, 10_000, seed=7)
            out = td / "out"
            # chunk-size 2K => 5 chunks; generate must match
            written = hide_file(input_path=src, output_dir=out, generate=5, chunk_size="2K")
            self.assertEqual(len(written), 5)
            restored_dir = td / "restored"
            restored_dir.mkdir()
            recovered = recover_file(input_dir=out, output=restored_dir)
            self.assertEqual(recovered.read_bytes(), original)

    def test_no_plaintext_metadata_in_carrier(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # distinctive filename that would be obvious if leaked
            src = td / "TOPSECRET_PAYROLL_2026_DO_NOT_LEAK.bin"
            _make_random_file(src, 4096, seed=8)
            out = td / "out"
            hide_file(input_path=src, output_dir=out, generate=3)

            needle_name = b"TOPSECRET_PAYROLL_2026_DO_NOT_LEAK"
            needle_magic = b"FBD1"  # internal magic must not appear as plaintext in embedded payload
            from fragile_by_design.stego import extract_bytes
            for p in out.glob("*.png"):
                raw_file = p.read_bytes()
                # sanity: filename must not appear in the file bytes either
                self.assertNotIn(needle_name, raw_file)
                # check the actual embedded LSB payload (not PNG-compressed bytes)
                with Image.open(p) as img:
                    payload = extract_bytes(img.copy())
                self.assertNotIn(needle_name, payload)
                self.assertNotIn(needle_magic, payload)

    def test_recover_to_explicit_file_path(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            original = _make_random_file(src, 777, seed=9)
            out = td / "out"
            hide_file(input_path=src, output_dir=out, generate=2)
            target = td / "somewhere" / "recovered.bin"
            recovered = recover_file(input_dir=out, output=target)
            self.assertEqual(recovered, target)
            self.assertEqual(target.read_bytes(), original)

    def test_recover_refuses_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            original = _make_random_file(src, 1024, seed=11)
            out = td / "out"
            hide_file(input_path=src, output_dir=out, generate=2)
            target = td / "recovered.bin"
            target.write_bytes(b"existing")

            with self.assertRaises(RecoveryError):
                recover_file(input_dir=out, output=target)
            self.assertEqual(target.read_bytes(), b"existing")

            recovered = recover_file(input_dir=out, output=target, force=True)
            self.assertEqual(recovered, target)
            self.assertEqual(target.read_bytes(), original)

    def test_cli_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "secret.bin"
            original = _make_random_file(src, 3000, seed=10)
            out = td / "out"
            restored_dir = td / "restored"
            restored_dir.mkdir()

            env = os.environ.copy()
            # ensure repo root is on PYTHONPATH
            repo = Path(__file__).resolve().parents[1]
            env["PYTHONPATH"] = str(repo) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

            r = subprocess.run(
                [sys.executable, "-m", "fragile_by_design", "hide", "-i", str(src), "-o", str(out), "--generate", "3"],
                cwd=str(repo), env=env, capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(len(list(out.glob("*.png"))), 3)

            r2 = subprocess.run(
                [sys.executable, "-m", "fragile_by_design", "recover", "-i", str(out), "-o", str(restored_dir)],
                cwd=str(repo), env=env, capture_output=True, text=True,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            recovered = restored_dir / "secret.bin"
            self.assertTrue(recovered.exists())
            self.assertEqual(recovered.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
