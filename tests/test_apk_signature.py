"""Tests for the APK signature check used on APKPure downloads."""

import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Self
from unittest import TestCase
from unittest.mock import patch

from src.downloader.signature import normalize_digest, parse_signer_digests, verify_download
from src.exceptions import DownloadError

OLD = "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a"
NEW = "5aad2bee6db95d17e05a08d7d1e64c10a1511879154483916b6ae6c7fd9cb0c6"
STAMP = "3257d599a49d2c961a471ca9843f59d341a405884583fc087df4237b733bbd6d"
EVIL = "ff" * 32


def _certs(*digests: str) -> str:
    lines = [f"Signer (minSdkVersion=24) certificate SHA-256 digest: {d}" for d in digests]
    lines.append(f"Source Stamp Signer certificate SHA-256 digest: {STAMP}")
    return "\n".join(lines) + "\n"


def _ok(stdout: str) -> SimpleNamespace:
    return SimpleNamespace(returncode=0, stdout=stdout, stderr="")


def _write_apk(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", "x")
    return path


def _write_xapk(path: Path, members: list[str]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("manifest.json", "{}")
        for member in members:
            archive.writestr(member, "apk")
    return path


class SignatureTests(TestCase):
    """apksigner output parsing and the accept/reject rules."""

    def test_parse_skips_source_stamp(self: Self) -> None:
        """Only real signers count; the Play source stamp is not a signer."""
        self.assertEqual(parse_signer_digests(_certs(OLD, NEW)), {OLD, NEW})

    def test_normalize_digest(self: Self) -> None:
        """Colon-separated, upper-case fingerprints compare equal to apksigner's form."""
        self.assertEqual(normalize_digest("3D:7A:12" + OLD[6:].upper()), OLD)

    def test_apk_with_rotated_keys_passes(self: Self) -> None:
        """Both certificates of a rotated key are accepted when both are allowed."""
        with TemporaryDirectory() as tmp:
            apk = _write_apk(Path(tmp) / "a.apk")
            with patch("src.downloader.signature.subprocess.run", return_value=_ok(_certs(OLD, NEW))):
                verify_download(apk, {OLD, NEW})

    def test_unexpected_certificate_rejected(self: Self) -> None:
        """Any signer outside the allowed set rejects the APK."""
        with TemporaryDirectory() as tmp:
            apk = _write_apk(Path(tmp) / "a.apk")
            with (
                patch("src.downloader.signature.subprocess.run", return_value=_ok(_certs(OLD, EVIL))),
                self.assertRaises(DownloadError),
            ):
                verify_download(apk, {OLD, NEW})

    def test_invalid_signature_rejected(self: Self) -> None:
        """A failed apksigner check (contents changed after signing) rejects the APK."""
        with TemporaryDirectory() as tmp:
            apk = _write_apk(Path(tmp) / "a.apk")
            failed = SimpleNamespace(returncode=1, stdout="", stderr="DOES NOT VERIFY\nERROR: digest mismatch")
            with (
                patch("src.downloader.signature.subprocess.run", return_value=failed),
                self.assertRaises(DownloadError),
            ):
                verify_download(apk, {OLD})

    def test_every_split_in_bundle_is_checked(self: Self) -> None:
        """One bad split rejects the whole bundle, and every split is passed to apksigner."""
        with TemporaryDirectory() as tmp:
            xapk = _write_xapk(Path(tmp) / "a.xapk", ["base.apk", "config.en.apk", "config.xxhdpi.apk"])
            results = [_ok(_certs(OLD)), _ok(_certs(OLD)), _ok(_certs(EVIL))]
            with (
                patch("src.downloader.signature.subprocess.run", side_effect=results) as run,
                self.assertRaises(DownloadError),
            ):
                verify_download(xapk, {OLD})
        self.assertEqual(run.call_count, 3)

    def test_bundle_passes_when_all_splits_verify(self: Self) -> None:
        """A bundle whose splits are all validly signed by allowed certificates passes."""
        with TemporaryDirectory() as tmp:
            xapk = _write_xapk(Path(tmp) / "a.xapk", ["base.apk", "config.en.apk"])
            with patch("src.downloader.signature.subprocess.run", return_value=_ok(_certs(OLD))):
                verify_download(xapk, {OLD})
