"""Check that a downloaded APK carries the app developer's own, valid signature."""

import re
import subprocess
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from loguru import logger

from src.exceptions import DownloadError

# apksigner prints one line per signer; "Source Stamp Signer" lines start differently and are skipped.
SIGNER_SHA256 = re.compile(r"^Signer\b.*certificate SHA-256 digest: ([0-9a-f]{64})\s*$", re.MULTILINE)
VERIFY_TIMEOUT_S = 300


def normalize_digest(digest: str) -> str:
    """Lower-case a SHA-256 fingerprint and drop the colons some tools print."""
    return digest.replace(":", "").strip().lower()


def parse_signer_digests(output: str) -> set[str]:
    """Return the SHA-256 digests of every signer certificate in `apksigner verify --print-certs` output."""
    return set(SIGNER_SHA256.findall(output))


def _check_one(apk: Path, allowed: set[str], label: str) -> None:
    """Verify one APK with apksigner and require all its signer certificates to be allowed."""
    try:
        result = subprocess.run(
            ["apksigner", "verify", "--print-certs", str(apk)],
            capture_output=True,
            text=True,
            timeout=VERIFY_TIMEOUT_S,
            check=False,
        )
    except FileNotFoundError as exc:
        msg = "apksigner is not installed, so the APK signature cannot be checked."
        raise DownloadError(msg) from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        msg = f"{label} failed signature verification: {detail[-1] if detail else 'no output'}"
        raise DownloadError(msg)
    digests = parse_signer_digests(result.stdout)
    if not digests:
        msg = f"apksigner printed no signer certificates for {label}."
        raise DownloadError(msg)
    unexpected = digests - allowed
    if unexpected:
        msg = f"{label} is signed by an unexpected certificate: {', '.join(sorted(unexpected))}"
        raise DownloadError(msg)


def verify_download(path: Path, allowed: set[str]) -> None:
    """Verify an .apk, or every APK inside an .xapk/.apks bundle, against the allowed certificates.

    Every APK must pass apksigner's full check (so its contents match its signature) and be signed
    only by certificates in `allowed`. A bundle with any split that fails is rejected as a whole.
    """
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if "AndroidManifest.xml" in names:
            _check_one(path, allowed, path.name)
            logger.info(f"{path.name}: signature verified.")
            return
        members = [n for n in names if n.endswith(".apk") and "/" not in n]
        if not members:
            msg = f"{path.name} contains no APK to verify."
            raise DownloadError(msg)
        with TemporaryDirectory(dir=path.parent) as tmp:
            for member in members:
                extracted = Path(archive.extract(member, tmp))
                _check_one(extracted, allowed, f"{path.name}:{member}")
    logger.info(f"{path.name}: signatures of all {len(members)} APKs verified.")
