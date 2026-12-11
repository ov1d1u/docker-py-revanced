"""Tests for the apkeep downloader's APKPure source."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import TYPE_CHECKING, Self, cast
from unittest import TestCase
from unittest.mock import patch

from src.config import RevancedConfig
from src.downloader.apkeep import Apkeep
from src.downloader.sources import APKEEP_APKPURE
from src.exceptions import DownloadError

if TYPE_CHECKING:
    from src.app import APP

GOOD = "3d7a1223019aa39d9ea0e3436ab7c0896bfb4fb679f4de5fe7c23f326c8f994a"
LIST_OUTPUT = (
    "Versions available for com.google.android.youtube on APKPure:\n"
    "| 20.26.46, 21.23.492, 21.35.442, 21.35.447, 21.37.42, 21.37.42-SECONDARY, 21.39.522\n"
)


def _config(temp_folder: Path) -> RevancedConfig:
    return cast("RevancedConfig", SimpleNamespace(temp_folder=temp_folder, temp_folder_name=str(temp_folder)))


def _app(compatible: set[str]) -> "APP":
    return cast(
        "APP",
        SimpleNamespace(
            app_name="youtube",
            package_name="com.google.android.youtube",
            download_source=APKEEP_APKPURE,
            signing_certs=[GOOD],
            compatible_versions=compatible,
            app_version="21.35.448",
        ),
    )


class _Process:
    """Popen double that writes the file apkeep would have downloaded."""

    def __init__(self: Self, output_file: Path) -> None:
        self.output_file = output_file
        self.stdout = [b"downloaded\n"]
        self.returncode = 0

    def wait(self: Self) -> int:
        self.output_file.write_bytes(b"PK")
        return self.returncode


class ApkeepApkpureTests(TestCase):
    """Version choice and download for the apkeep-apkpure source."""

    def test_parse_version_list_drops_suffixed_builds_and_sorts(self: Self) -> None:
        """Alternate -SECONDARY builds are dropped and versions sort oldest first."""
        versions = Apkeep.parse_version_list(LIST_OUTPUT)
        self.assertEqual(versions[0], "20.26.46")
        self.assertEqual(versions[-1], "21.39.522")
        self.assertNotIn("21.37.42-SECONDARY", versions)

    def test_pick_version_prefers_wanted(self: Self) -> None:
        """The recommended version is used when APKPure has it."""
        available = Apkeep.parse_version_list(LIST_OUTPUT)
        self.assertEqual(Apkeep.pick_version("21.35.447", available, {"21.35.447"}), "21.35.447")

    def test_pick_version_falls_back_to_newest_compatible(self: Self) -> None:
        """A missing version falls back to the newest compatible one on APKPure."""
        available = Apkeep.parse_version_list(LIST_OUTPUT)
        compatible = {"21.35.448", "21.30.216", "21.23.492", "20.26.46"}
        self.assertEqual(Apkeep.pick_version("21.35.448", available, compatible), "21.23.492")

    def test_pick_version_fails_without_compatible_version(self: Self) -> None:
        """No compatible version on APKPure is an error, not a silent pick."""
        with self.assertRaises(DownloadError):
            Apkeep.pick_version("1.0", ["2.0"], {"1.0", "1.1"})

    def test_specific_version_downloads_fallback_and_records_it(self: Self) -> None:
        """The fallback version is downloaded and becomes the app version."""
        with TemporaryDirectory() as tmp_dir:
            temp_folder = Path(tmp_dir)
            app = _app({"21.35.448", "21.23.492"})
            listed = SimpleNamespace(returncode=0, stdout=LIST_OUTPUT, stderr="")
            process = _Process(temp_folder / "com.google.android.youtube@21.23.492.xapk")
            with (
                patch("src.downloader.apkeep.subprocess.run", return_value=listed),
                patch("src.downloader.apkeep.Popen", return_value=process) as popen,
                patch("src.downloader.apkeep.verify_download") as verify,
            ):
                file_name, dl = Apkeep(_config(temp_folder)).specific_version(app, "21.35.448")

        self.assertEqual(file_name, "com.google.android.youtube@21.23.492.xapk")
        self.assertEqual(app.app_version, "21.23.492")
        self.assertIn("apk-pure", popen.call_args.args[0])
        self.assertIn("acknowledge_dangers=true", popen.call_args.args[0])
        self.assertEqual(verify.call_args.args[1], {GOOD})
        self.assertEqual(dl, "apkeep://apk-pure/com.google.android.youtube@21.23.492")

    def test_latest_version_uses_newest_listed(self: Self) -> None:
        """Latest downloads the newest version APKPure lists."""
        with TemporaryDirectory() as tmp_dir:
            temp_folder = Path(tmp_dir)
            app = _app(set())
            listed = SimpleNamespace(returncode=0, stdout=LIST_OUTPUT, stderr="")
            process = _Process(temp_folder / "com.google.android.youtube@21.39.522.apk")
            with (
                patch("src.downloader.apkeep.subprocess.run", return_value=listed),
                patch("src.downloader.apkeep.Popen", return_value=process),
                patch("src.downloader.apkeep.verify_download"),
            ):
                file_name, _ = Apkeep(_config(temp_folder)).latest_version(app)

        self.assertEqual(file_name, "com.google.android.youtube@21.39.522.apk")
        self.assertEqual(app.app_version, "21.39.522")

    def test_download_refused_without_signing_certs(self: Self) -> None:
        """Without <APP>_SIGNING_CERTS nothing is downloaded from APKPure."""
        with TemporaryDirectory() as tmp_dir:
            app = _app(set())
            app.signing_certs = []
            with patch("src.downloader.apkeep.Popen") as popen, self.assertRaises(DownloadError):
                Apkeep(_config(Path(tmp_dir)))._run_apkeep_apkpure(app, "21.23.492")  # noqa: SLF001
        popen.assert_not_called()

    def test_failed_verification_deletes_download(self: Self) -> None:
        """A download that fails the signature check is removed so it is never reused."""
        with TemporaryDirectory() as tmp_dir:
            temp_folder = Path(tmp_dir)
            target = temp_folder / "com.google.android.youtube@21.23.492.apk"
            with (
                patch("src.downloader.apkeep.Popen", return_value=_Process(target)),
                patch("src.downloader.apkeep.verify_download", side_effect=DownloadError("bad")),
                self.assertRaises(DownloadError),
            ):
                Apkeep(_config(temp_folder))._run_apkeep_apkpure(_app(set()), "21.23.492")  # noqa: SLF001
            self.assertFalse(target.exists())
