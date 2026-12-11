"""Apkeep Downloader Class."""

import subprocess
import zipfile
from subprocess import PIPE, Popen
from time import perf_counter
from typing import Any, Self

from loguru import logger
from packaging.version import InvalidVersion, Version

from src.app import APP
from src.downloader.download import Downloader
from src.downloader.signature import normalize_digest, verify_download
from src.downloader.sources import APKEEP_APKPURE
from src.exceptions import DownloadError

GOOGLE_PLAY = "google-play"
APK_PURE = "apk-pure"
# Listing versions is one small API call; downloads themselves are not bounded by this.
LIST_VERSIONS_TIMEOUT_S = 120


class Apkeep(Downloader):
    """Apkeep-based Downloader (Google Play, or APKPure for the apkeep-apkpure source)."""

    @staticmethod
    def _store(app: APP) -> str:
        """Return the apkeep download source for this app's DL_SOURCE."""
        return APK_PURE if getattr(app, "download_source", "") == APKEEP_APKPURE else GOOGLE_PLAY

    def _run_apkeep(self: Self, package_name: str) -> str:
        """Run apkeep CLI to fetch the latest APK from Google Play and return the downloaded file name."""
        email = self.config.env.str("APKEEP_EMAIL")
        token = self.config.env.str("APKEEP_TOKEN")

        if not email or not token:
            msg = "APKEEP_EMAIL and APKEEP_TOKEN must be set in environment."
            raise DownloadError(msg)

        file_name = f"{package_name}.apk"
        file_path = self.config.temp_folder / file_name
        folder_path = self.config.temp_folder / package_name
        zip_path = self.config.temp_folder / f"{package_name}.zip"

        # If already downloaded, return it
        if file_path.exists():
            logger.debug(f"{file_name} already downloaded.")
            return file_name
        if zip_path.exists():
            logger.debug(f"{zip_path.name} already zipped and exists.")
            return zip_path.name

        # Build apkeep command
        cmd = [
            "apkeep",
            "-a",
            package_name,
            "-d",
            GOOGLE_PLAY,
            "-e",
            email,
            "-t",
            token,
            "-o",
            "split_apk=true",
            self.config.temp_folder_name,
        ]
        # Keep the exact execution command separate from the log-safe command so credentials never reach CI logs.
        safe_cmd = [*cmd]
        safe_cmd[6] = "<redacted-email>"
        safe_cmd[8] = "<redacted-token>"
        logger.debug(f"Running command: {safe_cmd}")
        self._execute(cmd, package_name)

        if file_path.exists():
            return file_name
        if folder_path.exists() and folder_path.is_dir():
            # Zip the folder
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
                for file in folder_path.rglob("*"):
                    arcname = file.relative_to(self.config.temp_folder)
                    zipf.write(file, arcname)
            logger.debug(f"Zipped {folder_path} to {zip_path}")
            return zip_path.name
        msg = "APK file or folder not found after apkeep execution."
        raise DownloadError(msg)

    def _run_apkeep_apkpure(self: Self, app: APP, version: str) -> str:
        """Download one exact version from APKPure and verify its signature.

        apkeep saves it as <package>@<version>.apk or .xapk. APKPure has been caught serving
        modified apps, so the download is only used if every APK in it passes apksigner and is
        signed by one of <APP>_SIGNING_CERTS; otherwise it is deleted and the build fails.
        """
        allowed = {normalize_digest(d) for d in getattr(app, "signing_certs", []) if d.strip()}
        if not allowed:
            msg = (
                f"{app.app_name.upper()}_SIGNING_CERTS is not set. APKPure downloads are only used "
                "when their signing certificate (SHA-256) matches one listed there."
            )
            raise DownloadError(msg)

        package_name = app.package_name
        stem = f"{package_name}@{version}"
        candidates = [f"{stem}.apk", f"{stem}.xapk"]
        file_name = next((n for n in candidates if self.config.temp_folder.joinpath(n).exists()), "")
        if file_name:
            logger.debug(f"{file_name} already downloaded.")
        else:
            # apkeep refuses APKPure without this; the signature check below is what makes it acceptable.
            cmd = ["apkeep", "-a", stem, "-d", APK_PURE, "-o", "acknowledge_dangers=true", self.config.temp_folder_name]
            logger.debug(f"Running command: {cmd}")
            self._execute(cmd, package_name)
            file_name = next((n for n in candidates if self.config.temp_folder.joinpath(n).exists()), "")
            if not file_name:
                msg = f"apkeep reported success but no APK for {stem} was found."
                raise DownloadError(msg)

        path = self.config.temp_folder.joinpath(file_name)
        try:
            verify_download(path, allowed)
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return file_name

    @staticmethod
    def _execute(cmd: list[str], package_name: str) -> None:
        """Run an apkeep download command, streaming its output to the debug log."""
        start = perf_counter()
        process = Popen(cmd, stdout=PIPE)
        output = process.stdout
        if not output:
            msg = "Failed to send request for patching."
            raise DownloadError(msg)
        for line in output:
            logger.debug(line.decode(), flush=True, end="")
        process.wait()
        if process.returncode != 0:
            msg = f"Command failed with exit code {process.returncode} for app {package_name}"
            raise DownloadError(msg)
        logger.info(f"Downloading completed for app {package_name} in {perf_counter() - start:.2f} seconds.")

    @staticmethod
    def _sort_key(version: str) -> Version:
        """Sort key for app versions; unparsable ones sort first."""
        try:
            return Version(version)
        except InvalidVersion:
            return Version("0")

    @staticmethod
    def parse_version_list(output: str) -> list[str]:
        """Parse `apkeep -l` output into plain versions, oldest first.

        apkeep prints ``| 1.0, 1.1, 1.1-SECONDARY``. Suffixed entries are alternate builds of a version
        that is also listed plainly, so they are dropped.
        """
        versions: set[str] = set()
        for line in output.splitlines():
            if not line.startswith("|"):
                continue
            for raw in line.lstrip("| ").split(","):
                candidate = raw.strip()
                if candidate and "-" not in candidate:
                    versions.add(candidate)
        return sorted(versions, key=Apkeep._sort_key)

    def _apkpure_versions(self: Self, package_name: str) -> list[str]:
        """Return the versions APKPure offers for a package, oldest first."""
        result = subprocess.run(
            ["apkeep", "-l", "-a", package_name, "-d", APK_PURE],
            capture_output=True,
            text=True,
            timeout=LIST_VERSIONS_TIMEOUT_S,
            check=False,
        )
        versions = self.parse_version_list(result.stdout)
        if result.returncode != 0 or not versions:
            detail = result.stderr.strip() or result.stdout.strip()
            msg = f"Could not list APKPure versions for {package_name}: {detail}"
            raise DownloadError(msg)
        return versions

    @staticmethod
    def pick_version(wanted: str, available: list[str], compatible: set[str]) -> str:
        """Choose what to download: the wanted version, else the newest compatible one APKPure has."""
        if wanted in available:
            return wanted
        fallback = sorted(compatible.intersection(available), key=Apkeep._sort_key)
        if not fallback:
            msg = (
                f"APKPure has neither {wanted} nor any other version the patches support "
                f"({', '.join(sorted(compatible, key=Apkeep._sort_key)) or 'none listed'})."
            )
            raise DownloadError(msg)
        return fallback[-1]

    def specific_version(self: Self, app: APP, version: str) -> tuple[str, str]:
        """Download a specific version; only the APKPure source can do this."""
        if self._store(app) != APK_PURE:
            msg = "apkeep with Google Play can only fetch the latest version; set <APP>_VERSION=latest."
            raise DownloadError(msg)
        chosen = self.pick_version(version, self._apkpure_versions(app.package_name), app.compatible_versions)
        if chosen != version:
            logger.warning(
                f"APKPure does not have {app.package_name} {version}; "
                f"using {chosen}, the newest version the patches support that it has.",
            )
            # The output file name and updates.json record the version actually patched.
            app.app_version = chosen
        file_name = self._run_apkeep_apkpure(app, chosen)
        logger.info(f"Got file name as {file_name}")
        return file_name, f"apkeep://{APK_PURE}/{app.package_name}@{chosen}"

    def latest_version(self: Self, app: APP, **kwargs: Any) -> tuple[str, str]:
        """Download the latest version via Apkeep."""
        if self._store(app) == APK_PURE:
            latest = self._apkpure_versions(app.package_name)[-1]
            app.app_version = latest
            file_name = self._run_apkeep_apkpure(app, latest)
            logger.info(f"Got file name as {file_name}")
            return file_name, f"apkeep://{APK_PURE}/{app.package_name}@{latest}"
        file_name = self._run_apkeep(app.package_name)
        logger.info(f"Got file name as {file_name}")
        return file_name, f"apkeep://{GOOGLE_PLAY}/{app.package_name}"
