"""Exercise the installed wheel on Linux and Windows x86-64 CI runners."""

from hashlib import sha256
import os
from pathlib import Path
import platform
import shutil
import tarfile
import tempfile
import unittest
import urllib.request
import zipfile


RELEASES = {
    "Linux": (
        ("FiloSottile/age", "v1.4.0", "age-v1.4.0-linux-amd64.tar.gz",
         "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd",
         ("age/age", "age/age-keygen")),
        ("rclone/rclone", "v1.76.0", "rclone-v1.76.0-linux-amd64.zip",
         "b00f00b3266c3764413afe599d3ec316f6f43b3e0ea8a0bc1d186d2133e46df7",
         ("rclone-v1.76.0-linux-amd64/rclone",)),
    ),
    "Windows": (
        ("FiloSottile/age", "v1.4.0", "age-v1.4.0-windows-amd64.zip",
         "127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f",
         ("age/age.exe", "age/age-keygen.exe")),
        ("rclone/rclone", "v1.76.0", "rclone-v1.76.0-windows-amd64.zip",
         "8b4fd2737ade4e70c057ef4a49deb7cffe94b0fb9d7587c189d149823f21a1dc",
         ("rclone-v1.76.0-windows-amd64/rclone.exe",)),
    ),
}


def install(folder, repo, tag, filename, digest, members):
    url = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
    path = folder / filename
    with urllib.request.urlopen(url, timeout=60) as response, path.open("xb") as out:
        checksum = sha256()
        while chunk := response.read(1024 * 1024):
            if out.tell() + len(chunk) > 128 * 1024 * 1024:
                raise ValueError("Unexpected archive size")
            checksum.update(chunk)
            out.write(chunk)
    if checksum.hexdigest() != digest:
        raise ValueError(f"Digest mismatch for {filename}")
    zipped = filename.endswith(".zip")
    with zipfile.ZipFile(path) if zipped else tarfile.open(path, "r:gz") as archive:
        read = archive.open if zipped else archive.extractfile
        for member in members:
            executable = folder / Path(member).name
            with read(member) as source, executable.open("xb") as destination:
                shutil.copyfileobj(source, destination)
            executable.chmod(0o700)


def main():
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        raise ValueError("Expected an x86-64 runner")
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        root = Path(folder).resolve()
        for release in RELEASES[platform.system()]:
            install(root, *release)
        os.environ["PATH"] = str(root)
        os.environ["TOINEX_TEST_RCLONE"] = str(root / ("rclone.exe" if os.name == "nt" else "rclone"))
        for tool in ("age", "age-keygen", "rclone"):
            binary = shutil.which(tool)
            if not binary or Path(binary).resolve().parent != root:
                raise RuntimeError(f"Missing pinned {tool}")
        suite = unittest.TestSuite()
        for name in ("test_backup_store.py", "test_backup_roundtrip.py"):
            tests = unittest.TestLoader().discover("tests", pattern=name)
            if not tests.countTestCases():
                raise RuntimeError(f"Missing tests in {name}")
            suite.addTests(tests)
        report = unittest.TextTestRunner(verbosity=2).run(suite)
        if report.skipped or not report.wasSuccessful():
            raise SystemExit(1)


if __name__ == "__main__":
    main()
