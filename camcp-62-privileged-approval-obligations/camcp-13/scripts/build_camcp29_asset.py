"""Build Linux Lambda asset; requires internet/package index and Python pip.

Does not deploy AWS resources or print credentials.
"""
import argparse
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "dist" / "camcp29-interceptor"


def build():
    if DEST.exists():
        shutil.rmtree(DEST)
    DEST.mkdir(parents=True)
    subprocess.run([
        "python", "-m", "pip", "install", "--disable-pip-version-check",
        "--only-binary=:all:", "--platform=manylinux2014_x86_64",
        "--implementation=cp", "--python-version=3.12", "--abi=cp312",
        "--target", str(DEST), "PyJWT[crypto]>=2.9,<3"
    ], check=True)
    shutil.copytree(ROOT / "src" / "identity", DEST / "src" / "identity", dirs_exist_ok=True)
    shutil.copytree(ROOT / "src" / "gateway", DEST / "src" / "gateway", dirs_exist_ok=True)
    for name in ("src/__init__.py", "src/gateway/__init__.py", "src/identity/__init__.py"):
        p = DEST / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.touch(exist_ok=True)
    shutil.copytree(ROOT / "lambdas" / "gateway_interceptor", DEST / "lambdas" / "gateway_interceptor")
    (DEST / "lambdas" / "__init__.py").touch()
    print("CAMCP-29 Lambda asset created (do not commit dist/)")


if __name__ == "__main__":
    build()
