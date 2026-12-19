"""Nothing tracked by git is a key file, an .env file or a private key."""

import re
import subprocess
from pathlib import Path, PurePosixPath

import pytest

ROOT = Path(__file__).resolve().parents[2]

# Built from parts so that this file does not match itself.
PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE " + rb"KEY( BLOCK)?-----")
# A line of an FMON key file: key_id:base64 of 32 bytes.
FMON_KEY = re.compile(rb"^[0-9a-f]{8}:[A-Za-z0-9+/]{43}=\s*$", re.M)


def tracked():
    if not (ROOT / ".git").exists():  # the test image has no .git
        pytest.skip("not a git checkout")
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True)
    return [name for name in out.stdout.decode("utf-8").split("\0") if name]


def forbidden_name(name):
    path = PurePosixPath(name)
    if path.name == ".env.example":
        return False
    return (
        path.name == ".env"
        or path.name.startswith(".env.")
        or path.suffix in {".key", ".pem", ".p12", ".pfx"}
        or "secrets" in path.parts[:-1]
    )


def test_no_key_or_env_files():
    assert [name for name in tracked() if forbidden_name(name)] == []


def test_no_key_material_in_tracked_files():
    found = []
    for name in tracked():
        path = ROOT / name
        if not path.is_file():
            continue
        content = path.read_bytes()
        if PRIVATE_KEY.search(content) or FMON_KEY.search(content):
            found.append(name)
    assert found == []


@pytest.mark.parametrize(
    "name", [".env", "deploy/.env.production", "secrets/fmon.key", "a/server.pem"]
)
def test_the_name_check_catches(name):
    assert forbidden_name(name)


def test_the_content_checks_catch():
    assert PRIVATE_KEY.search(b"-----BEGIN OPENSSH PRIVATE " + b"KEY-----")
    assert FMON_KEY.search(b"0123abcd:" + b"A" * 43 + b"=\n")
