import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
GOOD_KEY = "k" * 40


def _import_config(extra_env):
    env = {k: v for k, v in os.environ.items() if k not in ("SECRET_KEY", "SECRET_KEY_FILE")}
    env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-c", "import config; print(len(config.SECRET_KEY))"],
        cwd=APP_DIR, env=env, capture_output=True, text=True,
    )


def test_startup_fails_without_secret_key():
    r = _import_config({})
    assert r.returncode != 0
    assert "SECRET_KEY" in r.stderr


def test_startup_fails_with_short_secret_key():
    r = _import_config({"SECRET_KEY": "too-short"})
    assert r.returncode != 0
    assert "too-short" not in r.stderr  # the secret value must not leak into errors


def test_secret_key_from_environment():
    r = _import_config({"SECRET_KEY": GOOD_KEY})
    assert r.returncode == 0 and r.stdout.strip() == "40"


def test_secret_key_from_file_is_stripped(tmp_path):
    f = tmp_path / "secret_key"
    f.write_text(GOOD_KEY + "\n")
    r = _import_config({"SECRET_KEY_FILE": str(f)})
    assert r.returncode == 0 and r.stdout.strip() == "40"


def test_no_credentials_left_in_source():
    banned = ["v3ry-s3cr3t", "Tr@cker2024", "sk-vt-prod-"]
    for path in APP_DIR.glob("*.py"):
        text = path.read_text()
        for needle in banned:
            assert needle not in text, f"{needle} found in {path.name}"
