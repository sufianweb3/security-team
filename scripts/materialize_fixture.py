#!/usr/bin/env python3
"""Write fixtures/vulnapp/app/config.py, the one fixture file that is NOT committed.

It holds fake, scanner-detectable credentials (the secret-detection ground truth).
Committing them would trip repository secret scanning, so the values are assembled
here from fragments. An existing file is left untouched."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "fixtures" / "vulnapp" / "app" / "config.py"

FAKE = {
    "AWS_ACCESS_KEY_ID": "AKIA" + "Q7XJ2MPLR5TNV3KD",
    "DB_PASSWORD": "q8Vb" + "-Lm2#xRt9!pZ",
    "API_TOKEN": "tok_" + "9fK2mQ7xLp4Rz8Wn3Bv6",
}

BODY = '''import requests

# Intentionally insecure training fixture. Every value below is fake.
{assignments}


def rates():
    return requests.get("https://rates.example.com/v1", verify=False, timeout=5).json()
'''


def materialize() -> Path:
    if not TARGET.exists():
        lines = "\n".join(f'{name} = "{value}"' for name, value in FAKE.items())
        TARGET.parent.mkdir(parents=True, exist_ok=True)
        TARGET.write_text(BODY.format(assignments=lines), encoding="utf-8")
    return TARGET


if __name__ == "__main__":
    print(materialize())
