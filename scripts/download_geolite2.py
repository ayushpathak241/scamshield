"""Download the free GeoLite2-City database from MaxMind over HTTPS.

Usage: python scripts/download_geolite2.py
Uses MAXMIND_ACCOUNT_ID / MAXMIND_LICENSE_KEY from .env (HTTP Basic auth).
Only the .mmdb file is read out of the archive; nothing else is extracted.
"""
import io
import sys
import tarfile
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import settings  # noqa: E402

URL = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"


def main() -> int:
    if not (settings.maxmind_account_id and settings.maxmind_license_key):
        print("Set MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY in .env first.")
        return 1
    # follow_redirects: MaxMind redirects to a signed storage URL.
    r = httpx.get(URL, auth=(settings.maxmind_account_id, settings.maxmind_license_key),
                  follow_redirects=True, timeout=120)
    if r.status_code != 200:
        print(f"Download failed: HTTP {r.status_code}. Check account ID / licence key.")
        return 1
    dest = Path(settings.geolite2_db_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tar:
        member = next((m for m in tar.getmembers() if m.name.endswith(".mmdb")), None)
        if member is None:
            print("No .mmdb file found in archive.")
            return 1
        dest.write_bytes(tar.extractfile(member).read())
    print(f"Saved {dest} ({dest.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
