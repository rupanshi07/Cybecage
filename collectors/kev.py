"""CISA Known Exploited Vulnerabilities (single JSON file)."""
import json
from .common import RAW_DIR, get, write_manifest, sha256

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def main():
    out_dir = RAW_DIR / "cisa_kev"
    out_dir.mkdir(parents=True, exist_ok=True)
    r = get(URL)
    data = r.json()
    out = out_dir / "kev.json"
    out.write_text(json.dumps(data), encoding="utf-8")
    count = len(data.get("vulnerabilities", []))
    write_manifest(out_dir, {"source": "cisa_kev", "url": URL, "file": out.name,
                             "records": count, "sha256": sha256(out),
                             "catalog_version": data.get("catalogVersion")})
    print(f"KEV: {count} records -> {out}")


if __name__ == "__main__":
    main()
