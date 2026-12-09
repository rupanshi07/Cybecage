"""OSV bulk dumps per ecosystem (one zip of JSON files each)."""
import sys, zipfile
from tqdm import tqdm
from .common import RAW_DIR, get, write_manifest, sha256

BASE = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
DEFAULT_ECOSYSTEMS = ["npm", "PyPI", "Packagist"]


def download(eco: str):
    out_dir = RAW_DIR / "osv" / eco
    out_dir.mkdir(parents=True, exist_ok=True)
    url = BASE.format(eco=eco)
    zip_path = out_dir / "all.zip"
    r = get(url, stream=True, timeout=300)
    total = int(r.headers.get("content-length", 0))
    with open(zip_path, "wb") as f, tqdm(total=total, unit="B", unit_scale=True, desc=eco) as bar:
        for chunk in r.iter_content(1 << 20):
            f.write(chunk)
            bar.update(len(chunk))
    # Treat archive as untrusted: only extract flat .json members, no path tricks
    n = 0
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if name.endswith(".json") and "/" not in name and ".." not in name:
                (out_dir / name).write_bytes(z.read(name))
                n += 1
    write_manifest(out_dir, {"source": "osv", "ecosystem": eco, "url": url,
                             "records": n, "sha256": sha256(zip_path)})
    print(f"OSV {eco}: {n} advisories -> {out_dir}")


def main():
    for eco in (sys.argv[1:] or DEFAULT_ECOSYSTEMS):
        download(eco)


if __name__ == "__main__":
    main()
