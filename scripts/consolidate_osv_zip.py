"""Fast version: build one JSONL per ecosystem straight from OSV all.zip files.

Run from project root:  python scripts\consolidate_osv_zip.py
Input : data/raw/osv/<eco>/all.zip   (kept by collectors/osv.py)
Output: data/staged/osv/<eco>.jsonl  (+ id-prefix breakdown)
"""
import json
import zipfile
from collections import Counter
from pathlib import Path
from tqdm import tqdm

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw" / "osv"
OUT = ROOT / "data" / "staged" / "osv"
OUT.mkdir(parents=True, exist_ok=True)

for eco_dir in sorted(p for p in RAW.iterdir() if p.is_dir()):
    zp = eco_dir / "all.zip"
    if not zp.exists():
        print(f"{eco_dir.name}: all.zip missing, skipped")
        continue
    prefixes, bad, n = Counter(), 0, 0
    with zipfile.ZipFile(zp) as z, open(OUT / f"{eco_dir.name}.jsonl", "w", encoding="utf-8") as out:
        names = [x for x in z.namelist() if x.endswith(".json")]
        for name in tqdm(names, desc=eco_dir.name, unit="rec"):
            try:
                rec = json.loads(z.read(name))
            except Exception:
                bad += 1
                continue
            rec["_ecosystem_dir"] = eco_dir.name
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            prefixes[str(rec.get("id", "?")).split("-")[0]] += 1
            n += 1
    print(f"{eco_dir.name}: {n} records, {bad} unreadable")
    print("  id prefixes:", dict(prefixes.most_common(8)))
