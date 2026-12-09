"""Merge many small OSV JSON files into one JSONL per ecosystem (HDFS-friendly).

Run from project root:  python scripts/consolidate_osv.py
Output: data/staged/osv/<ecosystem>.jsonl
Also prints a breakdown of advisory ID prefixes (GHSA, MAL, PYSEC, ...).
"""
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw" / "osv"
OUT = ROOT / "data" / "staged" / "osv"
OUT.mkdir(parents=True, exist_ok=True)

for eco_dir in sorted(p for p in RAW.iterdir() if p.is_dir()):
    prefixes, bad, n = Counter(), 0, 0
    with open(OUT / f"{eco_dir.name}.jsonl", "w", encoding="utf-8") as out:
        for fp in eco_dir.glob("*.json"):
            try:
                rec = json.loads(fp.read_text(encoding="utf-8"))
            except Exception:
                bad += 1
                continue
            rec["_ecosystem_dir"] = eco_dir.name
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            prefixes[str(rec.get("id", "?")).split("-")[0]] += 1
            n += 1
    print(f"{eco_dir.name}: {n} records, {bad} unreadable")
    print("  id prefixes:", dict(prefixes.most_common(8)))
