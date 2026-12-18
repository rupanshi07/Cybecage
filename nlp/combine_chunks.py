r"""Build the next annotation round from the UNIQUE (non-shared) tasks of other members' chunks.

Usage (project root):
  python nlp\combine_chunks.py --chunks 2 3 4 --exclude data\annotation\export.json data\annotation\export_v2.json data\annotation\export_a1.json
Reads  data/annotation/chunks/annotatorN_tasks.json  (first --skip tasks are the shared ones: skipped)
Writes data/annotation/round4_chunkN.json (one file per chunk) and round4_all.json.
CVEs that are already annotated in the given exports are left out.
"""
import argparse, json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser()
ap.add_argument("--chunks", nargs="+", type=int, default=[2, 3, 4])
ap.add_argument("--skip", type=int, default=30, help="number of shared tasks at the start of each chunk")
ap.add_argument("--exclude", nargs="*", default=[], help="Label Studio exports whose annotated CVEs are skipped")
ap.add_argument("--prefix", default="round4")
ap.add_argument("--in-dir", default=str(ROOT / "data/annotation/chunks"))
ap.add_argument("--out-dir", default=str(ROOT / "data/annotation"))
a = ap.parse_args()

done = set()
for f in a.exclude:
    for t in json.loads(Path(f).read_text(encoding="utf-8")):
        if t.get("annotations") and t["data"].get("cve_id"):
            done.add(t["data"]["cve_id"])
out, allt = Path(a.out_dir), []
for n in a.chunks:
    tasks = json.loads((Path(a.in_dir) / f"annotator{n}_tasks.json").read_text(encoding="utf-8"))[a.skip:]
    keep = [t for t in tasks if t["data"]["cve_id"] not in done]
    (out / f"{a.prefix}_chunk{n}.json").write_text(json.dumps(keep, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"chunk {n}: {len(tasks)} unique tasks, {len(tasks) - len(keep)} already annotated -> {len(keep)} written")
    allt += keep
(out / f"{a.prefix}_all.json").write_text(json.dumps(allt, ensure_ascii=False, indent=1), encoding="utf-8")
print(f"total {len(allt)} tasks, {len({t['data']['cve_id'] for t in allt})} unique CVEs -> {a.prefix}_all.json")
