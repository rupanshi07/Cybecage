r"""Split annotation tasks between team members: a shared overlap set + unique chunks.

Usage (project root):
  python nlp\split_tasks.py --tasks data\annotation\tasks_v3.json --members 4 --overlap 30 --per-member 90
Writes data/annotation/chunks/annotator1_tasks.json ... annotatorN_tasks.json
Every member annotates the SAME overlap tasks (used for agreement) plus their own unique tasks.
Tasks are already in random order, so a plain slice is an unbiased sample.
"""
import argparse, json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ap = argparse.ArgumentParser()
ap.add_argument("--tasks", default=str(ROOT / "data/annotation/tasks_v3.json"))
ap.add_argument("--members", type=int, default=4)
ap.add_argument("--overlap", type=int, default=30)
ap.add_argument("--per-member", type=int, default=90)
ap.add_argument("--out", default=str(ROOT / "data/annotation/chunks"))
a = ap.parse_args()

tasks = json.loads(Path(a.tasks).read_text(encoding="utf-8"))
need = a.overlap + a.members * a.per_member
if need > len(tasks):
    raise SystemExit(f"need {need} tasks but only {len(tasks)} available")
overlap = tasks[:a.overlap]
out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
for i in range(a.members):
    lo = a.overlap + i * a.per_member
    chunk = overlap + tasks[lo:lo + a.per_member]
    p = out / f"annotator{i + 1}_tasks.json"
    p.write_text(json.dumps(chunk, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{p.name}: {len(chunk)} tasks ({a.overlap} shared + {a.per_member} own)")
ids = lambda ts: {t["data"]["cve_id"] for t in ts}
print(f"unique CVEs overall: {len(ids(tasks[:need]))} | tasks left for later rounds: {len(tasks) - need}")
(out / "overlap_cve_ids.txt").write_text("\n".join(sorted(ids(overlap))), encoding="utf-8")
