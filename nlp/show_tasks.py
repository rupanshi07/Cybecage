r"""Print annotation tasks N..M (same order as Label Studio) with their draft labels.

Usage (project root):
    python nlp\show_tasks.py 1 25                       # print tasks 1 to 25
    python nlp\show_tasks.py 1 25 --out data\annotation\batch1.txt    # save as a UTF-8 text file
Optional: a third positional argument or --file chooses another tasks.json.
"""
import argparse, json, sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(__file__).resolve().parent.parent

ap = argparse.ArgumentParser()
ap.add_argument("start", type=int, nargs="?", default=1)
ap.add_argument("end", type=int, nargs="?", default=None)
ap.add_argument("path", nargs="?", default=None)
ap.add_argument("--file", default=None)
ap.add_argument("--out", default=None, help="write to this UTF-8 text file instead of printing")
a = ap.parse_args()

src = Path(a.file or a.path) if (a.file or a.path) else ROOT / "data" / "annotation" / "tasks.json"
tasks = json.loads(src.read_text(encoding="utf-8"))
end = a.end if a.end is not None else a.start + 9

lines = []
for i in range(a.start - 1, min(end, len(tasks))):
    t = tasks[i]
    drafts = "; ".join(f"{r['value']['labels'][0]}={r['value']['text']!r}"
                       for r in t["predictions"][0]["result"])
    lines += [f"[{i + 1}] {t['data'].get('cve_id')}", t["data"]["text"],
              "DRAFTS: " + (drafts or "(none)"), ""]
out = "\n".join(lines)
if a.out:
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(out, encoding="utf-8")
    print(f"wrote {min(end, len(tasks)) - a.start + 1} tasks -> {a.out}")
else:
    print(out)
