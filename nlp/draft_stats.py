r"""Sanity-check the generated drafts before importing them into Label Studio.

Usage (project root):  python nlp\draft_stats.py [path\to\tasks.json]
"""
import json, sys
from collections import Counter
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(__file__).resolve().parent.parent
path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data/annotation/tasks.json"
tasks = json.loads(path.read_text(encoding="utf-8"))

spans, with_label, by_pool = Counter(), Counter(), Counter()
for t in tasks:
    labs = [r["value"]["labels"][0] for r in t["predictions"][0]["result"]]
    spans.update(labs)
    with_label.update(set(labs))
    by_pool[t["data"].get("pool")] += 1

n = len(tasks)
print(f"tasks: {n}   pools: {dict(by_pool)}")
print(f"{'label':<20}{'draft spans':>12}{'tasks with it':>15}{'% of tasks':>12}")
for lab in ["CVE_ID", "VENDOR", "SOFTWARE", "PACKAGE", "VERSION", "PATCH_VERSION",
            "VULNERABILITY_TYPE", "ATTACK_VECTOR"]:
    print(f"{lab:<20}{spans[lab]:>12}{with_label[lab]:>15}{100 * with_label[lab] / n:>11.1f}%")
print("tasks with no draft at all:", sum(1 for t in tasks if not t["predictions"][0]["result"]))
years = Counter(t["data"].get("year") for t in tasks)
print("first 10 tasks, years:", [t["data"].get("year") for t in tasks[:10]], "(should look mixed)")
