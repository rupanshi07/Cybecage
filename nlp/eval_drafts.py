r"""How good are the rule-based drafts? Compare them with YOUR human annotations.

Usage (project root):  python nlp\eval_drafts.py [export.json ...]
Only labels the rules can find without extra data are scored (CVE_ID, VERSION,
PATCH_VERSION, VULNERABILITY_TYPE, ATTACK_VECTOR). Exact span + label match.
recall = share of your spans the draft already contained (less work for you);
precision = share of draft spans you kept (fewer deletions).
"""
import json, sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prelabel as P

SCORED = ["CVE_ID", "VERSION", "PATCH_VERSION", "VULNERABILITY_TYPE", "ATTACK_VECTOR"]


def human_spans(task):
    anns = [a for a in task.get("annotations", []) if not a.get("was_cancelled")]
    if not anns:
        return None
    return {(r["value"]["labels"][0], r["value"]["start"], r["value"]["end"])
            for r in anns[-1].get("result", []) if r.get("type") == "labels"}


def evaluate(tasks, module=P):
    tp, fp, fn = Counter(), Counter(), Counter()
    n = 0
    for t in tasks:
        gold = human_spans(t)
        if gold is None:
            continue
        n += 1
        pred = set(module.resolve(module.candidates(t["data"]["text"], [])))
        for lab in SCORED:
            g = {x for x in gold if x[0] == lab}; p = {x for x in pred if x[0] == lab}
            tp[lab] += len(g & p); fp[lab] += len(p - g); fn[lab] += len(g - p)
    return n, tp, fp, fn


def report(n, tp, fp, fn, title=""):
    print(f"{title}tasks scored: {n}")
    print(f"{'label':<20}{'human':>7}{'draft':>7}{'recall':>9}{'precision':>11}")
    T = [0, 0, 0]
    for lab in SCORED:
        g, p = tp[lab] + fn[lab], tp[lab] + fp[lab]
        r = tp[lab] / g if g else float("nan"); pr = tp[lab] / p if p else float("nan")
        print(f"{lab:<20}{g:>7}{p:>7}{r:>9.2f}{pr:>11.2f}")
        T[0] += tp[lab]; T[1] += fp[lab]; T[2] += fn[lab]
    r = T[0] / (T[0] + T[2]) if T[0] + T[2] else float("nan")
    pr = T[0] / (T[0] + T[1]) if T[0] + T[1] else float("nan")
    print(f"{'ALL (scored)':<20}{T[0] + T[2]:>7}{T[0] + T[1]:>7}{r:>9.2f}{pr:>11.2f}")


if __name__ == "__main__":
    files = sys.argv[1:] or [str(P.ROOT / "data/annotation/export.json")]
    tasks = [t for f in files for t in json.loads(Path(f).read_text(encoding="utf-8"))]
    report(*evaluate(tasks))
