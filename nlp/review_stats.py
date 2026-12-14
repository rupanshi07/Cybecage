r"""How much did the human change the AI-assisted labels?  (review effort / sanity check)

Label Studio exports only prediction IDs, so the AI labels are read from the import files you gave it.

Usage (project root):
    python nlp\review_stats.py --ai data\annotation\batchA_ai_labels.json [more import files] ^
                               --export data\annotation\export_ai_A.json [more exports]
Per task (matched by CVE id) it compares the AI spans with the final human annotation
(exact span + label) and reports spans kept / removed-or-changed / added, per label.
~100% kept with zero edits is a hint that tasks may have been submitted without a careful review.
"""
import argparse, json
from collections import Counter
from pathlib import Path

LABELS = ["CVE_ID", "VENDOR", "SOFTWARE", "PACKAGE", "VERSION", "PATCH_VERSION", "VULNERABILITY_TYPE", "ATTACK_VECTOR"]


def spans(result):
    return {(r["value"]["labels"][0], r["value"]["start"], r["value"]["end"])
            for r in result if r.get("type") == "labels"}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ai", nargs="+", required=True, help="import files containing the AI labels")
    ap.add_argument("--export", nargs="+", required=True, help="Label Studio JSON exports (human annotations)")
    ap.add_argument("--show", action="store_true", help="list every changed task")
    a = ap.parse_args()

    ai = {}
    for f in a.ai:
        for t in load(f):
            ai[t["data"]["cve_id"]] = (t["data"]["text"], spans(t["predictions"][0]["result"]))

    kept, removed, added = Counter(), Counter(), Counter()
    n_tasks = n_changed = n_text_mismatch = 0
    for f in a.export:
        for t in load(f):
            anns = [x for x in t.get("annotations", []) if not x.get("was_cancelled")]
            cve = t["data"].get("cve_id")
            if not anns or cve not in ai:
                continue
            text, a_sp = ai[cve]
            if t["data"].get("text") != text:
                n_text_mismatch += 1
                continue
            h_sp = spans(anns[-1]["result"])
            n_tasks += 1
            if a_sp != h_sp:
                n_changed += 1
                if a.show:
                    print(f"changed: {cve}  removed/changed={sorted(text[s:e] + ' [' + l + ']' for l, s, e in a_sp - h_sp)}  "
                          f"added={sorted(text[s:e] + ' [' + l + ']' for l, s, e in h_sp - a_sp)}")
            for lab, s, e in a_sp & h_sp: kept[lab] += 1
            for lab, s, e in a_sp - h_sp: removed[lab] += 1
            for lab, s, e in h_sp - a_sp: added[lab] += 1
    if not n_tasks:
        print("No annotated tasks matched the AI import files (check the file names / CVE ids).")
        return
    print(f"tasks compared: {n_tasks} | tasks you changed: {n_changed} ({100 * n_changed / n_tasks:.0f}%)"
          + (f" | skipped (text differs): {n_text_mismatch}" if n_text_mismatch else ""))
    print(f"{'label':<20}{'AI spans':>9}{'kept':>7}{'removed/changed':>17}{'added by you':>14}")
    tk = tr = ta = 0
    for lab in LABELS:
        n = kept[lab] + removed[lab]
        print(f"{lab:<20}{n:>9}{kept[lab]:>7}{removed[lab]:>17}{added[lab]:>14}")
        tk += kept[lab]; tr += removed[lab]; ta += added[lab]
    print(f"{'ALL':<20}{tk + tr:>9}{tk:>7}{tr:>17}{ta:>14}")
    print(f"AI spans accepted unchanged: {100 * tk / max(1, tk + tr):.1f}% | human spans already present: {100 * tk / max(1, tk + ta):.1f}%")


if __name__ == "__main__":
    main()
