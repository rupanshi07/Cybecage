"""Convert a Label Studio JSON export to BIO token data with CVE-grouped splits.

Export in Label Studio: project page -> Export -> format "JSON" (not JSON-MIN)
Save as data/annotation/export.json, then from project root:
    python nlp/ls_to_bio.py
Outputs: data/annotation/bio/{train,validation,test}.jsonl  (+ printed statistics)
Each line: {cve_id, text, tokens, ner_tags, offsets}
"""
import argparse, json, random, re, sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LABELS = ["CVE_ID", "VENDOR", "SOFTWARE", "PACKAGE", "VERSION",
          "PATCH_VERSION", "VULNERABILITY_TYPE", "ATTACK_VECTOR"]
# keeps technical tokens whole: 2.4.1, laravel/framework, CVE-2026-1234, foo_bar
TOKEN_RE = re.compile(r"[A-Za-z0-9_]+(?:[.\-/:][A-Za-z0-9_]+)*|\S")


def tokenize(text, cut_points):
    """Regex tokens, additionally split wherever an annotated span boundary falls inside a token."""
    toks = []
    for m in TOKEN_RE.finditer(text):
        s, e = m.span()
        cuts = sorted(c for c in cut_points if s < c < e)
        edges = [s] + cuts + [e]
        toks += [(edges[i], edges[i + 1]) for i in range(len(edges) - 1)]
    return toks


def pick_annotation(task, annotator):
    anns = [a for a in task.get("annotations", []) if not a.get("was_cancelled")]
    if annotator is not None:
        anns = [a for a in anns if str(a.get("completed_by")) == str(annotator)]
    return anns[-1] if anns else None   # latest


def convert(task, annotation, stats, keep_ambiguous):
    text = task["data"]["text"]
    spans, flags = [], set()
    for r in annotation.get("result", []):
        if r.get("type") == "choices":
            flags.update(r["value"].get("choices", []))
        elif r.get("type") == "labels":
            v = r["value"]
            lab = v["labels"][0]
            if lab not in LABELS:
                stats["unknown_label"] += 1
                continue
            if text[v["start"]:v["end"]] != v.get("text", text[v["start"]:v["end"]]):
                stats["offset_mismatch"] += 1
                continue
            spans.append((v["start"], v["end"], lab))
    if "Ambiguous text" in flags and not keep_ambiguous:
        stats["dropped_ambiguous"] += 1
        return None
    spans.sort()
    clean, last_end = [], -1
    for s, e, lab in spans:                      # overlapping spans are not valid BIO
        if s < last_end:
            stats["overlap_dropped"] += 1
            continue
        clean.append((s, e, lab)); last_end = e
    if not clean:
        stats["no_entities"] += 1
        stats["no_entities_ids"] = stats.get("no_entities_ids", []) + [task["data"].get("cve_id")]
    cuts = {p for s, e, _ in clean for p in (s, e)}
    toks = tokenize(text, cuts)
    tags = ["O"] * len(toks)
    for s, e, lab in clean:
        idx = [i for i, (ts, te) in enumerate(toks) if ts >= s and te <= e]
        for n, i in enumerate(idx):
            tags[i] = ("B-" if n == 0 else "I-") + lab
        stats["entities_" + lab] += 1 if idx else 0
    return {"cve_id": task["data"].get("cve_id"), "text": text,
            "tokens": [text[s:e] for s, e in toks], "ner_tags": tags,
            "offsets": [[s, e] for s, e in toks]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", nargs="+", default=[str(ROOT / "data/annotation/export.json")],
                    help="one or more Label Studio JSON exports (e.g. several projects)")
    ap.add_argument("--out", default=str(ROOT / "data/annotation/bio"))
    ap.add_argument("--annotator", default=None, help="Label Studio user id (default: latest annotation)")
    ap.add_argument("--keep-ambiguous", action="store_true")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--train-only", nargs="*", default=[],
                    help="CVE ids always placed in the train split (e.g. an outlier record with dozens of CVE ids)")
    a = ap.parse_args()

    tasks = [t for f in a.export for t in json.loads(Path(f).read_text(encoding="utf-8"))]
    stats, rows, multi = Counter(), [], 0
    for t in tasks:
        ann = pick_annotation(t, a.annotator)
        if ann is None:
            stats["not_annotated"] += 1
            continue
        multi += len([x for x in t["annotations"] if not x.get("was_cancelled")]) > 1
        row = convert(t, ann, stats, a.keep_ambiguous)
        if row:
            rows.append(row)

    by_cve = {}                                   # same CVE in two exports: keep the later one
    for r in rows:
        by_cve[r["cve_id"] or id(r)] = r
    if len(by_cve) < len(rows):
        print(f"note: {len(rows) - len(by_cve)} duplicate CVE record(s) merged")
    rows = list(by_cve.values())

    groups = defaultdict(list)                    # one CVE = one group: never split across sets
    for r in rows:
        groups[r["cve_id"]].append(r)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    ids = sorted(groups)
    # Split assignments are STABLE: a CVE keeps its split when more data is added later.
    ap_path = out / "split_assignments.json"
    assigned = {}
    if ap_path.exists():
        assigned = json.loads(ap_path.read_text(encoding="utf-8"))
    else:   # bootstrap from existing split files so an already-published data version stays valid
        for name in ("train", "validation", "test"):
            f = out / f"{name}.jsonl"
            if f.exists():
                for line in f.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        assigned[json.loads(line)["cve_id"]] = name
    pin = set(a.train_only)
    new = [i for i in ids if i not in assigned]
    random.Random(a.seed).shuffle(new)
    target = {"train": 0.70, "validation": 0.15, "test": 0.15}
    counts = Counter(assigned[i] for i in ids if i in assigned)
    for i in new:
        sp = "train" if i in pin else max(target, key=lambda k: target[k] * len(ids) - counts[k])
        assigned[i] = sp
        counts[sp] += 1
    split_of = {i: assigned[i] for i in ids}
    ap_path.write_text(json.dumps(dict(sorted(assigned.items())), indent=1), encoding="utf-8")
    print(f"split assignments: {len(ids) - len(new)} kept, {len(new)} new"
          + (f" | pinned to train: {sorted(pin & set(ids))}" if pin & set(ids) else ""))
    per = defaultdict(list)
    for i in ids:
        per[split_of[i]] += groups[i]
    for name in ("train", "validation", "test"):
        with open(out / f"{name}.jsonl", "w", encoding="utf-8") as f:
            for r in per[name]:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"tasks in export: {len(tasks)} | usable records: {len(rows)} | "
          f"tasks with >1 annotation: {multi}")
    print("skipped/dropped:", {k: v for k, v in stats.items() if not k.startswith("entities_") and k != "no_entities_ids"})
    if stats.get("no_entities"):
        print(f"WARNING: {stats['no_entities']} annotated record(s) contain NO entity at all - possibly submitted empty by mistake: "
              f"{stats.get('no_entities_ids')}")
    print(f"{'split':<11}{'records':>8}" + "".join(f"{l[:9]:>11}" for l in LABELS))
    for name in ("train", "validation", "test"):
        c = Counter(t[2:] for r in per[name] for t in r["ner_tags"] if t.startswith("B-"))
        print(f"{name:<11}{len(per[name]):>8}" + "".join(f"{c[l]:>11}" for l in LABELS))
    if len(ids) < 20:
        print("NOTE: very few records; splits are only meaningful with a few hundred.", file=sys.stderr)


if __name__ == "__main__":
    main()
