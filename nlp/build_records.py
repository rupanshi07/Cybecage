"""Build Structured Threat Records (docs/INTERFACES.md) and store them in MongoDB.

Package names, version ranges, severity and KEV status come from the structured sources.
Only vulnerability type, vendor, software and attack vector come from the NER model.

    python nlp/build_records.py --model runs/ner/bert-base-cased/lr5e-5_seed3 --limit 20 --dry-run
    python nlp/build_records.py --model runs/ner/bert-base-cased/lr5e-5_seed3

Safe to re-run: records already built with the same model are skipped (--redo rebuilds them).
"""
import argparse, json
from pathlib import Path

from train_ner import ROOT, TAGS, encode, load_tokenizer   # sets USE_HUB_KERNELS before transformers
from ls_to_bio import tokenize

import torch
from transformers import AutoModelForTokenClassification

FIELDS = {"VULNERABILITY_TYPE": "vulnerability_type", "VENDOR": "vendor",
          "SOFTWARE": "software", "ATTACK_VECTOR": "attack_vector"}
CHUNK = 256


@torch.no_grad()
def extract(texts, model, tok, device):
    """For each text, a list of entities {label, text, start, end, confidence}."""
    offs = [tokenize(t, set()) for t in texts]
    rows = [{"tokens": [t[s:e] for s, e in o], "ner_tags": ["O"] * len(o)} for t, o in zip(texts, offs)]
    tags = [[("O", 0.0)] * len(o) for o in offs]
    feats = encode(rows, tok)
    for i in range(0, len(feats), 16):
        batch = feats[i:i + 16]
        x = tok.pad([f["x"] for f in batch], return_tensors="pt").to(device)
        with torch.autocast(device.type, enabled=device.type == "cuda"):
            prob, best = model(**x).logits.float().softmax(-1).max(-1)
        for j, f in enumerate(batch):
            for pos, w in enumerate(f["word_of"]):
                if w >= 0:
                    tags[f["rec"]][w] = (TAGS[int(best[j, pos])], float(prob[j, pos]))
    out = []
    for text, o, seq in zip(texts, offs, tags):
        ents, cur = [], None
        for (s, e), (tag, p) in zip(o, seq):
            if tag.startswith("B-"):
                cur = {"label": tag[2:], "start": s, "end": e, "p": [p]}
                ents.append(cur)
            elif cur and tag == "I-" + cur["label"]:
                cur["end"] = e
                cur["p"].append(p)
            else:
                cur = None
        out.append([{"label": c["label"], "text": text[c["start"]:c["end"]], "start": c["start"],
                     "end": c["end"], "confidence": round(sum(c["p"]) / len(c["p"]), 4)} for c in ents])
    return out


def make_record(row, ents, extraction):
    text = row.get("description")
    packages = [{"advisory_id": p["advisory_id"], "ecosystem": p["ecosystem"], "name": p["name"],
                 "ranges": json.loads(p.get("ranges_json") or "[]"),
                 "versions": p.get("versions") or [],
                 "fixed_versions": p.get("fixed_versions") or []} for p in row["packages"]]
    rec = {"_id": row["key"], "cve_id": row.get("cve_id"), "advisory_ids": row["advisory_ids"],
           "severity": row.get("severity") or row.get("osv_severity"),
           "cvss_score": row.get("cvss_score"), "cwe_ids": row.get("cwe_ids") or [],
           "description": text, "packages": packages, "is_kev": bool(row.get("is_kev")),
           "sources": (["NVD"] if text else []) + ["OSV"] + (["CISA KEV"] if row.get("is_kev") else []),
           "extraction": None, "evidence": [], "verified": False}
    for label, field in FIELDS.items():
        seen = {}
        for e in ents:
            if e["label"] == label:
                seen.setdefault(e["text"].lower(), e["text"])
        rec[field] = list(seen.values())
    if text:
        conf = [e["confidence"] for e in ents]
        rec["extraction"] = {**extraction,
                             "confidence": round(sum(conf) / len(conf), 4) if conf else None}
        rec["evidence"] = [{"field": FIELDS.get(e["label"], e["label"].lower()), "text": e["text"],
                            "start": e["start"], "end": e["end"], "confidence": e["confidence"]}
                           for e in ents]
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, help="checkpoint folder under runs/ner/")
    ap.add_argument("--input", default=str(ROOT / "data/records/input.jsonl"))
    ap.add_argument("--mongo-uri", default="mongodb://localhost:27017")
    ap.add_argument("--db", default="cybecage_db")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true", help="print 3 records, do not touch MongoDB")
    ap.add_argument("--redo", action="store_true")
    a = ap.parse_args()

    ckpt = Path(a.model).resolve()
    if not (ckpt / "config.json").exists():
        raise SystemExit(f"no model in {ckpt}")
    extraction = {"method": "ner", "model": ckpt.parent.name, "version": ckpt.name}

    with open(a.input, encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]
    if a.limit:
        rows = rows[:a.limit]

    coll = None
    if not a.dry_run:
        from pymongo import MongoClient, ReplaceOne
        client = MongoClient(a.mongo_uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
        coll = client[a.db]["threat_records"]
        coll.create_index("cve_id")
        coll.create_index([("packages.ecosystem", 1), ("packages.name", 1)])
        if not a.redo:
            done = {d["_id"] for d in coll.find(
                {"$or": [{"extraction.model": extraction["model"],
                          "extraction.version": extraction["version"]},
                         {"extraction": None}]}, {"_id": 1})}
            rows = [r for r in rows if r["key"] not in done]
    print(f"{len(rows)} records to build")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tok = load_tokenizer(str(ckpt))
    model = AutoModelForTokenClassification.from_pretrained(ckpt, dtype=torch.float32).to(device).eval()

    for i in range(0, len(rows), CHUNK):
        chunk = rows[i:i + CHUNK]
        with_text = [r for r in chunk if r.get("description")]
        found = dict(zip((r["key"] for r in with_text),
                         extract([r["description"] for r in with_text], model, tok, device)))
        recs = [make_record(r, found.get(r["key"], []), extraction) for r in chunk]
        if a.dry_run:
            for r in [x for x in recs if x["description"]][:3]:
                print(json.dumps(r, indent=1, ensure_ascii=False)[:2500])
            break
        coll.bulk_write([ReplaceOne({"_id": r["_id"]}, r, upsert=True) for r in recs], ordered=False)
        print(f"  {i + len(chunk)}/{len(rows)}", flush=True)

    if coll is not None:
        print("threat_records in MongoDB:", coll.count_documents({}))


if __name__ == "__main__":
    main()
