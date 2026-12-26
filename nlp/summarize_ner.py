"""Compare NER runs on validation; then, ONCE, evaluate the chosen model on the test set.

    python nlp/summarize_ner.py          # validation table, safe to run any time
    python nlp/summarize_ner.py --test   # final test evaluation, after all five models are done
"""
import argparse, json
from collections import defaultdict

import numpy as np

from train_ner import (ROOT, LRS, SEEDS, data_hash, encode, load_rows, load_tokenizer, loader,
                       predict, score)

RES = ROOT / "results/ner"


def collect():
    runs = defaultdict(dict)
    for f in RES.glob("*/lr*_seed*.json"):
        r = json.loads(f.read_text(encoding="utf-8"))
        if r["data_hash"] != data_hash():
            raise SystemExit(f"{f} was trained on different data than your current splits")
        runs[f.parent.name][(r["lr"], r["seed"])] = r
    table = {}
    for name, rs in runs.items():
        done = [lr for lr in LRS if all((lr, s) in rs for s in SEEDS)]
        if not done:
            print(f"{name}: {len(rs)} run(s), no learning rate has all seeds yet")
            continue
        f1s = lambda lr: [rs[lr, s]["validation"]["micro"]["f1"] for s in SEEDS]
        lr = max(done, key=lambda x: np.mean(f1s(x)))
        sel = [rs[lr, s] for s in SEEDS]
        table[name] = {"lr": lr, "complete": len(done) == len(LRS), "runs": sel,
                       "mean": float(np.mean(f1s(lr))), "std": float(np.std(f1s(lr), ddof=1))}
    return table


def final_test(name, info):
    import torch
    from transformers import AutoModelForTokenClassification
    out = RES / "final_test.json"
    if out.exists():
        raise SystemExit(f"{out} already exists: the test set has been used. Read that file.")
    ckpts = [ROOT / f"runs/ner/{name}/lr{info['lr']}_seed{s}" for s in SEEDS]
    missing = [str(c) for c in ckpts if not (c / "config.json").exists()]
    if missing:
        raise SystemExit("copy these checkpoints to this machine first:\n" + "\n".join(missing))
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    rows = load_rows("test")
    gold = [r["ner_tags"] for r in rows]
    preds = []
    for c in ckpts:
        tok = load_tokenizer(str(c))
        model = AutoModelForTokenClassification.from_pretrained(c, dtype=torch.float32).to(device)
        preds.append(predict(model, loader(encode(rows, tok), tok, False), rows, device))
    scores = [score(gold, p) for p in preds]

    rng = np.random.default_rng(0)                      # bootstrap over test records
    boot = []
    for _ in range(1000):
        idx = rng.integers(0, len(rows), len(rows))
        g = [gold[i] for i in idx]
        boot.append(np.mean([score(g, [p[i] for i in idx])["micro"]["f1"] for p in preds]))
    per = {}
    for e in scores[0]["per_entity"]:
        per[e] = {k: round(float(np.mean([s["per_entity"][e][k] for s in scores])), 4)
                  for k in ("precision", "recall", "f1")}
        per[e]["support"] = scores[0]["per_entity"][e]["support"]
    res = {"model": name, "lr": info["lr"], "data_hash": data_hash(),
           "micro": {k: round(float(np.mean([s["micro"][k] for s in scores])), 4)
                     for k in ("precision", "recall", "f1")},
           "f1_95ci": [round(float(x), 4) for x in np.percentile(boot, [2.5, 97.5])],
           "per_entity": per, "per_seed": scores}
    out.write_text(json.dumps(res, indent=1), encoding="utf-8")
    print("\nTEST", name, res["micro"], "95% CI", res["f1_95ci"])
    for e, v in per.items():
        print(f"  {e:<20} F1 {v['f1']:.3f}  (n={v['support']})")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    a = ap.parse_args()
    table = collect()
    if not table:
        raise SystemExit("no finished results in results/ner/ yet")
    print(f"\n{'model':<28}{'lr':>6}{'val F1 (mean +/- sd)':>24}{'train s':>9}{'ms/rec':>8}{'MB':>7}")
    ranked = sorted(table, key=lambda n: -table[n]["mean"])
    for n in ranked:
        t = table[n]
        avg = lambda k: np.mean([r[k] for r in t["runs"]])
        print(f"{n:<28}{t['lr']:>6}{t['mean']:>15.4f} +/- {t['std']:.4f}{avg('train_seconds'):>9.0f}"
              f"{avg('inference_ms_per_record'):>8.1f}{avg('size_mb'):>7.0f}"
              + ("" if t["complete"] else "   (sweep incomplete)"))
    if a.test:
        ready = [n for n in table if table[n]["complete"]]
        if len(ready) < 5:
            raise SystemExit(f"\nonly {len(ready)} of 5 models are complete; not touching the test set")
        final_test(ranked[0], table[ranked[0]])


if __name__ == "__main__":
    main()
