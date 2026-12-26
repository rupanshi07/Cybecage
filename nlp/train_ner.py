"""Fine-tune a transformer for CybeCage NER (protocol: docs/TEAM_PLAN.md, section 3).

    python nlp/train_ner.py --model bert-base-cased --smoke   # 2-minute pipeline check
    python nlp/train_ner.py --model bert-base-cased           # 3 learning rates x 3 seeds
    python nlp/train_ner.py --model roberta-base --lr 3e-5 --seed 1   # one run

Uses train + validation ONLY. The test set is read only by nlp/summarize_ner.py --test.
Finished runs are skipped, so after an interruption just run the same command again.
"""
import argparse, hashlib, json, os, platform, random, shutil, time
from pathlib import Path

# Plain PyTorch only: no extra GPU "kernels" downloaded from the Hub mid-training (must precede transformers).
os.environ["USE_HUB_KERNELS"] = "NO"

import numpy as np
import torch
from seqeval.metrics import classification_report
from seqeval.scheme import IOB2
from torch.utils.data import DataLoader
from transformers import AutoModelForTokenClassification, AutoTokenizer, get_linear_schedule_with_warmup

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data/annotation/bio"
ENTITIES = ["CVE_ID", "VENDOR", "SOFTWARE", "PACKAGE", "VERSION",
            "PATCH_VERSION", "VULNERABILITY_TYPE", "ATTACK_VECTOR"]
TAGS = ["O"] + [f"{p}-{e}" for e in ENTITIES for p in "BI"]
TAG_ID = {t: i for i, t in enumerate(TAGS)}
MAX_LEN, BATCH, DECAY, WARMUP, EPOCHS, PATIENCE = 256, 16, 0.01, 0.10, 15, 3
LRS, SEEDS = ["2e-5", "3e-5", "5e-5"], [1, 2, 3]


def slug(model):
    return model.rstrip("/\\").replace("\\", "/").split("/")[-1]


def load_rows(split):
    lines = (DATA / f"{split}.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(l) for l in lines if l.strip()]


def data_hash():
    h = hashlib.sha256()
    for s in ("train", "validation", "test"):
        h.update((DATA / f"{s}.jsonl").read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:12]


def load_tokenizer(model):
    kw = {}
    if "roberta" in model.lower():
        kw["add_prefix_space"] = True
    if "scibert" in model.lower() and "uncased" not in model.lower():
        kw["do_lower_case"] = False
    tok = AutoTokenizer.from_pretrained(model, **kw)
    if not tok.is_fast:
        raise SystemExit(f"{model}: a fast tokenizer is required")
    return tok


def encode(rows, tok):
    """One feature per window of <= MAX_LEN sub-tokens. Long records are split, never truncated.
    Only the first sub-token of each word gets a label; the rest are -100."""
    feats = []
    room = MAX_LEN - tok.num_special_tokens_to_add()
    for ri, r in enumerate(rows):
        words = r["tokens"]
        sizes = [len(x) for x in tok([[w] for w in words], is_split_into_words=True,
                                     add_special_tokens=False)["input_ids"]]
        start = 0
        while start < len(words):
            end, used = start, 0
            while end < len(words) and (end == start or used + sizes[end] <= room):
                used += sizes[end]
                end += 1
            enc = tok(words[start:end], is_split_into_words=True, truncation=True, max_length=MAX_LEN)
            labels, word_of, prev = [], [], None
            for w in enc.word_ids():
                first = w is not None and w != prev
                labels.append(TAG_ID[r["ner_tags"][start + w]] if first else -100)
                word_of.append(start + w if first else -1)
                prev = w
            feats.append({"x": dict(enc), "labels": labels, "word_of": word_of, "rec": ri})
            start = end
    return feats


def loader(feats, tok, shuffle, seed=0):
    def collate(batch):
        x = tok.pad([f["x"] for f in batch], return_tensors="pt")
        width = x["input_ids"].shape[1]
        y = torch.full((len(batch), width), -100)
        for i, f in enumerate(batch):
            y[i, :len(f["labels"])] = torch.tensor(f["labels"])
        return dict(x), y, batch
    g = torch.Generator().manual_seed(seed)
    return DataLoader(feats, batch_size=BATCH, shuffle=shuffle, collate_fn=collate, generator=g)


@torch.no_grad()
def predict(model, dl, rows, device):
    """Predicted tag sequence per record (words that get no prediction stay O)."""
    model.eval()
    out = [["O"] * len(r["tokens"]) for r in rows]
    for x, _, batch in dl:
        x = {k: v.to(device) for k, v in x.items()}
        with torch.autocast(device.type, enabled=device.type == "cuda"):
            best = model(**x).logits.argmax(-1).cpu()
        for i, f in enumerate(batch):
            for pos, w in enumerate(f["word_of"]):
                if w >= 0:
                    out[f["rec"]][w] = TAGS[int(best[i, pos])]
    return out


def score(gold, pred):
    rep = classification_report(gold, pred, mode="strict", scheme=IOB2,
                                output_dict=True, zero_division=0)
    def pick(d):
        return {"precision": round(float(d["precision"]), 4), "recall": round(float(d["recall"]), 4),
                "f1": round(float(d["f1-score"]), 4), "support": int(d["support"])}
    return {"micro": pick(rep["micro avg"]),
            "per_entity": {e: pick(rep[e]) for e in ENTITIES if e in rep}}


def prune_checkpoints(name):
    """Keep checkpoints only for the best learning rate among those with all seeds finished."""
    means = {}
    for lr in LRS:
        files = [ROOT / f"results/ner/{name}/lr{lr}_seed{s}.json" for s in SEEDS]
        if all(f.exists() for f in files):
            means[lr] = np.mean([json.loads(f.read_text())["validation"]["micro"]["f1"] for f in files])
    if means:
        best = max(means, key=means.get)
        for lr in means:
            if lr != best:
                for s in SEEDS:
                    shutil.rmtree(ROOT / f"runs/ner/{name}/lr{lr}_seed{s}", ignore_errors=True)


def run(args, lr, seed, tok, train_rows, val_rows, device):
    name = slug(args.model)
    tag = f"lr{lr}_seed{seed}"
    result = ROOT / ("runs/smoke" if args.smoke else f"results/ner/{name}") / f"{tag}.json"
    ckpt = ROOT / "runs" / ("smoke" if args.smoke else f"ner/{name}") / tag
    if result.exists() and not args.smoke:
        old = json.loads(result.read_text())
        if old["data_hash"] != data_hash():
            raise SystemExit(f"{result} was made with different data. Move the old results away first.")
        print(f"{name} {tag}: already done, skipping")
        return

    random.seed(seed); np.random.seed(seed); torch.manual_seed(seed)
    model = AutoModelForTokenClassification.from_pretrained(
        args.model, num_labels=len(TAGS), id2label=dict(enumerate(TAGS)), label2id=TAG_ID,
        dtype=torch.float32).to(device)
    train_dl = loader(encode(train_rows, tok), tok, True, seed)
    val_dl = loader(encode(val_rows, tok), tok, False)
    gold = [r["ner_tags"] for r in val_rows]

    epochs = 1 if args.smoke else EPOCHS
    steps = len(train_dl) * epochs
    no_decay = lambda n, p: p.ndim == 1 or n.endswith("bias")
    opt = torch.optim.AdamW(
        [{"params": [p for n, p in model.named_parameters() if not no_decay(n, p)], "weight_decay": DECAY},
         {"params": [p for n, p in model.named_parameters() if no_decay(n, p)], "weight_decay": 0.0}],
        lr=float(lr))
    sched = get_linear_schedule_with_warmup(opt, int(WARMUP * steps), steps)
    scaler = torch.amp.GradScaler(device.type, enabled=device.type == "cuda")
    ckpt.mkdir(parents=True, exist_ok=True)

    best, best_epoch, bad, history, t0 = None, 0, 0, [], time.time()
    for epoch in range(1, epochs + 1):
        model.train()
        total = 0.0
        for x, y, _ in train_dl:
            x = {k: v.to(device) for k, v in x.items()}
            opt.zero_grad()
            with torch.autocast(device.type, enabled=device.type == "cuda"):
                loss = model(**x, labels=y.to(device)).loss
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            before = scaler.get_scale()
            scaler.step(opt)
            scaler.update()
            if scaler.get_scale() >= before:      # optimizer step was not skipped
                sched.step()
            total += loss.item()
        val = score(gold, predict(model, val_dl, val_rows, device))
        f1 = val["micro"]["f1"]
        history.append({"epoch": epoch, "loss": round(total / len(train_dl), 4), "val_f1": f1})
        print(f"{name} {tag} epoch {epoch:>2}: loss {total / len(train_dl):.4f}  val F1 {f1:.4f}", flush=True)
        if best is None or f1 > best["micro"]["f1"]:
            best, best_epoch, bad = val, epoch, 0
            model.save_pretrained(ckpt)
            tok.save_pretrained(ckpt)
        else:
            bad += 1
            if bad >= PATIENCE:
                break
    train_seconds = time.time() - t0

    model = AutoModelForTokenClassification.from_pretrained(ckpt, dtype=torch.float32).to(device)
    t1 = time.time()
    predict(model, val_dl, val_rows, device)
    infer_ms = 1000 * (time.time() - t1) / len(val_rows)

    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps({
        "model": args.model, "lr": lr, "seed": seed, "data_hash": data_hash(),
        "best_epoch": best_epoch, "validation": best, "history": history,
        "train_seconds": round(train_seconds, 1), "inference_ms_per_record": round(infer_ms, 2),
        "parameters": sum(p.numel() for p in model.parameters()),
        "size_mb": round(sum(f.stat().st_size for f in ckpt.glob("*.safetensors")) / 1e6, 1),
        "device": torch.cuda.get_device_name(0) if device.type == "cuda" else "cpu",
        "versions": {"python": platform.python_version(), "torch": torch.__version__},
    }, indent=1), encoding="utf-8")
    print(f"saved {result.relative_to(ROOT)}  (best epoch {best_epoch}, val F1 {best['micro']['f1']})")
    del model, opt
    if device.type == "cuda":
        torch.cuda.empty_cache()
    if not args.smoke:
        prune_checkpoints(name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--lr", nargs="+", default=LRS)
    ap.add_argument("--seed", nargs="+", type=int, default=SEEDS)
    ap.add_argument("--smoke", action="store_true", help="1 epoch on a few records, to test the setup")
    args = ap.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print("device:", torch.cuda.get_device_name(0) if device.type == "cuda" else "CPU (slow!)",
          "| data:", data_hash())
    (ROOT / "runs").mkdir(exist_ok=True)
    (ROOT / "runs/.gitignore").write_text("*\n")   # checkpoints never go to git
    tok = load_tokenizer(args.model)
    train_rows, val_rows = load_rows("train"), load_rows("validation")
    if args.smoke:
        train_rows, val_rows, args.lr, args.seed = train_rows[:32], val_rows[:16], args.lr[:1], args.seed[:1]
    for lr in args.lr:
        for seed in args.seed:
            run(args, lr, seed, tok, train_rows, val_rows, device)


if __name__ == "__main__":
    main()
