# CybeCage - Team plan (4 members)

Principle: everyone gets **(A) a share of annotation, (B) a set of NER models to fine-tune, (C) one system module**.
Nobody is blocked waiting for someone else: modules talk through the JSON contracts in `docs/INTERFACES.md`.

## 1. Roles
| Member | NER models (same protocol, section 3) | System module (owner) | Also |
|---|---|---|---|
| **M1 - Data & integration lead** (Rupanshi) | BERT-base-cased, DistilBERT-base-cased | HDFS/Spark pipeline (done), MongoDB loading, Structured Threat Records, final results table | Repo owner, annotation guidelines, shared dev data, Big Data report section |
| **M2 - Scanner** | RoBERTa-base | Dependency scanner (composer / pip / npm lock files), ecosystem-aware version matching, risk prioritisation, (stretch) Docker patch simulation | Scanner evaluation |
| **M3 - Runtime & API** | DeBERTa-v3-base | Log parsing + suspicious-event rules, FastAPI backend | Event evaluation |
| **M4 - Semantic & UI** | SciBERT (+ optional security-domain BERT) | Sentence-Transformer matching (events/attacks -> CVEs), ATT&CK mapping, React dashboard | Semantic matching evaluation |

Five NER models, four people: M1 runs the two light baselines. Everyone also runs **3 seeds** of each model.

## 2. Annotation (shared, ~460 records in total)
* Existing: 70 records (M1). Next round: `python nlp\split_tasks.py --members 4 --overlap 30 --per-member 90`
* Each member imports `data/annotation/chunks/annotatorN_tasks.json` into their own Label Studio
  (Docker, same labeling config `nlp/label_config.xml`) and follows `nlp/ANNOTATION_GUIDELINES.md`.
* **30 shared tasks** are annotated by all four -> inter-annotator agreement (entity-level F1) for the report.
* After annotating, each member exports JSON and sends it to M1 (do NOT commit exports: they contain user data).
* Rule: question about a case -> write it in `docs/annotation_questions.md` (CVE id + your decision), do not guess silently.

## 3. NER experiment protocol (identical for everyone)
* Data: `data/annotation/bio/{train,validation,test}.jsonl` from the tagged release `data-v1` (frozen, same for all).
* Script: `nlp/train_ner.py --model <hf-name> --seed <n> --lr <x>` (provided by M1; do not fork the logic).
* Fixed: max_len 256, batch 16, weight decay 0.01, warmup 10%, max 15 epochs, early stopping (patience 3) on
  validation entity-level F1; label first sub-token only.
* Tuned: learning rate in {2e-5, 3e-5, 5e-5}; seeds {1, 2, 3}.
* Selection: best lr by mean validation F1. **The test set is used once, at the end.**
* Metrics (seqeval, exact span + label): precision, recall, F1 (micro) and per-entity F1; plus training time,
  inference time per record, parameter count, model size on disk.
* Results are committed as JSON in `results/ner/<model>/` (one file per run). No screenshots-only results.
* If a member has no GPU: Google Colab free GPU works (note it in the results JSON).

## 4. Milestones (agree dates once the deadline is known)
| # | Done when | Who |
|---|---|---|
| M0 | Everyone cloned the repo, environment works, Label Studio running | all |
| M1 | Annotation round done (460 records), splits frozen as `data-v1`, shared dev data available | all / M1 |
| M2 | NER runs finished (all models, 3 seeds), results table merged | M1-M4 |
| M3 | Scanner + matching, log analysis + events, semantic matching each work on sample data | M2, M3, M4 |
| M4 | Integration: Structured Threat Records in MongoDB, API, dashboard shows scan + events | all |
| M5 | Report, demo, reproducibility instructions | all |

## 5. Repo ownership (avoids merge conflicts)
`collectors/ spark/ scripts/ docker-compose.yml nlp/` -> M1 · `scanner/` -> M2 · `logs/ backend/` -> M3 ·
`semantic/ graph/ frontend/` -> M4 · `results/ner/<model>/` -> the member running that model · `docs/` -> everyone (own files).

## 6. Git workflow
* `main` always runs. Work in branches `feature/<name>-<topic>`; open a Pull Request; one teammate reviews; merge.
* Small commits with clear messages. Pull before you start (`git pull`).
* Never commit: `.env`, `data/` (except the whitelisted small artefacts), model checkpoints (`*.pt`, `*.safetensors`), `.venv`.
* Found a secret in a commit? Tell M1 immediately (the key must be rotated, deleting the file is not enough).

## 7. Risks
* **Annotation quality** is the biggest risk -> shared 30 tasks, written decisions, no silent guessing.
* **Compute**: DeBERTa and SciBERT are slower; use Colab if needed.
* **Over-claiming**: report single-machine Spark honestly; semantic similarity is evidence, not proof;
  patch simulation only on one ecosystem if time is short.
