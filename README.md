# CybeCage

NLP-assisted application security and patch verification platform
(Big Data Analytics + Natural Language Processing + Computer Security).

* Vulnerability intelligence from NVD, OSV, CISA KEV (+ GitHub advisories, FriendsOfPHP planned)
* HDFS + Apache Spark pipeline (single-machine, pseudo-distributed in Docker)
* NER (transformer token classification) to build Structured Threat Records
* Application dependency scanning, log analysis, semantic CVE matching, remediation simulation (in progress)

Team organisation: `docs/TEAM_PLAN.md` · Data contracts: `docs/INTERFACES.md` ·
Annotation rules: `nlp/ANNOTATION_GUIDELINES.md`

## Setup (Windows PowerShell)
```powershell
git clone https://github.com/rupanshi07/Cybecage.git
cd Cybecage
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
copy .env.example .env                 # add your NVD API key (never commit .env)
```
NLP / GPU work: install PyTorch with the CUDA build first (see https://pytorch.org), then
`pip install -r requirements-nlp.txt`. Check: `python -c "import torch; print(torch.cuda.is_available())"`.

Low C: drive space? Point temp/caches to another drive before installing (see the `dev.ps1` idea in the chat notes):
`$env:TEMP="D:\tmp"; $env:PIP_CACHE_DIR="D:\pip-cache"; $env:HF_HOME="D:\hf-cache"`.

## Layout
```
collectors/   data downloaders (KEV, OSV, NVD)        spark/    PySpark jobs (ETL, analytics, annotation pool)
nlp/          annotation tooling, BIO converter       scripts/  helpers (HDFS load/rebuild, OSV merge)
scanner/ logs/ semantic/ graph/ backend/ frontend/    docs/     plan, contracts, notes
data/         NOT in git (see .gitignore); small shared artefacts only: annotation/bio, annotation/chunks, metrics
```

## Data
Raw data is not in the repo. Re-create it with the collectors (`python -m collectors.kev`, `.osv`, `.nvd full`) or ask M1
for the shared development package. The Big Data stack (HDFS + Spark) is only needed by whoever works on `spark/`:
`docker compose up -d` (see `docker-compose.yml`, `scripts/load_hdfs.sh`, `scripts/rebuild_hdfs.ps1`).
