# CybeCage

NLP-assisted application security & patch verification platform
(Big Data Analytics + NLP + Computer Security).

## Setup (Windows, PowerShell)
```powershell
cd "D:\Sem 6 project\Cybecage"
.\setup.ps1
```

### GPU for NLP (do this before requirements-nlp.txt)
```powershell
nvidia-smi                      # note CUDA version
pip install torch --index-url https://download.pytorch.org/whl/cu121   # match your CUDA
pip install -r requirements-nlp.txt
python -c "import torch; print(torch.cuda.is_available())"   # must print True
```

## Phase 1: collect data
```powershell
python -m collectors.kev
python -m collectors.osv            # npm, PyPI, Packagist
python -m collectors.nvd full       # add NVD_API_KEY to .env first (much faster)
```
Files land in `data/raw/<source>/` with a `_manifest.jsonl` for provenance.

## HDFS / Spark on Windows
Native Hadoop on Windows is painful. Recommended: **WSL2 (Ubuntu)** or Docker
for HDFS + Spark; your project folder is visible in WSL at
`/mnt/d/Sem 6 project/Cybecage`.

## Layout
collectors/ spark/ nlp/ scanner/ backend/ frontend/ docs/ data/ tests/
