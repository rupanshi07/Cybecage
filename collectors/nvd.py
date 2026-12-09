"""NVD CVE API 2.0. Full history on first run, then incremental by last-modified.

Usage:
  python -m collectors.nvd full          # all CVEs (takes a while; needs API key ideally)
  python -m collectors.nvd incremental   # CVEs modified since last run
"""
import json, os, sys, time
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
from tqdm import tqdm
from .common import RAW_DIR, get, write_manifest

load_dotenv()
URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
KEY = os.getenv("NVD_API_KEY")
# NVD limits: 5 req/30s without key, 50 req/30s with key
DELAY = 0.7 if KEY else 6.5
STATE = RAW_DIR / "nvd" / "_state.json"


def fetch_pages(extra_params, out_dir, tag):
    headers = {"apiKey": KEY} if KEY else {}
    start, total, page_no = 0, None, 0
    bar = None
    while total is None or start < total:
        params = {"resultsPerPage": PAGE, "startIndex": start, **extra_params}
        data = get(URL, params=params, headers=headers, timeout=120).json()
        total = data["totalResults"]
        if bar is None:
            bar = tqdm(total=total, desc=f"NVD {tag}")
        fp = out_dir / f"{tag}_{page_no:05d}.json"
        fp.write_text(json.dumps(data), encoding="utf-8")
        n = len(data.get("vulnerabilities", []))
        bar.update(n)
        start += PAGE
        page_no += 1
        time.sleep(DELAY)
    if bar:
        bar.close()
    return total


def main(mode="incremental"):
    out_dir = RAW_DIR / "nvd"
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%S")
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")

    if mode == "full":
        total = fetch_pages({}, out_dir, f"full_{stamp}")
    else:
        if not STATE.exists():
            sys.exit("No previous run found. Run 'full' first.")
        last = datetime.fromisoformat(json.loads(STATE.read_text())["last_run"])
        total = 0
        # NVD allows max 120-day windows for date-range queries
        win_start = last
        while win_start < now:
            win_end = min(win_start + timedelta(days=119), now)
            total += fetch_pages({"lastModStartDate": fmt(win_start),
                                  "lastModEndDate": fmt(win_end)},
                                 out_dir, f"inc_{stamp}_{win_start:%Y%m%d}")
            win_start = win_end
    STATE.write_text(json.dumps({"last_run": now.isoformat()}))
    write_manifest(out_dir, {"source": "nvd", "mode": mode, "url": URL, "records": total})
    print(f"NVD {mode}: {total} records")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "incremental")
