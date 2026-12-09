r"""Create Label Studio tasks with draft (pre-)annotations from rules (rules-v3).

Usage (from project root):
  python nlp\prelabel.py                                  # pool.jsonl -> tasks.json
  python nlp\prelabel.py --exclude data\annotation\export.json data\annotation\export_v2.json \
         --out data\annotation\tasks_v3.json              # skip CVEs you already annotated
Annotators CORRECT the drafts in Label Studio. Drafts are rule-based and contain mistakes.
Draft sources: regex rules (CVE ids, versions, vectors), a weakness-term list, OSV package
names (PACKAGE) and the NVD product list of the same CVE (VENDOR / SOFTWARE).
"""
import argparse, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POOL = ROOT / "data" / "annotation" / "pool.jsonl"
OUT = ROOT / "data" / "annotation" / "tasks.json"
MODEL = "rules-v3"
PRIORITY = ["CVE_ID", "PATCH_VERSION", "PACKAGE", "VULNERABILITY_TYPE",
            "SOFTWARE", "VENDOR", "VERSION", "ATTACK_VECTOR"]

VULN_TERMS = [
    "sql injection", "blind sql injection", "cross-site scripting", "xss", "cross-site request forgery",
    "csrf", "remote code execution", "arbitrary code execution", "code execution", "command injection",
    "os command injection", "code injection", "path traversal", "directory traversal", "buffer overflow",
    "heap-based buffer overflow", "stack-based buffer overflow", "buffer over-read", "use after free",
    "use-after-free", "out-of-bounds read", "out-of-bounds write", "denial of service",
    "regular expression denial of service", "redos", "deserialization of untrusted data",
    "insecure deserialization", "server-side request forgery", "ssrf", "xml external entity", "xxe",
    "open redirect", "privilege escalation", "authentication bypass", "information disclosure",
    "integer overflow", "race condition", "null pointer dereference", "prototype pollution",
    "improper input validation", "improper access control", "improper authentication",
    "missing authorization", "sensitive information exposure", "arbitrary file upload",
    "arbitrary file read", "arbitrary file write", "local file inclusion", "remote file inclusion",
    "template injection", "server-side template injection", "ldap injection", "xpath injection",
    "header injection", "log injection", "brute-force attack", "brute force attack",
    "man-in-the-middle attack",
    # added in v3 (from the first 50 annotated tasks)
    "memory leak", "incorrect authorization", "improper authorization", "missing authentication",
    "forceful browsing", "resource exhaustion", "html injection", "padding oracle",
    "cryptographic padding oracle", "incomplete blacklist", "integer underflow", "double free",
    "type confusion", "heap overflow", "stack overflow", "format string", "session fixation",
    "clickjacking", "insecure direct object reference", "xml injection",
]
VULN_RE = re.compile(r"(?<![\w-])((?:" + "|".join(
    re.escape(t) for t in sorted(VULN_TERMS, key=len, reverse=True)) + r")s?)(?![\w-])", re.I)
ABBR_RE = re.compile(r"(?<![\w-])(DoS|DDoS|RCE|SSTI|LFI|RFI|IDOR|MITM(?:\s+attacks?)?)(?![\w-])")
EXEC_RE = re.compile(r"\bexecution of arbitrary (?:[A-Za-z]+ )?(?:commands?|code)\b", re.I)

STOP_NAMES = {"system", "server", "client", "web", "application", "module", "plugin", "library",
              "software", "component", "service", "manager", "tool", "tools", "core", "app", "api",
              "it", "is", "as", "an", "on", "in", "or", "if", "be", "by", "to", "do", "go", "no",
              "so", "we", "at", "up", "us", "my", "me", "of", "he", "am", "id"}

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
# 1.2 / 1.2.3 / 5.x / 3.5.x / 5.x-1.2 (Drupal) / 2.0-rc1 / 00.96.320S
VER = (r"v?\d+\.(?:\d+|x)(?:\.(?:\d+|x))*(?:-\d+(?:\.\d+)*)?"
       r"(?:[-.]?(?:alpha|beta|rc|dev|post|pre)\.?\d*)?[A-Za-z]?")
VER_RE = re.compile(rf"(?<![\w.]){VER}(?![\w])", re.I)
VER_LIST = rf"{VER}(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+){VER})*"
QUAL_BEFORE = re.compile(
    r"(?:\b(?:before|prior to|earlier than|older than|below|through|up to(?:,?\s+and\s+including)?|"
    r"from|since|after|later than)\b,?|<=|>=|<|>)\s*(?:versions?\s+)?$", re.I)
RANGE_BEFORE = re.compile(
    rf"{VER}\s+(?:and\s+)?(?:through|to|until|up to(?:,?\s+and\s+including)?,?|before|prior to)"
    rf"\s+(?:versions?\s+)?$", re.I)
FROM_RE = re.compile(
    r"(?:\b(?:starting in|starting with|starting at|beginning with|from|since)\s+(?:versions?\s+)?"
    r"|>=\s*|>\s*)$", re.I)
QUAL_AFTER = re.compile(
    r"^,?\s+(?:and|or)\s+(?:possibly\s+|probably\s+)?(?:earlier|later|prior|above|below)\b", re.I)
INT_AFTER = re.compile(
    r"^\s+((?:(?:before|prior to|through|up to|below)\s+)?\d{1,4}(?:\.(?:\d+|x))*"
    r"(?:\s+SP\d+(?:\s+and\s+SP\d+)?)?)(?![\w])", re.I)
INT_LIST = re.compile(r"^(?:\s*,\s*(?:and\s+)?|\s+and\s+)(\d{1,4})(?![\w.])")
INT_QUAL = re.compile(r"\bversions?\s+((?:below|before|prior to|through|up to|older than)\s+\d+)(?![\w.])", re.I)
SP_RE = re.compile(r"(?<![\w])SP\d+(?:\s+and\s+SP\d+)?(?![\w])")
PATCH_RE = re.compile(
    rf"(?:fixed in|patched in|resolved in|addressed in|upgrade to|upgraded to|update to|updating to)"
    rf"\s+(?:versions?\s+)?(?P<v>{VER_LIST})(?![\w])", re.I)
FIX_RE = re.compile(
    rf"\bVersions?\s+(?P<v>{VER_LIST})\s+(?:fix|fixes|patch|patches|address|addresses|resolve|resolves)\b", re.I)
VECTOR_RE = re.compile(
    r"\b(remote|local|adjacent|physical(?:ly)?)\b(?=\s+(?:authenticated\s+|unauthenticated\s+)?"
    r"(?:attackers?|users?|access|attack\s+vectors?))", re.I)
QUOTED_RE = re.compile(r'"[^"]*"')
WP_RE = re.compile(
    r"((?:[A-Z0-9][\w.&'+\-]*)(?:\s+(?:and|for|of|to|by|&|[A-Z0-9][\w.&'+\-]*))*)"
    r"\s+(?:plugin|theme)\s+for\s+(?:WordPress|Joomla!?|Drupal)")
LEAD_RE = re.compile(r"(?:The|A|An|This|Multiple)\s+")
GH_RE = re.compile(r"\bGitHub repository\s+([\w.\-]+/[\w.\-]+)")
PKG_RE = re.compile(r"(?<![\w/-])([a-z0-9][\w.@]*[-_/][\w.\-/@]*[a-z0-9])\s+(?:package|module|library)\b")
# platforms (OS names) listed after "on"/"for": not the vulnerable product
PLATFORM_RE = re.compile(
    r"^(?:windows|mac os(?: x)?|macos|os x|linux|android|solaris|unix|ios|freebsd|openbsd)\b", re.I)
ON_LIST = re.compile(
    r"\b(?:on|for|under)\s+(?:(?:[A-Z][\w.+]*(?:\s+[A-Z0-9][\w.+]*)*)\s*(?:,\s*(?:and\s+)?|\s+and\s+))*$")


def name_regex(name):
    parts = [re.escape(p) for p in name.split() if p]
    return r"(?<![\w-])" + r"[\s-]+".join(parts) + r"(?![\w-])"


def cpe_name(s):
    return s.replace("\\", "").replace("_", " ").strip()


def usable(name):
    return len(name) >= 2 and name.lower() not in STOP_NAMES and not name.isdigit()


def add_versions(out, label, text, start, end):
    for v in re.finditer(VER, text[start:end], re.I):
        out.append((label, start + v.start(), start + v.end()))


def candidates(text, packages=(), vendors=(), products=()):
    out = []  # (label, start, end)
    for m in CVE_RE.finditer(text):
        out.append(("CVE_ID", m.start(), m.end()))
    for rx in (PATCH_RE, FIX_RE):
        for m in rx.finditer(text):
            add_versions(out, "PATCH_VERSION", text, m.start("v"), m.end("v"))
    for name in {p for p in packages if p and len(p) >= 3}:
        for m in re.finditer(rf"(?<![\w/-]){re.escape(name)}(?![\w/-])", text, re.I):
            out.append(("PACKAGE", m.start(), m.end()))
    for m in PKG_RE.finditer(text):
        out.append(("PACKAGE", m.start(1), m.end(1)))
    for rx in (VULN_RE, ABBR_RE):
        for m in rx.finditer(text):
            out.append(("VULNERABILITY_TYPE", m.start(1), m.end(1)))
    for m in EXEC_RE.finditer(text):
        out.append(("VULNERABILITY_TYPE", m.start(), m.end()))
    for m in GH_RE.finditer(text):
        out.append(("SOFTWARE", m.start(1), m.end(1)))

    vend = {cpe_name(v) for v in vendors if v and v not in ("*", "-")}
    for label, names in (("VENDOR", vendors), ("SOFTWARE", products)):
        for name in {cpe_name(n) for n in names if n and n not in ("*", "-")}:
            if not usable(name):
                continue
            for m in re.finditer(name_regex(name), text, re.I):
                s, e, matched = m.start(), m.end(), m.group(0)
                if len(name) == 2 and not (name.isalpha() and matched[0].isupper()):
                    continue
                if (s > 0 and text[s - 1] in "/\\") or (e < len(text) and text[e] in "/\\"):
                    continue                                   # part of a file path / URL
                if PLATFORM_RE.match(matched) and ON_LIST.search(text[max(0, s - 80):s]):
                    continue                                   # "... on Windows, Linux": platform
                if label == "SOFTWARE":
                    if text[e:e + 4].upper() == " ESR" and not name.lower().endswith("esr"):
                        e += 4
                    split = next((v for v in vend if usable(v) and
                                  name.lower().startswith(v.lower() + " ")), None)
                    if split:                                  # "Adobe AIR" -> VENDOR + SOFTWARE
                        k = len(split.split())
                        toks = re.split(r"([\s-]+)", matched)
                        vlen = len("".join(toks[:2 * k - 1]))
                        out.append(("VENDOR", s, s + vlen))
                        out.append(("SOFTWARE", s + vlen + 1, e))
                    else:
                        out.append(("SOFTWARE", s, e))
                    a = INT_AFTER.match(text[e:])
                    if a:
                        out.append(("VERSION", e + a.start(1), e + a.end(1)))
                        pos = e + a.end(1)
                        if re.fullmatch(r"\d{1,4}", a.group(1)):
                            while True:
                                li = INT_LIST.match(text[pos:])
                                if not li:
                                    break
                                out.append(("VERSION", pos + li.start(1), pos + li.end(1)))
                                pos += li.end(1)
                else:
                    out.append((label, s, e))

    for m in WP_RE.finditer(text):
        s, e = m.start(1), m.end(1)
        lead = LEAD_RE.match(text[s:e])
        if lead:
            s += lead.end()
        if e - s >= 3:
            out.append(("SOFTWARE", s, e))
    for m in VER_RE.finditer(text):
        s, e = m.start(), m.end()
        window = text[max(0, s - 60):s]
        q = RANGE_BEFORE.search(window)
        if q:
            s = max(0, s - 60) + q.start()
            f = FROM_RE.search(text[max(0, s - 30):s])
            if f:
                s = max(0, s - 30) + f.start()
        else:
            q = QUAL_BEFORE.search(window)
            if q:
                s = max(0, s - 60) + q.start()
        a = QUAL_AFTER.match(text[e:])
        if a:
            e += a.end()
        out.append(("VERSION", s, e))
    for m in INT_QUAL.finditer(text):
        out.append(("VERSION", m.start(1), m.end(1)))
    for m in SP_RE.finditer(text):
        out.append(("VERSION", m.start(), m.end()))
    for m in VECTOR_RE.finditer(text):
        out.append(("ATTACK_VECTOR", m.start(1), m.end(1)))
    quoted = [m.span() for m in QUOTED_RE.finditer(text)]       # aka "..." titles are not entities
    return [c for c in out if c[0] == "CVE_ID"
            or not any(qs <= c[1] and c[2] <= qe for qs, qe in quoted)]


def resolve(cands):
    """Keep non-overlapping spans, higher-priority label first, then longer span."""
    cands = sorted(cands, key=lambda c: (PRIORITY.index(c[0]), -(c[2] - c[1]), c[1]))
    kept = []
    for lab, s, e in cands:
        if not any(s < ke and ks < e for _, ks, ke in kept):
            kept.append((lab, s, e))
    return sorted(kept, key=lambda c: c[1])


def to_task(rec):
    text = rec["text"]
    spans = resolve(candidates(text, rec.get("packages") or [],
                               rec.get("cpe_vendors") or [], rec.get("cpe_products") or []))
    result = [{"id": f"r{i}", "from_name": "label", "to_name": "text", "type": "labels",
               "value": {"start": s, "end": e, "text": text[s:e], "labels": [lab]}}
              for i, (lab, s, e) in enumerate(spans)]
    meta = {k: rec.get(k) for k in ("cve_id", "year", "pool", "stratum", "ecosystems")}
    return {"data": {"text": text, **meta},
            "predictions": [{"model_version": MODEL, "result": result}]}


def annotated_ids(files):
    ids = set()
    for f in files:
        for t in json.loads(Path(f).read_text(encoding="utf-8")):
            if t.get("annotations") and t["data"].get("cve_id"):
                ids.add(t["data"]["cve_id"])
    return ids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default=str(POOL))
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--exclude", nargs="*", default=[], help="Label Studio exports: annotated CVEs are skipped")
    a = ap.parse_args()
    recs = [json.loads(l) for l in Path(a.pool).read_text(encoding="utf-8").splitlines() if l.strip()]
    skip = annotated_ids(a.exclude) if a.exclude else set()
    recs = [r for r in recs if r.get("cve_id") not in skip]
    tasks = [to_task(r) for r in recs]
    Path(a.out).write_text(json.dumps(tasks, ensure_ascii=False, indent=1), encoding="utf-8")
    n_sp = sum(len(t["predictions"][0]["result"]) for t in tasks)
    print(f"{len(tasks)} tasks ({len(skip)} already-annotated CVEs skipped), {n_sp} draft spans -> {a.out}")


if __name__ == "__main__":
    main()
