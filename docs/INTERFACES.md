# Data contracts between modules

Ecosystem names are lowercase: `pypi`, `npm`, `packagist`. Package names are normalised: PyPI per PEP 503
(lowercase, runs of `-_.` -> `-`); npm and Packagist lowercase.

## Structured Threat Record (M1 produces -> MongoDB `threat_records`)
```json
{
  "cve_id": "CVE-2026-0000",
  "severity": "HIGH",
  "vulnerability_type": ["SQL injection"],
  "vendor": ["Acme"], "software": ["WidgetPro"],
  "packages": [{"ecosystem": "packagist", "name": "acme/widget",
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.4.2"}]}],
                "fixed_versions": ["2.4.2"]}],
  "attack_vector": ["remote"],
  "is_kev": false,
  "sources": ["NVD", "OSV"],
  "extraction": {"method": "ner", "model": "roberta-base", "version": "v1", "confidence": 0.94},
  "evidence": [{"field": "vulnerability_type", "text": "SQL injection", "start": 0, "end": 13}],
  "verified": false
}
```
Unknown fields stay `null`/empty - never invented. `packages[].ranges` is the OSV range format (already in the Parquet `ranges_json`).

## Dependency inventory item (M2 produces)
`{"ecosystem": "pypi", "name": "django", "version": "3.2.1", "source_file": "requirements.txt", "direct": true}`

## Finding (M2 produces)
```json
{"scan_id": "...", "package": "django", "ecosystem": "pypi", "installed_version": "3.2.1",
 "advisory_id": "GHSA-xxxx", "cve_id": "CVE-2026-0000", "severity": "HIGH",
 "affected_range": "<3.2.5", "fixed_versions": ["3.2.5"], "is_kev": false,
 "evidence": {"source": "OSV", "ranges": []}}
```
Version matching must use ecosystem-aware semantics (`packaging` for PyPI, `semver` for npm, Composer rules for Packagist) - never string comparison.

## Security event (M3 produces -> MongoDB `security_events`)
`{"event_id": "...", "timestamp": "2026-12-08T10:00:00Z", "event_type": "sqli_pattern", "source_ip": "x.x.x.x",
 "method": "GET", "path": "/x", "status": 500, "rule": "sqli-001", "severity_estimate": "MEDIUM", "raw": "<original log line>"}`
Mask secrets/tokens in `raw`. An event is an alert for investigation, not proof of compromise.

## Correlation candidate (M4 produces)
`{"event_id": "...", "candidates": [{"cve_id": "CVE-...", "score": 0.71, "model": "multi-qa-mpnet-base-dot-v1", "dependency_match": true}]}`
Similarity is evidence, not proof; `dependency_match` says whether an application dependency is actually affected.

## API (M3) - minimal endpoints
`GET /api/stats/severity` · `GET /api/vulnerabilities/{cve_id}` · `POST /api/scan` · `GET /api/scans/{id}` ·
`POST /api/logs/analyze` · `GET /api/events` · `POST /api/remediation/simulate`
