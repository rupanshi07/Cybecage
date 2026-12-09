#!/bin/bash
# Run inside the namenode container:
#   docker compose exec namenode bash /scripts/load_hdfs.sh
set -e
for d in nvd cisa_kev osv github_advisories friendsofphp vendor_advisories; do
  hdfs dfs -mkdir -p /cybecage/raw/$d
done
for d in normalized deduplicated affected_packages vulnerability_metadata vulnerability_relationships; do
  hdfs dfs -mkdir -p /cybecage/processed/$d
done
for d in training validation testing; do hdfs dfs -mkdir -p /cybecage/annotated/$d; done
for d in extracted_entities structured_threat_records; do hdfs dfs -mkdir -p /cybecage/nlp_outputs/$d; done
for d in severity_distribution ecosystem_distribution yearly_trends exploited_vulnerabilities; do
  hdfs dfs -mkdir -p /cybecage/analytics/$d
done

echo "Uploading NVD pages..."
hdfs dfs -put -f /input/raw/nvd/full_*.json /cybecage/raw/nvd/
echo "Uploading CISA KEV..."
hdfs dfs -put -f /input/raw/cisa_kev/kev.json /cybecage/raw/cisa_kev/
echo "Uploading OSV (merged JSONL)..."
hdfs dfs -put -f /input/staged/osv/*.jsonl /cybecage/raw/osv/

echo "---- Storage summary ----"
hdfs dfs -du -h /cybecage/raw
hdfs dfs -count /cybecage/raw/*
