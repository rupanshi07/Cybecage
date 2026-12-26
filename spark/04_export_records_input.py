"""Export one row per vulnerability (with its pypi/npm/packagist packages) for Structured Threat Records.

Run:  docker compose exec -T spark /opt/spark/bin/spark-submit --master "local[*]" --driver-memory 3g /opt/jobs/04_export_records_input.py
Output (host): data/records/input.jsonl
Key = CVE id, or the advisory id when there is no CVE. Rejected CVEs and withdrawn advisories are left out.
"""
import argparse, os
from pyspark.sql import SparkSession, functions as F

p = argparse.ArgumentParser()
p.add_argument("--processed", default="hdfs://namenode:8020/cybecage/processed")
p.add_argument("--raw", default="hdfs://namenode:8020/cybecage/raw")
p.add_argument("--out", default="/data/records/input.jsonl")
a = p.parse_args()

spark = SparkSession.builder.appName("cybecage-records-input").config(
    "spark.sql.shuffle.partitions", 16).getOrCreate()
spark.sparkContext.setLogLevel("WARN")

adv = (spark.read.parquet(f"{a.processed}/affected_packages")
       .filter(F.col("ecosystem").isin("pypi", "npm", "packagist")))
osv = spark.read.json(f"{a.raw}/osv/*.jsonl")
if "withdrawn" in osv.columns:
    gone = osv.filter(F.col("withdrawn").isNotNull()).select(F.col("id").alias("advisory_id"))
    adv = adv.join(gone, "advisory_id", "left_anti")

per_key = (adv.withColumn("key", F.coalesce("cve_id", "advisory_id"))
           .groupBy("key")
           .agg(F.first("cve_id", ignorenulls=True).alias("cve_id"),
                F.array_sort(F.collect_set("advisory_id")).alias("advisory_ids"),
                F.max("osv_severity").alias("osv_severity"),
                F.collect_list(F.struct(
                    "advisory_id", "ecosystem", F.col("package_name_norm").alias("name"),
                    "ranges_json", F.col("explicit_versions").alias("versions"),
                    "fixed_versions")).alias("packages")))

meta = spark.read.parquet(f"{a.processed}/vulnerability_metadata").select(
    "cve_id", "description", "severity", "cvss_score", "cwe_ids", "is_kev", "is_rejected")

rows = (per_key.join(meta, "cve_id", "left")
        .filter(~F.coalesce("is_rejected", F.lit(False)))
        .drop("is_rejected"))

os.makedirs(os.path.dirname(a.out), exist_ok=True)
n = 0
with open(a.out, "w", encoding="utf-8") as f:
    for line in rows.toJSON().toLocalIterator():
        f.write(line + "\n")
        n += 1
print("Wrote", n, "records to", a.out)
spark.stop()
