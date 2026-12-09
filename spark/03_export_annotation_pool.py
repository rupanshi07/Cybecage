"""Sample a diverse pool of NVD descriptions for NER annotation.

Pool A (osv_linked): CVEs that also have an OSV advisory in pypi/npm/packagist
                     (so package names / fixed versions can pre-label the text).
Pool B (random):     other CVEs, stratified by publication year.

Run:  /opt/spark/bin/spark-submit --master "local[*]" --driver-memory 3g /opt/jobs/03_export_annotation_pool.py
Output (host): data/annotation/pool.jsonl
"""
import argparse, json, os
from pyspark.sql import SparkSession, functions as F, Window

p = argparse.ArgumentParser()
p.add_argument("--processed", default="hdfs://namenode:8020/cybecage/processed")
p.add_argument("--raw", default="hdfs://namenode:8020/cybecage/raw")
p.add_argument("--out", default="/data/annotation/pool.jsonl")
p.add_argument("--exclude-file", default="/data/annotation/export.json",
               help="Label Studio export; CVEs already annotated there are left out")
p.add_argument("--per-eco", type=int, default=200)
p.add_argument("--per-year", type=int, default=35)
p.add_argument("--min-year", type=int, default=2010)
p.add_argument("--min-len", type=int, default=40)
p.add_argument("--max-len", type=int, default=1200)
p.add_argument("--seed", type=int, default=42)
a = p.parse_args()

spark = SparkSession.builder.appName("cybecage-annotation-pool").config(
    "spark.sql.shuffle.partitions", 16).getOrCreate()
spark.sparkContext.setLogLevel("WARN")

excluded = set()
if os.path.exists(a.exclude_file):
    for t in json.load(open(a.exclude_file, encoding="utf-8")):
        if t.get("annotations") and t["data"].get("cve_id"):
            excluded.add(t["data"]["cve_id"])
print("Excluding already-annotated CVEs:", len(excluded))

base = (spark.read.parquet(f"{a.processed}/normalized/nvd_cves")
        .filter(~F.coalesce(F.col("is_rejected"), F.lit(False)))
        .filter(F.col("description").isNotNull())
        .filter(~F.col("description").contains("** REJECT **"))
        .filter(F.length("description").between(a.min_len, a.max_len))
        .filter(F.col("published_year") >= a.min_year)
        .select("cve_id", F.col("description").alias("text"), F.col("published_year").alias("year")))
if excluded:
    base = base.filter(~F.col("cve_id").isin(list(excluded)))

pk = (spark.read.parquet(f"{a.processed}/affected_packages")
      .filter(F.col("ecosystem").isin("pypi", "npm", "packagist") & F.col("cve_id").isNotNull())
      .groupBy("cve_id")
      .agg(F.array_sort(F.collect_set("ecosystem")).alias("ecosystems"),
           F.collect_set("package_name_raw").alias("packages"),
           F.array_distinct(F.flatten(F.collect_list("fixed_versions"))).alias("fixed_versions")))

A = (base.join(pk, "cve_id", "inner").withColumn("stratum", F.col("ecosystems")[0]))
A = (A.withColumn("_r", F.row_number().over(Window.partitionBy("stratum").orderBy(F.rand(a.seed))))
      .filter(F.col("_r") <= a.per_eco).drop("_r").withColumn("pool", F.lit("osv_linked")))

B = base.join(A.select("cve_id"), "cve_id", "left_anti")
B = (B.withColumn("stratum", F.col("year").cast("string"))
      .withColumn("_r", F.row_number().over(Window.partitionBy("stratum").orderBy(F.rand(a.seed))))
      .filter(F.col("_r") <= a.per_year).drop("_r")
      .withColumn("pool", F.lit("random"))
      .withColumn("ecosystems", F.array().cast("array<string>"))
      .withColumn("packages", F.array().cast("array<string>"))
      .withColumn("fixed_versions", F.array().cast("array<string>")))

cols = ["cve_id", "text", "year", "pool", "stratum", "ecosystems", "packages", "fixed_versions"]
pool = A.select(*cols).unionByName(B.select(*cols)).dropDuplicates(["cve_id"])

# vendor / product names NVD lists (CPE) for exactly these CVEs -> drafts for VENDOR / SOFTWARE
cves = (spark.read.option("multiLine", True).json(f"{a.raw}/nvd/full_*.json")
        .select(F.explode("vulnerabilities").alias("v")).select("v.cve.*"))
if "configurations" in cves.columns:
    js = F.to_json("configurations")
    rx = "cpe:2[.]3:[ao]:([^:\"]+):([^:\"]+):"
    cpe = (cves.select(F.upper(F.trim("id")).alias("cve_id"), js.alias("js"))
           .join(F.broadcast(pool.select("cve_id")), "cve_id")
           .select("cve_id",
                   F.expr(f"array_distinct(regexp_extract_all(js, '{rx}', 1))").alias("cpe_vendors"),
                   F.expr(f"array_distinct(regexp_extract_all(js, '{rx}', 2))").alias("cpe_products"))
           .dropDuplicates(["cve_id"]))
    pool = pool.join(cpe, "cve_id", "left")
else:
    pool = (pool.withColumn("cpe_vendors", F.array().cast("array<string>"))
                .withColumn("cpe_products", F.array().cast("array<string>")))
pool = pool.persist()
print("Pool size:", pool.count())
pool.groupBy("pool", "stratum").count().orderBy("pool", "stratum").show(60, truncate=False)

rows = pool.orderBy(F.rand(a.seed + 1)).toJSON().collect()   # random order: annotate in any order, stay unbiased
os.makedirs(os.path.dirname(a.out), exist_ok=True)
with open(a.out, "w", encoding="utf-8") as f:
    f.write("\n".join(rows) + "\n")
print("Wrote", a.out)
spark.stop()
