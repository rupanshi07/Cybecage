"""CybeCage Spark ETL: clean -> normalise -> deduplicate -> integrate -> Parquet.

Run (inside the spark container):
  /opt/spark/bin/spark-submit --master "local[*]" --driver-memory 3g /opt/jobs/01_etl.py
Scalability runs: see --nvd-glob / --osv-glob / --tag (README in chat).
"""
import argparse, json, os, time
from pyspark.sql import SparkSession, functions as F, Window
from pyspark.sql.types import StructType

p = argparse.ArgumentParser()
p.add_argument("--in-root", default="hdfs://namenode:8020/cybecage/raw")
p.add_argument("--out-root", default="hdfs://namenode:8020/cybecage/processed")
p.add_argument("--nvd-glob", default="full_*.json")
p.add_argument("--osv-glob", default="*.jsonl")
p.add_argument("--shuffle-partitions", type=int, default=16)
p.add_argument("--tag", default="full")
p.add_argument("--metrics-file", default="/data/metrics/runs.jsonl")
a = p.parse_args()

spark = (SparkSession.builder.appName(f"cybecage-etl-{a.tag}")
         .config("spark.sql.shuffle.partitions", a.shuffle_partitions).getOrCreate())
spark.sparkContext.setLogLevel("WARN")


def has_field(df, col, field):
    dt = df.schema[col].dataType if col in df.columns else None
    return isinstance(dt, StructType) and field in dt.fieldNames()


def norm_sev(c):
    u = F.upper(F.trim(c.cast("string")))
    return (F.when(u.isin("CRITICAL", "HIGH", "MEDIUM", "LOW"), u)
             .when(u == "MODERATE", F.lit("MEDIUM")))  # anything else stays NULL, never invented


def jvm_path(uri):
    return spark._jvm.org.apache.hadoop.fs.Path(uri)


def size_bytes(uri):
    path = jvm_path(uri)
    fs = path.getFileSystem(spark._jsc.hadoopConfiguration())
    st = fs.globStatus(path)
    if not st:
        return 0
    return sum(fs.getContentSummary(s.getPath()).getLength() for s in st)


# ------------------------------------------------------------------ NVD
nvd_in = f"{a.in_root}/nvd/{a.nvd_glob}"
raw = spark.read.option("multiLine", True).json(nvd_in)
nvd_input_partitions = raw.rdd.getNumPartitions()
cves = raw.select(F.explode("vulnerabilities").alias("v")).select("v.cve.*")

mf = set(cves.schema["metrics"].dataType.fieldNames()) if "metrics" in cves.columns else set()
sev, score, ver = [], [], []
for name, v in [("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")]:
    if name in mf:
        m = F.col(f"metrics.{name}")[0]
        sev.append(m["cvssData"]["baseSeverity"])
        score.append(m["cvssData"]["baseScore"])
        ver.append(F.when(m.isNotNull(), F.lit(v)))
if "cvssMetricV2" in mf:
    m = F.col("metrics.cvssMetricV2")[0]
    sev.append(m["baseSeverity"])
    score.append(m["cvssData"]["baseScore"])
    ver.append(F.when(m.isNotNull(), F.lit("2.0")))
cwe = (F.expr("array_distinct(filter(flatten(transform(weaknesses, w -> transform(w.description, d -> d.value))),"
              " x -> x like 'CWE-%'))") if "weaknesses" in cves.columns
       else F.lit(None).cast("array<string>"))

nvd = cves.select(
    F.upper(F.trim("id")).alias("cve_id"),
    F.to_timestamp("published").alias("published"),
    F.to_timestamp("lastModified").alias("last_modified"),
    F.col("vulnStatus").alias("vuln_status"),
    F.trim(F.regexp_replace(
        F.expr("filter(descriptions, d -> d.lang = 'en')[0].value"), r"\s+", " ")).alias("description"),
    (norm_sev(F.coalesce(*sev)) if sev else F.lit(None).cast("string")).alias("severity"),
    (F.coalesce(*score).cast("double") if score else F.lit(None).cast("double")).alias("cvss_score"),
    (F.coalesce(*ver) if ver else F.lit(None).cast("string")).alias("cvss_version"),
    cwe.alias("cwe_ids"),
).filter(F.col("cve_id").rlike(r"^CVE-\d{4}-\d{4,}$"))  # drop malformed ids

w = Window.partitionBy("cve_id").orderBy(F.col("last_modified").desc_nulls_last())
nvd = (nvd.withColumn("_rn", F.row_number().over(w)).filter("_rn = 1").drop("_rn")
          .withColumn("published_year", F.year("published"))
          .withColumn("is_rejected", F.col("vuln_status") == "Rejected")
          .withColumn("source", F.lit("NVD"))
          .repartition(8).persist())

# ------------------------------------------------------------------ OSV
osv = spark.read.json(f"{a.in_root}/osv/{a.osv_glob}")
is_mal = F.col("id").startswith("MAL-")
osv_sev = (norm_sev(F.col("database_specific.severity"))
           if has_field(osv, "database_specific", "severity") else F.lit(None).cast("string"))

flat = (osv.withColumn("a", F.explode_outer("affected"))
        .select(
            F.col("id").alias("advisory_id"),
            F.to_timestamp("published").alias("published"),
            F.to_timestamp("modified").alias("modified"),
            F.col("summary"),
            is_mal.alias("is_malware"),
            F.upper(F.coalesce(
                F.expr("filter(aliases, x -> upper(x) like 'CVE-%')[0]"),
                F.when(F.upper(F.col("id")).startswith("CVE-"), F.col("id")))).alias("cve_id"),
            F.col("a.package.ecosystem").alias("ecosystem_raw"),
            F.col("a.package.name").alias("package_name_raw"),
            F.to_json("a.ranges").alias("ranges_json"),
            F.col("a.versions").alias("explicit_versions"),
            F.expr("filter(flatten(transform(a.ranges, r -> transform(r.events, e -> e.fixed))),"
                   " x -> x is not null)").alias("fixed_versions"),
            osv_sev.alias("osv_severity"),
        )
        .withColumn("ecosystem", F.lower(F.trim(F.split("ecosystem_raw", ":")[0])))
        .withColumn("package_name_norm",
                    F.when(F.col("ecosystem") == "pypi",
                           F.regexp_replace(F.lower(F.col("package_name_raw")), r"[-_.]+", "-"))
                     .otherwise(F.lower(F.trim("package_name_raw"))))
        .withColumn("source", F.lit("OSV")))

osv_malware = flat.filter("is_malware").select(
    "advisory_id", "published", "ecosystem", "package_name_norm", "summary").dropDuplicates(
    ["advisory_id", "ecosystem", "package_name_norm"])
adv = (flat.filter(~F.col("is_malware")).drop("is_malware")
       .dropDuplicates(["advisory_id", "ecosystem", "package_name_norm", "ranges_json"])
       .persist())

# ------------------------------------------------------------------ KEV
kev = (spark.read.option("multiLine", True).json(f"{a.in_root}/cisa_kev/kev.json")
       .select(F.explode("vulnerabilities").alias("v")).select("v.*")
       .select(F.upper(F.trim("cveID")).alias("cve_id"),
               F.col("vendorProject").alias("kev_vendor"),
               F.col("product").alias("kev_product"),
               F.to_date("dateAdded").alias("kev_date_added"),
               F.to_date("dueDate").alias("kev_due_date"),
               F.col("knownRansomwareCampaignUse").alias("kev_ransomware_use"),
               F.col("requiredAction").alias("kev_required_action"),
               F.lit(True).alias("is_kev"))
       .dropDuplicates(["cve_id"]))

# ------------------------------------------------------------------ Integration (wide: join + groupBy)
osv_agg = (adv.filter(F.col("cve_id").isNotNull()).groupBy("cve_id")
           .agg(F.collect_set("ecosystem").alias("osv_ecosystems"),
                F.countDistinct("advisory_id").alias("osv_advisory_count")))

vuln_meta = (nvd.join(F.broadcast(kev), "cve_id", "left")
             .withColumn("is_kev", F.coalesce("is_kev", F.lit(False)))
             .join(osv_agg, "cve_id", "left"))

affected = (adv.join(nvd.select("cve_id", F.col("severity").alias("nvd_severity"), "cvss_score"),
                     "cve_id", "left")
            .join(F.broadcast(kev.select("cve_id", "is_kev")), "cve_id", "left")
            .withColumn("is_kev", F.coalesce("is_kev", F.lit(False)))
            .withColumn("severity", F.coalesce("osv_severity", "nvd_severity")))

outputs = {
    "normalized/nvd_cves": nvd,
    "normalized/osv_advisories": adv,
    "normalized/osv_malware": osv_malware,
    "normalized/kev": kev,
    "vulnerability_metadata": vuln_meta,
    "affected_packages": affected,
}

t0 = time.time()
for name, df in outputs.items():
    df.write.mode("overwrite").parquet(f"{a.out_root}/{name}")
seconds = round(time.time() - t0, 1)

# ------------------------------------------------------------------ Metrics (outside the timer)
counts = {n: spark.read.parquet(f"{a.out_root}/{n}").count() for n in outputs}
metrics = {
    "tag": a.tag, "nvd_glob": a.nvd_glob, "osv_glob": a.osv_glob,
    "input_bytes": size_bytes(nvd_in) + size_bytes(f"{a.in_root}/osv/{a.osv_glob}")
                   + size_bytes(f"{a.in_root}/cisa_kev/kev.json"),
    "nvd_input_partitions": nvd_input_partitions,
    "shuffle_partitions": a.shuffle_partitions,
    "default_parallelism": spark.sparkContext.defaultParallelism,
    "row_counts": counts,
    "pipeline_seconds": seconds,
    "output_bytes": size_bytes(f"{a.out_root}/*"),
    "master": spark.sparkContext.master,
}
print("RUN METRICS:", json.dumps(metrics, indent=2))
try:
    os.makedirs(os.path.dirname(a.metrics_file), exist_ok=True)
    with open(a.metrics_file, "a") as f:
        f.write(json.dumps(metrics) + "\n")
except Exception as e:
    print("could not write metrics file:", e)
spark.stop()
