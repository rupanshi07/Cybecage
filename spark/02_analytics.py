"""CybeCage analytics: groupBy / join summaries over the processed Parquet.
Run:  /opt/spark/bin/spark-submit --master "local[*]" --driver-memory 3g /opt/jobs/02_analytics.py
"""
import argparse
from pyspark.sql import SparkSession, functions as F

p = argparse.ArgumentParser()
p.add_argument("--processed", default="hdfs://namenode:8020/cybecage/processed")
p.add_argument("--out-root", default="hdfs://namenode:8020/cybecage/analytics")
a = p.parse_args()

spark = SparkSession.builder.appName("cybecage-analytics").config(
    "spark.sql.shuffle.partitions", 16).getOrCreate()
spark.sparkContext.setLogLevel("WARN")

meta = spark.read.parquet(f"{a.processed}/vulnerability_metadata").filter(~F.col("is_rejected"))
pk = spark.read.parquet(f"{a.processed}/affected_packages")
mal = spark.read.parquet(f"{a.processed}/normalized/osv_malware")

results = {
    "severity_distribution": meta.groupBy("severity").count().orderBy(F.desc("count")),
    "yearly_trends": meta.groupBy("published_year").count().orderBy("published_year"),
    "yearly_severity": meta.groupBy("published_year", "severity").count().orderBy("published_year", "severity"),
    "ecosystem_distribution": pk.groupBy("ecosystem").agg(
        F.countDistinct("advisory_id").alias("advisories"),
        F.countDistinct("package_name_norm").alias("packages")).orderBy(F.desc("advisories")),
    "ecosystem_severity": pk.groupBy("ecosystem", "severity").agg(
        F.countDistinct("advisory_id").alias("advisories")),
    "top_affected_packages": pk.groupBy("ecosystem", "package_name_norm").agg(
        F.countDistinct("advisory_id").alias("advisories")).orderBy(F.desc("advisories")).limit(25),
    "top_cwe": meta.select(F.explode(F.array_distinct("cwe_ids")).alias("cwe")).groupBy("cwe").count()
                   .orderBy(F.desc("count")).limit(25),
    "kev_by_severity": meta.groupBy("severity").agg(
        F.count("*").alias("total"),
        F.sum(F.col("is_kev").cast("int")).alias("kev"),
        F.round(100 * F.avg(F.col("is_kev").cast("int")), 3).alias("kev_pct")).orderBy(F.desc("kev")),
    "kev_by_year_added": meta.filter("is_kev").groupBy(F.year("kev_date_added").alias("year")).count().orderBy("year"),
    "malware_by_ecosystem": mal.groupBy("ecosystem").agg(
        F.countDistinct("advisory_id").alias("malware_reports")).orderBy(F.desc("malware_reports")),
}
for name, df in results.items():
    print(f"\n=== {name} ===")
    df.show(60, truncate=False)
    df.coalesce(1).write.mode("overwrite").parquet(f"{a.out_root}/{name}")
spark.stop()
