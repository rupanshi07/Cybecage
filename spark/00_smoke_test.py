"""Smoke test: can Spark read HDFS? Expected KEV count = number printed by collector (1810)."""
from pyspark.sql import SparkSession, functions as F

spark = SparkSession.builder.appName("cybecage-smoke").getOrCreate()
HDFS = "hdfs://namenode:8020/cybecage/raw"

kev = spark.read.option("multiLine", True).json(f"{HDFS}/cisa_kev/kev.json")
kev = kev.select(F.explode("vulnerabilities").alias("v")).select("v.*")
print("KEV rows:", kev.count())

osv = spark.read.json(f"{HDFS}/osv/*.jsonl")
print("OSV rows:", osv.count())
osv.groupBy(F.split("id", "-")[0].alias("prefix")).count().orderBy(F.desc("count")).show(10)

nvd = spark.read.option("multiLine", True).json(f"{HDFS}/nvd/full_*.json")
print("NVD pages read:", nvd.count())
spark.stop()
