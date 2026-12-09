# Rebuild HDFS from the raw files on D: and regenerate the processed tables.
# Run from the project root:   .\scripts\rebuild_hdfs.ps1
# (If PowerShell blocks it: Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass)
# WARNING: removes the Hadoop/Spark containers and everything stored inside HDFS.
# Your files in data\ and your Label Studio project are NOT touched.

$ErrorActionPreference = "Stop"
docker compose down
docker compose up -d

Write-Host "Waiting for the DataNode to register..."
$ok = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Seconds 5
    $r = docker compose exec -T namenode hdfs dfsadmin -report 2>$null | Select-String "Live datanodes \(1\)"
    if ($r) { $ok = $true; break }
}
if (-not $ok) { Write-Host "DataNode did not register. Check: docker compose logs datanode --tail 30"; exit 1 }

docker compose exec -T namenode hdfs dfsadmin -safemode wait
docker compose exec -T namenode bash /scripts/load_hdfs.sh
docker compose exec -T spark /opt/spark/bin/spark-submit --master "local[*]" --driver-memory 3g /opt/jobs/01_etl.py
Write-Host "Done. HDFS is loaded and /cybecage/processed is rebuilt."
