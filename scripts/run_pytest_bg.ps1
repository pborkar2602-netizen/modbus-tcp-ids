$startTime = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
"[$startTime] Starting pytest -q" | Out-File -FilePath tests_progress.log -Encoding utf8
pytest -q | Out-File -FilePath pytest_raw.log -Encoding utf8
$endTime = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
"[$endTime] Finished pytest -q" | Out-File -FilePath tests_progress.log -Append -Encoding utf8
