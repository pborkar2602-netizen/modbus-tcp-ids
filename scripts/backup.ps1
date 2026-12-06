# Routine backup script for modbus-ids
param(
    [string]$RepoDir = (Get-Location).Path,
    [string]$BackupDirE = "E:\MODBUS\backups",
    [string]$BackupDirC = "C:\modbus-ids-backups",
    [string]$OneDriveDir = "",
    [switch]$SkipOneDrive
)

$ErrorActionPreference = "Stop"

Write-Host "================================================================================"
Write-Host "MODBUS-IDS BACKUP AUDIT & RETENTION ENFORCEMENT"
Write-Host "================================================================================"
Write-Host "Retention Rule: Keep newest 10 git bundles per directory ($BackupDirE, $BackupDirC, and OneDrive if enabled); never delete if <= 10 bundles exist."
Write-Host "================================================================================"

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

if (-not (Test-Path $BackupDirE)) {
    New-Item -ItemType Directory -Path $BackupDirE -Force | Out-Null
}
if (-not (Test-Path $BackupDirC)) {
    New-Item -ItemType Directory -Path $BackupDirC -Force | Out-Null
}

function Show-BundleInventory($dir, $label) {
    Write-Host "--- Bundles in $label ($dir) ---"
    if (Test-Path $dir) {
        $bundles = @(Get-ChildItem -Path $dir -Filter "modbus-ids_*.bundle" | Sort-Object LastWriteTime -Descending)
        if ($bundles.Count -eq 0) {
            Write-Host "  (None found)"
        } else {
            foreach ($b in $bundles) {
                Write-Host "  $($b.Name)  $($b.Length) bytes  $($b.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))"
            }
        }
        Write-Host "  Count: $($bundles.Count)"
    } else {
        Write-Host "  (Directory does not exist)"
        Write-Host "  Count: 0"
    }
}

function Resolve-OneDriveBackupDir() {
    if ($SkipOneDrive) {
        return $null
    }
    if ($OneDriveDir -ne "") {
        return $OneDriveDir
    }
    if ($env:OneDrive -and (Test-Path $env:OneDrive)) {
        return (Join-Path $env:OneDrive "modbus-ids-backups")
    }
    return $null
}

$odBackupDir = Resolve-OneDriveBackupDir

Write-Host "`n[BEFORE ROTATION] Bundle Inventory:"
Show-BundleInventory $BackupDirE "E: Drive"
Show-BundleInventory $BackupDirC "C: Drive"
if ($odBackupDir) {
    Show-BundleInventory $odBackupDir "OneDrive Local Folder"
}

Write-Host "`n[REPO REFS SNAPSHOT] ($RepoDir):"
$headSha = (& git -C $RepoDir rev-parse HEAD)
if ($LASTEXITCODE -ne 0) {
    throw "git rev-parse HEAD failed"
}
Write-Host "  HEAD: $headSha"
& git -C $RepoDir show-ref --heads --tags | ForEach-Object { Write-Host "  $_" }

$bundleName = "modbus-ids_${timestamp}.bundle"
$bundlePathE = Join-Path $BackupDirE $bundleName
$bundlePathC = Join-Path $BackupDirC $bundleName

Write-Host "`nCreating git bundle: $bundlePathE"
& git -C $RepoDir bundle create $bundlePathE --all
if ($LASTEXITCODE -ne 0) {
    throw "git bundle create failed with exit code $LASTEXITCODE"
}

Write-Host "Verifying bundle integrity (git bundle verify)..."
& git bundle verify $bundlePathE
if ($LASTEXITCODE -ne 0) {
    throw "git bundle verify failed on E:"
}

$verifyScript = Join-Path $PSScriptRoot "verify_bundle.py"
Write-Host "`nVerifying bundle refs & HEAD SHA256 uniqueness ($verifyScript)..."
& python $verifyScript --repo $RepoDir --bundle $bundlePathE --backup-dir $BackupDirE
if ($LASTEXITCODE -ne 0) {
    throw "verify_bundle.py failed with exit code $LASTEXITCODE"
}

$sizeE = (Get-Item $bundlePathE).Length
$hashE = (Get-FileHash -Path $bundlePathE -Algorithm SHA256).Hash
Write-Host "Bundle E: Size = $sizeE bytes | SHA256 = $hashE"

Write-Host "Copying bundle to $BackupDirC..."
Copy-Item -Path $bundlePathE -Destination $bundlePathC -Force

$hashC = (Get-FileHash -Path $bundlePathC -Algorithm SHA256).Hash
Write-Host "Bundle C: SHA256 = $hashC"
if ($hashE -ne $hashC) {
    throw "SHA256 mismatch between E: and C: ($hashE != $hashC)"
}
Write-Host "SHA256 match verified successfully."

function Invoke-BundleRotation($dir) {
    if (Test-Path $dir) {
        $bundles = @(Get-ChildItem -Path $dir -Filter "modbus-ids_*.bundle" | Sort-Object LastWriteTime -Descending)
        if ($bundles.Count -gt 10) {
            $toRemove = $bundles | Select-Object -Skip 10
            foreach ($item in $toRemove) {
                Write-Host "Rotating old backup: $($item.FullName)"
                Remove-Item -Path $item.FullName -Force
            }
        } else {
            Write-Host "No rotation needed for $dir ($($bundles.Count) <= 10 bundles present)"
        }
    }
}

Write-Host "`nExecuting rotation (keeping newest 10, never deleting if <= 10)..."
Invoke-BundleRotation $BackupDirE
Invoke-BundleRotation $BackupDirC

if ($odBackupDir) {
    if (-not (Test-Path $odBackupDir)) {
        New-Item -ItemType Directory -Path $odBackupDir -Force | Out-Null
    }
    $bundlePathOD = Join-Path $odBackupDir $bundleName
    Copy-Item -Path $bundlePathE -Destination $bundlePathOD -Force
    $sizeOD = (Get-Item $bundlePathOD).Length
    Write-Host "OneDrive copy: $bundlePathOD (Size: $sizeOD bytes) - copied to the local OneDrive folder; not signed in, no cloud sync"
    Invoke-BundleRotation $odBackupDir
} else {
    Write-Host "OneDrive copy skipped or no local OneDrive folder found; not signed in, no cloud sync"
}

Write-Host "`n[AFTER ROTATION] Bundle Inventory:"
Show-BundleInventory $BackupDirE "E: Drive"
Show-BundleInventory $BackupDirC "C: Drive"
if ($odBackupDir) {
    Show-BundleInventory $odBackupDir "OneDrive Local Folder"
}

Write-Host "`nBackup and rotation completed successfully."
