# Guest-side ordered MSU installer (elevated).
# Usage: powershell -ExecutionPolicy Bypass -File install_baseline.ps1 <msu1> [msu2 ...]
# Expected order from kb_manifest.json "install_order": SSU, LCU, .NET CU.
# DISM add-package is used in /NoRestart mode; the caller decides when to reboot.
# Exit codes: 0 = all applied, 3010 = applied but reboot pending, 1 = failure(s).

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    "run-as-admin-required"
    exit 1
}

if ($args.Count -lt 1) {
    "Usage: install_baseline.ps1 <msu1> [msu2 ...]"
    exit 1
}

$fail = $false
$pending = $false

foreach ($msu in $args) {
    if (-not (Test-Path $msu)) { "missing-file: $msu"; $fail = $true; continue }
    "install-begin: $msu"
    $p = Start-Process -FilePath dism.exe -ArgumentList @("/Online", "/Add-Package", "/PackagePath:$msu", "/NoRestart") -Wait -PassThru
    $code = $p.ExitCode
    "dism-exit=$code file=$msu"
    if ($code -eq 3010) { $pending = $true }
    elseif ($code -ne 0) {
        # 1726 / 127 sometimes indicate already-applied packages; surface for triage
        if ($code -in 1726, 127) { "note: code may mean already-applied - verify with inventory"
        } else { "install-failed"; $fail = $true }
    }
    Start-Sleep -Seconds 2
    "install-end: $msu"
}

"reboot-pending=$pending"
if ($fail) { exit 1 }
if ($pending) { exit 3010 }
exit 0
