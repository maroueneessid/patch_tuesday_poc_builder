# Pin / unpin guest OS from automatic cumulative updates while a baseline is held.
# Usage:
#   powershell -File pin_updates.ps1 pin ;  powershell -File pin_updates.ps1 unpin
# pin   -> sets AU policy NoAutoUpdate=1 (group-policy-managed; survives servicing)
# unpin -> removes NoAutoUpdate (back to OS default behavior)
# Elevation required for either. State is printed as key=value pairs for evidence.

$ErrorActionPreference = "Stop"
$auKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$mode = $args[0]

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    "run-as-admin-required"
    exit 1
}

if ($mode -eq "pin") {
    New-Item -Path $auKey -Force -ErrorAction SilentlyContinue | Out-Null
    New-ItemProperty -Path $auKey -Name NoAutoUpdate -PropertyType DWord -Value 1 -Force | Out-Null
    "autoupdate=disabled policy=NoAutoUpdate=1"
    exit 0
}

if ($mode -eq "unpin") {
    Remove-ItemProperty -Path $auKey -Name NoAutoUpdate -ErrorAction SilentlyContinue
    "autoupdate=default policy=NoAutoUpdate-removed"
    exit 0
}

"Usage: pin_updates.ps1 <pin|unpin>"
exit 1
