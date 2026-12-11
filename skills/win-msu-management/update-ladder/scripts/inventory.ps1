# Read-only guest inventory for update-ladder. Prints one JSON document.
# Non-admin steps: registry, CIM hotfix list, file versions, .NET registry.
# Package-level detail (Get-WindowsPackage) needs elevation; it is skipped
# automatically when not elevated, so the script never mutates anything.

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$net = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue

$hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 |
    ForEach-Object { $_.HotFixID + " " + $_.Description + " " + $_.InstalledOn })

$packages = @()
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
    $packages = @(Get-WindowsPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageName -match 'KB' } |
        Select-Object -First 40 |
        ForEach-Object { $_.PackageIdentity -as [string] })
    if (-not $packages.Length) {
        $packages = @(dism.exe /Online /Get-Packages /Format:Table 2>$null | Select-String -Pattern 'KB\d+' | ForEach-Object { $_.Matches[0].Value } | Select-Object -Unique -First 40)
    }
}

$samples = @{}
$gac = Join-Path $env:SystemRoot 'Microsoft.Net\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll'
if (Test-Path $gac) { $samples.SystemWeb = (Get-Item $gac).VersionInfo.FileVersion }
$cs = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\coregen' 

$pending = $false
if ($isAdmin) {
    $rebootKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $pending = (Test-Path $rebootKey)
}

$out = @{
    os        = [System.Environment]::OSVersion.VersionString
    build     = $cv.CurrentBuildNumber
    ubr       = $cv.UBR
    displayVersion = $cv.DisplayVersion
    dotnet    = if ($net) { "release=" + $net.Release + " version=" + $net.Version } else { "not-found" }
    hotfixes  = $hotfixes
    packages  = $packages
    wu_pending_reboot = $pending
    inventory_complete = $isAdmin
    samples   = $samples
}

$out | ConvertTo-Json -Depth 4
