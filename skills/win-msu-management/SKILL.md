---
name: win-msu-management
description: Controlled security-only Windows update ladder for lab VMs — pin a machine to a chosen Patch Tuesday state (e.g. the month before the one under research), install specific KB MSUs manually, verify, checkpoint-pin, and roll with evidence. Use whenever a Windows VM needs to be moved to a specific security-update baseline or endpoint state, or when specific KB MSUs must be fetched/installed outside Windows Update.
---

# win-msu-management — security-only Windows update ladder

Verified end-to-end on the Win11 lab VM (2026-12-11): checkpoint-restore → fetch → install →
reboot → recheck (26300.9457 → 26300.9974, ntoskrnl.exe 10.0.26100.9974, KB5132061+KB5132688).
Also verified on WinSrv25 (2026-12-11): 26100.32230 (Jan 2026 state) → 26100.33822, KB5131080+KB5131079,
ntoskrnl.exe 10.0.26100.33822, kdnet provisioned on port 50036.

## Lab machine inventory

| | Win11 | WinSrv25 |
|---|---|---|
| Role | client/workstation CVEs, PoC host | **Service/Server + Active Directory CVEs** (Domain Controller, domain `LAB`) |
| Arch/build | x64, 26100/26200/26300 family | x64, **26100 family, server SKU** (display label "24H2") |
| Guest IP | 192.168.2.110 | 192.168.2.112 (external switch `KDNET`) |
| Logon | env-resolved hyperv credentials | `LAB\administrator` / `p@ssword123` (LAB-ONLY default, per lab owner) |
| Update policy | `NoAutoUpdate=1` policy pin while holding baseline (reversible) | **policy `NoAutoUpdate=1` + `wuauserv` Disabled** (forceful, per lab owner; re-enable by removing policy + `Set-Service wuauserv -StartupType Manual`) |
| kdnet | port 50035 (see hyperv-kdnet-kd-mcp skill record) | port 50036, `net:port=50036,key=75f8d.ece40.bcafe.665d6` |
| Baseline 2026-12-11 | 26300.9974 checkpoint `baseline-nov2026-9974` | 26100.33822 checkpoint `baseline-2026-11-33822` |
| Rollback chain | `update-ladder-pre-install-nov2026` → `update-ladder-pre-nov2026` | `update-ladder-pre-install-2026-11-server` → `winsrv25-pre-provisioning` |

Server notes (WinSrv25 = Domain Controller):
- **PowerShell Direct (every hyperv_guest_* tool) needs DOMAIN creds** on a DC — the local SAM is
  gone after promotion; unqualified `Administrator` fails with "The credential is invalid". Use
  `LAB\administrator`. Guest calls can transiently fail auth immediately after a reboot — wait
  for the directory services to come up (~2 min) and retry once.
- **Is it a DC?** port 88 (Kerberos) listening on the guest = AD hosted there; member servers
  don't listen on 88. This is the quick discriminator for the local-vs-domain credential question.
- Server KB discovery: same tools work — WU COM scan on the guest shows only the superseding
  server set; the month's server LCU comes from the current server LCU's help-page history table
  (`support.microsoft.com/help/<serverLCU>` links: `December 10, 2026—KB5143580 (OS Build 26100.34034)`
  style lines) and from `support.microsoft.com/help/<serverLCU>` direct CDN msu links, identical
  `catalog.sf.dl.delivery.mp.microsoft.com` pattern as client.
- Server .NET rollups follow the same no-rollup-some-months rule as client (Nov 2026: none).

## Reproducibility contract (every month, no exceptions)

- **No months/KB ids are hard-coded in any script.** Scripts are parametrized; verified by audit.
  Months appear only in *example text* of the skill itself.
- **Request semantics**: when the user asks for "patch tuesday <YYYY-MM>" for month M:
  1. study-month M = CVE list + KB files + MSUs of M (the "after" / diff target side);
  2. baseline = **M-1 security state** (the "before" side) — year rollover automatic
     (M=`01` → baseline = December of the *previous* year; verified: `2027-01 → 2026-12`,
     `2026-01 → 2025-12`).
- **Manifest regeneration**: never hand-edit KB ids; run
  `python update-ladder/scripts/make_baseline_manifest.py <YYYY-MM>` which writes
  `update-ladder/manifests/baseline-<YYYY-MM>.json` with discovery recipes for every KB field.
  Ground each field via its recipe (CVE feed → catalog search → help-page links), recording
  `value` + verified_by. `update-ladder/kb_manifest.json` stays the *current working instance*
  (the active research month's grounded manifest).
- The MSU ladder (checkpoint → fetch → install → reboot → recheck → pin) is identical for any
  month; only the manifest inputs differ.

## Hard rules

1. **Security updates only.** Never install preview/non-security LCUs unless the user explicitly
   wants diff-parity state. SSU in scope only as the prerequisite bundled with / required by a
   security LCU.
2. **Checkpoint before every install** (`baseline-<month>-pre`), and again for the *install
   attempt* itself (`update-ladder-pre-install-<month>`) so a revert doesn't lose staged files.
   Rollback = restore checkpoint. LCU uninstall via DISM is unreliable.
3. **One VM per session; only the assigned guest.** Host-side `hyperv_list_vms` is read-only and
   fine; never start/stop/checkpoint other VMs.
4. **Never pull massive lists into the session.** Filter server-side (guest scripts write only
   filtered log lines), chunk results (Tail / -First N), and prefer filtered tool APIs
   (`fetch_patch_tuesday_cves` returns the small high-exploitability list) over raw CVRF/CSVs.
   Where a bulk CSV is unavoidable, read it through a python filter, not line-by-line.
5. Guest commands that can exceed the MCP wait window run **detached** with a log file and are
   polled (pattern below). Elevated sessions swallow stdout — always redirect to a log file.

## Step 0 — Determine target KB set (evidence-gated)

- Source of truth: the Patch Tuesday outputs in the workspace root (`cves_<YYYY_MMM>.md`,
  `cve_file_mapping.md`) + `update-ladder/kb_manifest.json` (verified KB ids, expected UBR,
  grounding notes).
- Cross-check candidates against reality:
  - Catalog search (throttles — see pitfalls): `python update-ladder/scripts/catalog_download.py <outdir> search <KB>`
    gives rows incl. the exact build revision in the title, e.g. `2026-11 ... (KB5132061) (26300.9974)`.
  - Guest WU scan (only OFFERS current updates; superseded are pruned from the feed).
- **Check whether the month shipped a .NET rollup at all first**: some months ship none. Signal:
  the month's `fetch_patch_tuesday_cves` list has zero .NET Framework CVEs / zero .NET product KBs
  (a shipped .NET rollup always carries at least one attached .NET CVE). Verified example: Nov
  2026 → no .NET rollup; Dec 2026 → `KB5137299` (title format: `2026-12 Cumulative Update for
  .NET Framework 3.5 and 4.8.1 for Windows 11, version 26H2 (KB5137299)`).
- Record every discovered fact into `kb_manifest.json` before relying on it.

## Step 1 — MSU acquisition (verified paths, in order of reliability)

### Path B — KB support page direct links (VERIFIED PRIMARY)

Official `support.microsoft.com/help/<KBNUMBER>` pages embed **direct, stable CDN links** for
each package:

```
https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/<guid>/public/<file>.msu
```

Fetch the page, extract links matching `catalog.sf.dl | windowsupdate | .msu`, HEAD them for
exact size, download in-guest:

```powershell
# HEAD for expected size (small, safe)
(Get-WebRequest -Method Head -Uri <url>).Headers['Content-Length']
# in-guest detached downloader; BITS cmdlet may lack its interop on this build ->
# fall back to System.Net.WebClient (verified working for 509MB and 4.4GB files)
$wc = New-Object System.Net.WebClient; $wc.DownloadFile($url, "C:\update-staging\<name>.msu")
```

Verify downloaded size equals the HEAD size before install. This path needs no browser and works
for superseded updates that WU no longer offers.

### Path A — catalog dialog (manual link paste; fallback)

Catalog search scripting works; the dialog-driven URL resolution does not (opener-session state;
`ws3redir.aspx` legacy endpoint dead). Practical fallback: open the dialog in a browser, copy the
msu link into `python update-ladder/scripts/catalog_download.py <outdir> url <msu-url>`.

### Path C — guest WU COM (current-state only; not for superseded baselines)

`IncludePotentiallySupersededUpdates = $true` exists on 26H2 (get it via
`Get-Member` — the property is `IncludePotentiallySupersededUpdates`, NOT
`IncludeSupersededUpdates`), but the feed still prunes fully-superseded KBs, so it only surfaces
the current month (and .NET current KB). Use for the "latest security state" endpoint, never for
a pinned past month.

### What the Patch Tuesday MCP tools provide (complementary)

`fetch_kb_updated_files` (per-KB file-version CSVs → used for verification/ghidriff), 
`fetch_patch_tuesday_cves` (small filtered list + KB mapping = security scope),
`download_patch_binaries` (individual patched/vulnerable binaries for diffs — NOT installers).

## Step 2 — Install (verified sequence)

Both packages in **one** DISM call, detached, elevated, logging to file:

```powershell
# checkpoint FIRST (rule 2), then detached:
& dism.exe /Online /English /Add-Package `
    /PackagePath:"C:\update-staging\kb5043080.msu" `   # checkpoint-CU package (pairing per help page)
    /PackagePath:"C:\update-staging\kb5132061.msu" /NoRestart *>> C:\update-staging\install.log
```

Verified behavior on this build: DISM may exit **552/0x80070228** with
`ProcessWithUpdateAgent | DoInstall` errors while staging has actually partially succeeded —
`RebootPending=True` is the giveaway. After a reboot the baseline applies. Judge success by the
post-reboot state, not by the DISM exit code alone. Do NOT treat 0x80070490 progress errors as
fatal (CBS noise; observed with successful final result).

Reboot gracefully (`Restart-Computer -Force` via elevated session or hyperv reset as fallback),
wait for boot, then verify.

## Step 3 — Verify (evidence)

```powershell
$cv  = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'   # CurrentBuildNumber, UBR, DisplayVersion
$net = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
Get-HotFix | Sort-Object InstalledOn -Descending            # KB ids must include the installed set
(Get-Item "$env:SystemRoot\System32\ntoskrnl.exe").VersionInfo.FileVersion  # e.g. 10.0.26100.9974
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
```

- Compare build/UBR against the manifest expectation; record observed values back.
- Optional deeper check: inner-file versions vs `kb*_fileinfo.csv` (python-filter only the rows).
- `RebootPending` must be False before declaring the state final.

## Step 4 — Pin + checkpoint

`update-ladder/scripts/pin_updates.ps1 pin` (reversible `NoAutoUpdate` policy; unpin at session
end), then `hyperv_checkpoint_create` named `baseline-<month>-<ubr>`. Both were done for the
baseline state in the verified run.

## Pitfalls (all observed in the verified run)

- **Catalog throttling**: identical queries start returning 0 rows; back off minutes, keep
  request count minimal, cache search rows (UUIDs/titles incl. build revision) once obtained.
- **Elevated guest sessions return empty stdout** — redirect everything into log files and read
  them from a second (non-elevated) call.
- **DISM exit 87 instantly** = argument mangling from scripted Start-Process arg lists; run DISM
  inline in an elevated session writing `*>> log` instead.
- **BITS Start-BitsTransfer cmdlet broken** on this guest (missing interop assembly) — use
  `System.Net.WebClient` fallback; downloads of ~4.4GB complete fine.
- **`*>> log` captures DISM's UTF-16 progress output** — logs look NUL-padded; parse
  accordingly or rely on dism.log / exit codes / post-state.
- **WU feed offers only superseding updates**; superseded KB ids vanish — do not waste probes
  searching the feed for past-month KBs (catalog + support page instead).
- **5-digit UBR era** (`26100.1xxxx`): compare revisions numerically; also expect feed revisions
  to differ from CVRF-documented ones (feed showed .10251 for a .10248-documented month).
- Guest WU/CBS operations saturate the guest — PowerShell Direct calls time out under load.
  Detach long jobs; poll with spaced, small calls; never re-run a big job because one poll timed
  out (check for running processes first).

## Detached + poll pattern (canonical)

```powershell
# launcher (write script, start hidden, return immediately)
$script | Out-File C:\update-staging\step.ps1 -Encoding utf8
Start-Process powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\update-staging\step.ps1' -WindowStyle Hidden
# poller (small, frequent)
Get-Content C:\update-staging\step.log -Tail N ; Get-Process stepproc -ErrorAction SilentlyContinue
```

## Bookkeeping

- `update-ladder/manifests/baseline-<YYYY-MM>.json` = generated per research request (generator
  script); `update-ladder/kb_manifest.json` = the current working (grounded) instance.
- One attempt record per guest cycle (manual `attempts/attempt-NNN.json`, seven fields) when the
  pocsmith MCP is absent.
- Supporting scripts live in `update-ladder/scripts/` (catalog_download, inventory, install_baseline,
  pin_updates). Guest-side artifacts under `C:\update-staging\` (logs + MSUs) are disposable.
