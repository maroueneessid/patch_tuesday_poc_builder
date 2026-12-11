# update-ladder — baseline pinning workflow for patch-diff research

Brings a lab VM (server or workstation) to the **patch level of the month before the one under
study** (or to the diff-parity level of any other chosen state), holds it there, and verifies the
result with evidence. Complements the PoC/diff pipeline: before/after comparisons only mean
something when the "before" is a known, reproducible state.

All KB ids are manifest-driven (`kb_manifest.json`). Values grounded in this workspace's files are
facts; anything not yet verified is an explicit `fill_in: true` placeholder.

## Phases

| Phase | Where | Tool | Output |
|---|---|---|---|
| 0. pick target | host | `kb_manifest.json` key | KB set + expected UBR |
| 1. inventory | guest | `scripts/inventory.ps1` (read-only; elevation only adds package detail) | JSON: build, UBR, hotfixes, .NET release, package list |
| 2. download | host | `python scripts/catalog_download.py <outdir> search <KB>:<arch>` or, after pasting the file URL from the catalog dialog opened in a browser: `python scripts/catalog_download.py <outdir> url <file-url>` | MSU + `.meta.json` (url, size, sha256). Search leg is live-verified; the dialog URL-resolve leg currently requires manual paste or a follow-up session implementing the dialog session flow (see notes). |
| 3. install | guest (elevated) | `powershell -File scripts/install_baseline.ps1 <ssu.msu> <lcu.msu> [<dotnet.msu>]` | DISM exit codes, reboot-pending flag |
| 4. pin/unpin | guest (elevated) | `powershell -File scripts/pin_updates.ps1 pin\|unpin` | policy state (reversible) |
| 5. verify | guest + host | re-run `inventory.ps1`; compare build/UBR/KB list vs manifest; cross-check inner-file versions after install against project `kb*_fileinfo.csv` | evidence JSON stored next to the analysis dir |
| 6. checkpoint | host | `hyperv_checkpoint_create` named `baseline-<month>-<build>` | rollback target |

Rollback policy: **checkpoint restore only** (LCU uninstall via DISM /Remove-Package is unreliable;
treat it as last resort and verify with a fresh inventory). .NET Framework CUs also appear under
guest Settings → Installed Updates as a secondary signal.

Install order matters and is fixed: **SSU → LCU → .NET CU** (SSU is a prerequisite in the same
monthly roll; .NET CU is standalone). Reboot after LCU before installing the .NET CU.

## End-to-end run (operator steps)

1. Checkpoint the VM before touching it (`baseline-pre-<date>`); never skip this.
2. Inventory: run `inventory.ps1` in guest; save JSON as `evidence/inventory-pre.json`.
   - If already at the target baseline (compare `build`/`ubr` against the manifest key) → stop, go to phase 4.
3. Download on host:
   `python update-ladder/scripts/catalog_download.py 5132056 Downloads/` (SSU), then same for the LCU / .NET KBs
   from the chosen manifest key. Review `.meta.json` values; reject zero-length files.
4. Push into guest `C:\update-staging\` and run `install_baseline.ps1` elevated, in order
   SSU → LCU → .NET. Record every DISM exit code. Exit 3010 = reboot pending → reboot guest, re-inventory.
5. Verify: `inventory-post.json` must show the manifest's expected build/UBR and include every installed
   KB id in its KB list. Cross-check a few inner-file versions against `kb*_fileinfo.csv` rows when
   the corresponding CSV exists in the project.
6. Pin: `pin_updates.ps1 pin` (log state), then checkpoint `baseline-<month>-<build>`.
7. When research ends: `pin_updates.ps1 unpin`, restore the checkpoint from step 1 if the machine
   should return to its prior state.

## Grounded vs fill-in (read before trusting the manifest)

Grounded in project files (Dec 2026 CVRF + CSVs):
`KB5135566` (Dec LCU, 26100/26200/26300.10248), `KB5135565` (Dec SSU), `KB5132061` (Nov 10 LCU),
`KB5132057` (Nov 19 preview), `KB5132056` (prior SSU, 26100.10068), `KB5127648` (Oct LCU).

`fill_in` placeholders (do not guess; take from the month's CVRF product section):
november/december .NET Framework KB ids, all Windows Server SKU rows. Note the .NET CVE under study
(CVE-2026-142748) fixes via a product-update MSU — the Dec `.dotnet_kb` is the piece the
CVE-2026-142748 before/after testing actually hinges on.

Baseline semantics:
- `2026-12_previous_security_nov10_lcu` = "one month before" in security terms (Nov 19 preview NOT applied).
- `2026-12_diff_parity_nov19_preview` = matches the file set the ghidriff run used as the DiffingBaseDir
  baseline. Choose per purpose, never silently.
