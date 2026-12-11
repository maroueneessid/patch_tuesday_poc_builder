# Generates the update-ladder baseline manifest for a requested Patch Tuesday month.
# Usage: python make_baseline_manifest.py <YYYY-MM>
#   e.g. python make_baseline_manifest.py 2027-01  -> baseline month = 2026-12 (year rollover handled)
#
# Contract (see win-msu-management.md):
#   requested month M  = the month under study (its updates are the research target / "after" side)
#   baseline month M-1 = the security-only state to pin on the lab VM ("before" side, with year
#                        rollover: M=01 means baseline = December of the previous year)
#
# Month-neutral by design: this script contains NO hard-coded months/KB ids; every KB field is a
# discovery recipe (how to obtain it), filled by the operator using patch-tuesday tooling.

import calendar
import json
import sys
from pathlib import Path


def previous_month(year, month):
    if month == 1:
        return year - 1, 12
    return year, month - 1


def parse_month(text):
    parts = text.strip().split("-")
    if len(parts) != 2:
        raise ValueError("month must be YYYY-MM")
    year, month = int(parts[0]), int(parts[1])
    if not (1 <= month <= 12):
        raise ValueError("month out of range")
    if year < 2000 or year > 2100:
        raise ValueError("year out of range")
    return year, month


def month_name(year, month):
    return calendar.month_name[month]


def kb_recipe(target_label, months_back_allowed=True):
    """Discovery recipe for the security LCU of a given month label."""
    return {
        "value": None,
        "how_to_discover": [
            "fetch_patch_tuesday_cves('%(month)s') -> the Windows CVE block lists the month's OS LCU KB (every Windows CVE maps to it)" % {"month": target_label},
            "catalog search: python catalog_download.py <outdir> search <KB> -> confirm title carries '(KB<num>) (<build>.<ubr>)' and read the UBR",
            "support.microsoft.com/help/<KB> -> extract the direct catalog.sf.dl.delivery.mp.microsoft.com .msu links (checkpoint-CU package + main LCU package)",
        ],
        "note": "title match on arch tokens + '(KB<num>)' substring, not English wording (catalog titles can be localized)" if not months_back_allowed else None,
    }


def build_manifest(request_label):
    year, month = parse_month(request_label)
    base_year, base_month = previous_month(year, month)

    request = "%04d-%02d" % (year, month)
    baseline = "%04d-%02d" % (base_year, base_month)

    manifest = {
        "_usage": {
            "what_this_is": "regenerated per research request; never hand-edit KB ids directly - run this generator, then ground each KB field via its recipe",
            "request_month_semantics": "M = month under study; baseline = M-1 security state (year rollover automatic)",
            "regenerate_with": "python update-ladder/scripts/make_baseline_manifest.py <YYYY-MM>",
        },
        "requested_month": request,
        "baseline_month": baseline,
        "security_only": True,
        "install_order": ["ssu_if_standalone", "lcu", "dotnet_if_shipped"],
        "targets": {
            "baseline_state": {
                "label": "security LCU of %s (%s) applied; later preview/state absent" % (
                    month_name(base_year, base_month), baseline),
                "os": {
                    "lcu_kb": kb_recipe(baseline),
                    "expected_ubr": None,
                    "expected_ubr_source": "catalog row title '(<build>.<ubr>)' - read it, do not assume; numeric compare, 5-digit era possible",
                    "ssu_note": "on this build family the SSU usually ships bundled inside the LCU MSU (observed: one Security Update entry post-install); a standalone prior-SSU row is only needed if DISM reports a prerequisite gate",
                    "checkpoint_cu_note": "for catalog/MSU installs of checkpoint-corrected builds, the LCU help page lists the paired older checkpoint-CU msu - download BOTH and pass both /PackagePath args in ONE dism command",
                },
                "dotnet": {
                    "existence_check_first": [
                        "fetch_patch_tuesday_cves('%s') -> if the list contains ZERO .NET Framework CVEs / zero .NET product KBs, no .NET rollup shipped that month: record dotnet_kb='none' and use whatever pre-%s .NET release the VM already has"
                        % (baseline, baseline),
                        "else: the .NET CVE block names the .NET KB; confirm via catalog search; help page -> direct .msu links",
                    ],
                    "value": None,
                },
                "checkpoint_names": {
                    "pre_ladder": "baseline-%s-pre" % baseline,
                    "pre_install": "update-ladder-pre-install-%s" % baseline,
                    "pinned": "baseline-%s-final" % baseline,
                },
                "verify": [
                    "registry CurrentBuildNumber/UBR == expected UBR (from catalog title)",
                    "Get-HotFix contains the LCU KB id (and bundled SSU id)",
                    "ntoskrnl.exe FileVersion carries the same .<ubr> as the build revision",
                    "RebootPending False",
                    "dotnet registry Release before-and-after pair recorded (CVE evidence regardless of whether the month shipped a rollup)",
                ],
            },
            "request_state": {
                "label": "security set of %s (%s); applied at session end or January-session" % (
                    month_name(year, month), request),
                "os": {
                    "lcu_kb": kb_recipe(request),
                    "note": "WU feed shows the superseding current set (feed revision may exceed the CVRF-documented one); trust installed-state evidence",
                },
                "dotnet": {
                    "existence_check_first": "same existence check as baseline_state.dotnet but for %s; WU feed lists the current .NET rollup title+KB directly" % request,
                    "value": None,
                },
                "fetch_note": "the month's MSUs stay on disk only if archived for reproducibility; the patch-diff binaries come from fetch_kb_updated_files / download_patch_binaries, not the MSUs",
            },
        },
        "pipelines": {
            "msu": "in-guest WebClient download from help-page links -> single DISM command, both /PackagePath args -> reboot -> verify (see win-msu-management.md Step 2/3; DISM exit 552 with RebootPending=True means staged-partial: judge after reboot)",
            "record": "attempts/attempt-NNN.json seven-field records when pocsmith MCP absent",
        },
        "rollback": {
            "preferred": "hyperv checkpoint restore (LCU uninstall unreliable)",
            "revert_order": "restore update-ladder-pre-install-* first if staged files should be kept; else the pre_ladder checkpoint",
        },
    }
    return manifest


def main(argv):
    if len(argv) != 2:
        print("Usage: %s <YYYY-MM>" % argv[0])
        return 2
    try:
        manifest = build_manifest(argv[1])
    except ValueError as error:
        print("error: %s" % error)
        return 2

    request = manifest["requested_month"]
    outdir = Path(__file__).parent.parent / "manifests"
    outdir.mkdir(parents=True, exist_ok=True)
    out = outdir / ("baseline-%s.json" % request)
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print("request=%s baseline=%s" % (manifest["requested_month"], manifest["baseline_month"]))
    print("written: %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
