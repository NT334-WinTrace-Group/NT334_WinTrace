# WinTrace CASE02 — experimental Windows 10 compatibility

## Scope and status

The Case of the Stolen Szechuan Sauce (DFIR Madness, **Case 001** on its own site) is named **CASE02 only inside WinTrace**. Scope: Windows 10 desktop disk image. Not the domain controller, memory, PCAP, full intrusion reconstruction, or a replication of the NIST C1–C6 scenario. Source: https://dfirmadness.com/the-stolen-szechuan-sauce/ . Credit DFIR Madness and its authors. The dataset's publisher notes local time UTC−6 in September; this **does not mean the parser outputs are local time**. Confirm the parser output setting; use explicit offset or UTC.

Base: dev commit `1bc9fd42c8f855f9c71c4f4cb7d26302cb3a7815`. Branch: `experiment/windows10-case02`. No changes to CASE01 inputs, five rule weights, H1–H4 or original independent parser. The patch is an ingestion/provenance experiment, **not validated on Windows 10 evidence**. No CASE02 findings or counts yet. The old v23 independent Prefetch reader and DestList v1 reader must not be used to claim Windows 10 independent verification. No fabricated manual candidates. CASE02 investigation pivots should be selected from actual evidence; the original dataset's answers are a reference, not automatic proof for this scoped image.

Current checkout verification: the unmodified CASE01 Canonical pipeline produced 692 events and 6,198 automated candidate findings. The full regression suite passed 325 tests plus 14 subtests, including 8 CASE02 synthetic tests. These are regression and synthetic results only. The workspace contains no Desktop E01 (only `evidence/.keep`), so there is no Windows 10 experimental result.

### Adapter coverage and limits

| Canonical source | Current input | Scope/limit |
| --- | --- | --- |
| Prefetch | PECmd CSV | Last/previous run times; source-file creation time excluded unless trusted. Device-to-drive mapping is opt-in and must cite evidence. |
| LNK | LECmd CSV | Target path and target metadata; source timestamps require an explicit trust flag. |
| Jump Lists | JLECmd AutomaticDestinations CSV | DestList `LastModified` is interaction context, not proof of content modification/open. CustomDestinations are not adapted. |
| ShellBags | SBECmd CSV | Bag interaction and registry-write timestamps remain distinct semantics; hive identity must be preserved in `SourceFile`. |
| Registry | Explicit normalized CSV | Adapter accepts `source_hive,key_path,timestamp_utc,timestamp_meaning,item,detail`; Windows 10 hive extraction is not automated here. |
| Recycle Bin | RBCmd `$I` CSV | Requires `$I` source and absolute original path. SID is retained only as source-path context, never converted to username or actor attribution. |

All six adapters have synthetic CSV coverage. A Windows 10 tool run must confirm actual parser versions, CSV headers, timestamp output and semantics before ingestion. SQLite/schema, correlation R01–R05, H1–H4, UI filtering, reporting and case isolation use case IDs and retain the existing CASE01 behavior. CASE02 has no manual candidates until analysts add evidence-backed rows. Office Evidence Enrichment currently requires specific Plaso Registry/UserAssist records and exact Office MRU matches; it returns no result when those prerequisites are absent.

## 1. Check out and verify the experimental branch

The patch files have already been reviewed and applied to this checkout. Do not run `apply_patch.py` a second time: it refuses to overwrite the files it installed. The branch exists locally at the baseline commit above. From the workspace:

```powershell
cd D:\doan\WinTrace-CASE02
git switch experiment/windows10-case02
$Python = 'D:\doan\WinTrace-PR20-Review\.venv\Scripts\python.exe'
git status --short
& $Python -m pytest -q --basetemp='.pytest-tmp'
```

Run all tests and review changes **before** commit/push. Do not merge into dev. These commands assume your Python executable still exists; adjust if necessary.

## 2. Obtain evidence

Official source: https://dfirmadness.com/the-stolen-szechuan-sauce/ . Download **Desktop Disk Image (E01)**, archive `DESKTOP-E01.zip`. Published archive MD5 `71C5C3509331F472ABCDF81EB6EFFF07` (not the individual E01 segment hash). The DC image is not part of this experiment. Do not execute any files in the evidence image. Work in an isolated analyst VM, read-only mount, outputs outside the evidence mount. Inspect archive before extracting, retain original segments. Record disk image and raw artifact SHA-256 manifest, acquisition reference, mount settings, actual machine/profile list, parser versions, time zone output settings and volume mapping evidence.

```powershell
Get-FileHash 'D:\doan\CASE02\DESKTOP-E01.zip' -Algorithm MD5
Get-FileHash 'D:\doan\CASE02\DESKTOP-E01.zip' -Algorithm SHA256
```

Mount the desktop E01 using your forensic image tool in read-only mode. The publisher also documents EWF mounting: https://dfirmadness.com/mounting-case001-e01-files/ . Inventory Windows/Prefetch, Users/*/AppData/Roaming/Microsoft/Windows/Recent, AutomaticDestinations, CustomDestinations, NTUSER.DAT + logs, UsrClass.dat + logs, SYSTEM/SOFTWARE/SAM + logs, $Recycle.Bin. Record missing artifacts as missing, not empty fabricated CSVs. Keep user hives separately with original path; do not flatten same-named hives.

## 3. Canonical parser export

Use current compatible PECmd/LECmd/JLECmd/SBECmd and optionally RBCmd. Set output timestamps to UTC, record actual options. The mount letter is not the original volume letter. Example commands below are templates: replace X: with the actual read-only mount, replace tool directory and output path; verify options via each tool's `--help`. Avoid copying evidence and then trusting copied file system timestamps. For every user profile, run appropriate parsers separately if necessary, using unique output folders/CSV names.

```powershell
$Tools = 'D:\tools\EZ'
$Out = 'D:\doan\CASE02\output'
New-Item -ItemType Directory -Force $Out | Out-Null
& "$Tools\PECmd.exe" -d 'X:\Windows\Prefetch' --csv "$Out\prefetch" --csvf PECmd_Output.csv
# Run per profile discovered from the image (not a guessed account):
$Recent = 'X:\Users\<actual-profile>\AppData\Roaming\Microsoft\Windows\Recent'
& "$Tools\LECmd.exe" -d $Recent --csv "$Out\lnk" --csvf LECmd_Output.csv
& "$Tools\JLECmd.exe" -d "$Recent\AutomaticDestinations" --csv "$Out\jumplists"
# Use SBECmd on the actual hive directory/files with the supported options; preserve hive identity.
# If $I files exist, use RBCmd:
& "$Tools\RBCmd.exe" -d 'X:\$Recycle.Bin' --csv "$Out\recyclebin" --csvf RBCmd_Output.csv
```

Copy `configs/case02.example.json` to `D:\doan\CASE02\case02.json`. **Edit it** with each actual CSV path, actual tool version, source scope and verified acquisition reference. `naive_offset_minutes: 0` only when the parser's naive output is verified UTC; `-360` only when that output is verified local UTC−6 for the relevant records. If DST crosses a boundary, export explicit timestamps or separate sources; do not blindly set a fixed offset. A null offset rejects naive timestamps. `source_fs_timestamps_trusted` is false by default: enable only when source filesystem timestamps are reliable and not from an analyst copy. `device_mappings` starts empty. Add an entry only after verification: `{"device":"\\DEVICE\\HARDDISKVOLUME2","drive":"C:","evidence_reference":"actual evidence reference"}` is an example, **not a CASE02 assertion**. Add multiple CSV entries per parser if necessary. RBCmd expects `SourceName,FileName,DeletedOn`; if the actual headers differ, inspect/extend the adapter rather than rename blindly. Optional `registry` input expects the explicit legacy registry CSV columns in the importer; registry extraction for CASE02 is not yet implemented in this patch. JLECmd input targets AutomaticDestinations with `LastModified`; custom destinations need a separate verified adapter. The importer keeps raw paths, references, tool version, CSV SHA-256, raw timestamp and column; it does not assign username or SID except explicit SID context in a Recycle Bin source path. It excludes source access timestamps. Metadata remains metadata; source LNK times are not automatically labeled interaction. All emitted evidence is unverified. Review quarantine before using results.

```powershell
& $Python scripts/prepare_case02.py D:\doan\CASE02\case02.json D:\doan\CASE02\prepared
Get-Content D:\doan\CASE02\prepared\ingestion_summary.json
Get-Content D:\doan\CASE02\prepared\quarantine.json
# Start with a manageable, justified subset of source files; pairwise engine is quadratic.
# Use a NEW output root on every rerun.
& $Python src/pipeline.py --input D:\doan\CASE02\prepared\case02_events.csv --case-id CASE02 --source-label case02-desktop-eztools --output-dir D:\doan\CASE02\canonical-run01 --output normalized.json --database timeline.db --findings findings.json
```

All outputs are under the external root `canonical-run01/CASE02/`. Validate count of normalized events, SQLite integrity, event IDs/case IDs, evidence references against actual CSV and image, and output hashes. If the import unexpectedly rejects rows, stop and inspect. Do not compare the count to the CASE01 692 as an accuracy metric. A large source can produce many pairs; first run without `--findings` if needed for ingestion testing. When using the UI, manually set Canonical database and findings paths rather than the default CASE01 files. Use a separate run for Extended; do not merge or enable full correlation there.

## 4. Extended Plaso

Use the already documented Docker Plaso workflow, on the verified desktop raw artifact tree with a read-only source mount and a separate writable output directory. Keep machine/profile identity. Record image digest/version, parser list, `log2timeline`, `pinfo`, and `psort` output, and export the existing 9-column dynamic CSV with an explicit UTC offset. The new quality gate accepts a path to the actual export and records its filename/hash/record number. Do not use the old CASE01-only prepare script for CASE02.

```powershell
& $Python scripts/prepare_case02_plaso.py D:\doan\CASE02\plaso\desktop_full.csv D:\doan\CASE02\plaso-prepared
& $Python src/pipeline.py --input D:\doan\CASE02\plaso-prepared\CASE02_plaso_valid.csv --case-id CASE02 --source-label case02-desktop-plaso --output-dir D:\doan\CASE02\extended-run01 --output normalized.json --database timeline.db
```

No `--findings` for Extended. `plaso_adapter.py` now takes source filename from row (required for non-CASE01) and retains original CSV SHA-256 if present. CASE01 default unchanged. Existing data_type classification is reused; inspect Windows 10 parser types before claiming coverage. Unknown types remain Generic. New Windows 10 semantics and fields may require adaptation after inspection.

## 5. Evaluate actual CASE02

Start from actual program execution and file references in the Windows 10 Desktop. Review pair candidates with traceability. Investigate object/volume ambiguity and Recycle Bin if present. Do not claim that CASE01 C1/C2/C5 exist in this dataset. Existing manual review is CASE01-specific; it filters by case ID, so CASE02 should have no manual candidates until real evidence is reviewed and new rows are authored with actual event IDs and caveats. Existing enrichment supports Office documents only under its exact rules; if no qualifying candidate, record NO_DATA/not applicable. The publisher's case involves intrusion and suspected data theft; a desktop disk-only timeline cannot resolve all its questions. Keep baseline rule weights, record all changes and limits.

Acceptance: verified download/acquisition, read-only mount, actual CSV headers inspected, timestamps checked, no CASE01 attribution leakage, artifact-level coverage inventory, no overwritten evidence, case isolation, normalized JSON/DB consistency, reproducible findings with references, H1–H4 results and appropriate caveats, full regression tests. Independent parser verification, additional Registry parsing, manual candidates and dataset-specific validation are pending evidence. Use a separate case02 runbook/report; do not modify original CASE01 numbers.

## Script inventory and case defaults

- `scripts/prepare_case02.py` and `scripts/prepare_case02_plaso.py` are the new manifest-driven CASE02 CSV preparation and Plaso quality gate. They do not extract artifacts from an E01.
- `scripts/prepare_plaso_events.py`, `scripts/run_case01_day17.ps1`, `scripts/query_case01_day17.py`, `scripts/check_week3_inputs.py`, `scripts/export_case_report.py` and `analysis/phuc-artifacts/scripts/*` contain CASE01-specific paths, assumptions or attribution. Do not use them to prepare or validate CASE02.
- `src/app.py` intentionally keeps `results/CASE01/timeline.db` and `results/CASE01/findings.json` as dashboard defaults for backward compatibility. Enter CASE02 output paths explicitly in the sidebar. `src/pipeline.py --case-id CASE02 --output-dir <new-root>` isolates outputs under `<new-root>/CASE02/`.
- No automated CASE02 E01 extraction script is included. Follow the commands above only after confirming each tool's `--help`; retain raw outputs outside Git and record hashes and tool versions.

## 6. Push only after checking

```powershell
git add README.md configs/case02.example.json docs/CASE02_SETUP.md scripts/prepare_case02.py scripts/prepare_case02_plaso.py tests/test_case02_ingestion.py src/app.py src/normalizer.py src/pipeline.py src/plaso_adapter.py
git diff --cached --stat
git commit -m "feat: experimental Windows 10 CASE02 ingestion and provenance"
git push -u origin experiment/windows10-case02
```

Do not commit disk images, raw malware, large CSVs or output databases to Git. No PR merge required.

## Validation classification

- **Synthetic tests:** `tests/test_case02_ingestion.py` uses generated parser CSV rows. It covers time offsets, mapping boundaries, six canonical adapters, Plaso provenance and quarantine, Recycle Bin SID context, CASE02 normalizer/SQLite/UI selection, no manual candidates, report generation and the enrichment no-data path. These rows are not evidence.
- **Regression tests:** run `& $Python -m pytest -q --basetemp='.pytest-tmp'`. The temporary root is inside the repository because the external Windows Temp directory is unavailable in the sandbox. Do not skip or remove tests.
- **CASE01 baseline check:** the Canonical run from `analysis/phuc-artifacts/case01_supporting_events.csv` plus `results/case01_shellbags_events.csv` produced 692 events and 6,198 findings. This confirms preserved behavior on the committed CASE01 parser outputs.
- **Windows 10 experiment:** not run. No E01 or CASE02 tool output is present. Do not publish event counts, findings, coverage claims or H1–H4 results as CASE02 results until the Desktop image is acquired and analyzed.
