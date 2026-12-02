# Final release verification

Hai archive Git độc lập được giải nén và chạy bằng Python 3.14.3 từ venv PR20 Review. `TEMP`, `TMP` và `--basetemp` nằm trong mỗi bản sao. Log nguyên gốc, `pip freeze`, Python build và exit code nằm trong evidence package local. Workspace nghiệm thu giữ nguyên.

Evidence package kiểm tra nằm ở `D:\doan\CASE02-Raw\runs\ewf-20261202-040956\acceptance-20261202`. Hai thư mục `case01` và `case02` chứa `pytest.log` và `exit-code.txt`. Log scoring được lưu riêng với kết quả toggle.

| Dataset | Commit | Branch tham chiếu | Pytest | Canonical / findings / Extended | Đề xuất tag |
| --- | --- | --- | --- | --- | --- |
| NIST CFReDS CASE01 | `1bc9fd42c8f855f9c71c4f4cb7d26302cb3a7815` | `dev` snapshot | 317 + 14, exit 0 | 692 / 6.198 / 212.756 | `case01-submission-1bc9fd42` |
| DFIR Madness CASE02 | `69ce3634b5eab006d6e3993ecdceb0a9f5729b90` | `experiment/windows10-case02` snapshot | 330 + 21, exit 0 | 919 / 8.734 / 307.559 | `case02-experiment-69ce3634` |

### Evidence mapping

| Snapshot | Path | SHA-256 |
| --- | --- | --- |
| CASE01 Canonical SQLite | `D:\doan\WinTrace-Final\results\CASE01\timeline.db` | `6373caa54ee3fcdf03a3c76d3d4914a11596bb99fd5dc3e06dcbad9659cafab8` |
| CASE01 Findings | `D:\doan\WinTrace-Final\results\CASE01\findings.json` | `47f94afe652887ea89b0758abb7738afdd43e1c533e30f7a93a83e73a753eaea` |
| CASE01 Extended SQLite | `D:\doan\WinTrace-Final-Evidence\08_Plaso\wintrace\CASE01\timeline.db` | `ba2d3d9c2bcf92562b17560f5739026405ef792246c18d79639a51b8fafa1e97` |
| CASE02 Canonical SQLite | `canonical-04/timeline.db` dưới CASE02 run | `979cb7d8b9c658f5bbc5c56adb02a8f53d251aedb82bee2282a6da144d76079f` |
| CASE02 Findings | `canonical-04/findings.json` dưới CASE02 run | `b9210ae64f4bd421ef7aa1d3884e1ff522e618f1a312bb694043ac8319774542` |
| CASE02 Extended SQLite | `extended-01/CASE02/timeline.db` dưới CASE02 run | `aaf9ad5a9d62c74ff632f59e85d0d6512f9ce382cb401e460cbed05c0d68b654` |

CASE01 evidence gốc ở `D:\doan\CASE01-Raw\case01` và kết quả Plaso ở `D:\doan\WinTrace-Final-Evidence`. CASE02 run ở `D:\doan\CASE02-Raw\runs\ewf-20261202-040956`. Bốn SQLite integrity trả `ok`. Mỗi kho có số event ID phân biệt bằng số event và chỉ chứa case ID tương ứng. Hash lại cả 280 raw artifacts CASE02 và đối chiếu raw SHA theo provenance của từng Canonical event. Kiểm tra source rows đại diện dùng log đối chiếu CASE02 và package sampling.

`release-provenance.json` ghi đối chiếu path/hash trên toàn bộ 307.559 rows Extended, cùng source CSV row và artifact đại diện cho cả bốn nhóm Canonical và bảy nhóm Extended. Phạm vi xác minh là snapshot và liên kết chứng cứ ghi trong báo cáo. Báo cáo chưa xác nhận mọi suy luận điều tra.

CASE01 có 519 HIGH, 3.168 MEDIUM, 2.511 LOW. H1 PARTIAL, H2 PASS, H3/H4 NO_DATA. Replay CASE01 đóng băng và reviewed head có cùng hash normalized/findings. So với dữ liệu lịch sử, matched rules, scores, IDs và evidence references khớp. Metadata khác gồm `source_label` trên 309 events và `validation_status` trên 6.198 findings, đã hiện diện trước thay đổi CASE02.

### Correlation CASE02

- Score 50 / 60 / 70 / 80 có 1.301 / 6.647 / 7 / 779 findings. Rule combinations tương ứng là R01+R02, R02+R03, R01+R03+R04 và R01+R02+R03.
- Same path 1.140; parent-child 7.587; direct file reference 7, tất cả có R04. Không có username bonus. Có 5.981 findings Prefetch + ShellBags. Có 43 findings với absolute root trong path nguyên văn. Sau khi tách path so sánh từ BagMRU, có 774 findings với ít nhất một absolute root, gồm 25 HIGH và 749 MEDIUM. Chi tiết nằm trong `root-path-analysis.json`.
- Time delta 0 giây 81; (0,60] 1.017; (60,300] 988; trên 300 giây 6.648. Bảng cặp semantic classes đầy đủ ở `release-verification.json`.
- Không có LOW vì không có cặp một rule đạt điểm giữ candidate 40. Không có username bonus để nâng R02 từ 30 lên 40. Các tổ hợp rule giữ lại trong lần chạy thực tế đạt ít nhất 50.
- Cùng bộ CSV SHA và ID đầu vào, trước mapping có 1.441 findings, sau mapping có 8.734. Điều này đo độ bao phủ so khớp đường dẫn trong hai cấu hình. Không có ground-truth labels toàn bộ để suy ra accuracy.

### CASE01 enrichment

Đã mở C1, C2 và C5 bằng dữ liệu review và gọi module trên Extended SQLite. Tái lập lần lượt **7 → 9**, **4 → 6**, **3 → 5**. Event IDs bổ sung khớp JSON lịch sử. Office MRU đọc trực tiếp raw hive khớp 3/3 keys trong dung sai 1 microsecond và 5 MRU values; UserAssist khớp 9/9 records được kiểm. Evidence package giữ JSON export và hai raw check logs. Các records enrichment có thể chia sẻ cùng hive và giữ ngữ cảnh bổ sung.

### Checklist PowerShell độc lập

- [ ] Kiểm tra SHA của từng snapshot bằng `git rev-parse <SHA>^{commit}` và giải nén `git archive --format=zip -o <file.zip> <SHA>` vào hai thư mục mới.
- [ ] Chạy `& $Python -VV`, `& $Python -m pip freeze`, đặt `$env:TEMP` và `$env:TMP` trong bản sao rồi chạy `& $Python -m pytest -q --basetemp .tmp/pytest`. Lưu stdout, stderr và `$LASTEXITCODE`.
- [ ] Đối chiếu `Get-FileHash -Algorithm SHA256` với bảng. Mở SQLite bằng URI `?mode=ro`, chạy `PRAGMA integrity_check` và `SELECT COUNT(*), COUNT(DISTINCT event_id), GROUP_CONCAT(DISTINCT case_id) FROM events`.
- [ ] So kết quả findings từ JSON theo ID, rules, scores, evidence reference và confidence. Đối chiếu ít nhất một path và SHA-256 raw từng nhóm artifact với inventory.
- [ ] Mở Manual Review CASE01 C1, C2 và C5. So IDs trong JSON enrichment với SQLite và raw logs. Mở dashboard CASE02 và đối chiếu ba manual candidates với `review-report.html`.
- [ ] Sau khi duyệt cả hai SHA, kiểm tra tên tag bằng `git tag --list`. Các tag trong bảng là đề xuất. Chưa tạo hoặc push tag.
