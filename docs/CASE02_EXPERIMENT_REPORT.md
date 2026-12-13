# Báo cáo thực nghiệm CASE02

Nguồn là Windows 10 Desktop E01 của DFIR Madness. Sau khi xác minh archive và bốn segment, libewf/Sleuth Kit trích xuất 280 file từ phân vùng Windows. Đọc SYSTEM/SOFTWARE qua RECmd xác nhận Windows 10 Enterprise Evaluation build 19041, thông tin máy, profile và SID tham chiếu. Chi tiết nhận diện lưu ngoài Git. [DFIR Madness](https://dfirmadness.com/the-stolen-szechuan-sauce/)

## Canonical

| Parser | Record vào | Chấp nhận | Quarantine | Event |
| --- | ---: | ---: | ---: | ---: |
| PECmd | 196 | 196 | 0 | 637 |
| LECmd | 19 | 17 | 2 | 51 |
| JLECmd Automatic | 47 | 47 | 0 | 47 |
| JLECmd Custom | 7 | 3 | 4 | 9 |
| SBECmd | 48 | 48 | 0 | 175 |
| Tổng | 317 | 311 | 6 | 919 |

Trong 197 file Prefetch, 196 file có header nén MAM. PECmd bỏ một file có chữ ký đầu không hợp lệ và ghi lỗi. CSV Canonical có 919 event MEDIUM, trạng thái unverified. Sáu record quarantine gồm hai LNK và hai CustomDestinations thiếu timestamp phù hợp, cùng hai record CustomDestinations trùng. Registry nằm trong kết quả RECmd và Extended. Extraction không tìm thấy metadata $I cho Canonical.

JSON và SQLite khớp 919 event theo ID, timestamp và provenance. SQLite integrity là `ok`. Chạy toàn bộ 421.821 cặp Canonical với R01–R05, thu 8.734 candidate findings, gồm 7.955 MEDIUM và 779 HIGH. Số lần rule xuất hiện trong findings lần lượt là 2.087, 8.727, 7.433, 7 và 0; mỗi finding có thể khớp nhiều rule. Không có finding LOW được giữ. Số liệu theo cặp artifact trong `canonical-04/verification.json`.

| Cặp artifact | Findings |
| --- | ---: |
| Prefetch + ShellBags | 5.981 |
| Prefetch + Prefetch | 826 |
| JumpLists + Prefetch | 485 |
| LNK + ShellBags | 438 |
| JumpLists + ShellBags | 324 |
| ShellBags + ShellBags | 316 |
| JumpLists + LNK | 204 |
| LNK + LNK | 136 |
| JumpLists + JumpLists | 23 |
| LNK + Prefetch | 1 |

Mapping `C:` được hỗ trợ bởi ID GPT trùng giá trị MountedDevices, serial NTFS và thời điểm tạo volume trùng token PECmd. Lần chạy trước mapping cùng 919 event có 1.441 findings. Mapping tăng khả năng so sánh đường dẫn, đặc biệt các cặp parent-child trong ShellBags. Các cặp như vậy vẫn là candidates heuristic.

| Hypothesis | Kết quả | Phạm vi |
| --- | --- | --- |
| H1 | NO_DATA | Thiếu timeline tương tác file đủ điều kiện để kiểm tra trình tự. |
| H2 | PASS, 1 match | Tham chiếu tài liệu của Notepad gần timestamp metadata LNK. |
| H3 | NO_DATA | Thiếu metadata xóa phù hợp. |
| H4 | NO_DATA | Thiếu deletion evidence và identity lifecycle đủ điều kiện quy kết. |

## Extended

Plaso 20261027 ghi 307.710 storage events và 331 event sources. Psort xuất 307.587 record. Chênh lệch 123 khớp bộ đếm duplicate của psort. Quality Gate giữ 307.559 record và quarantine 28 timestamp có năm 0. Không chạy correlation toàn cặp trên Extended.

| Artifact | Event |
| --- | ---: |
| Registry | 305.908 |
| Generic | 658 |
| Prefetch | 636 |
| LNK | 195 |
| UserAssist | 60 |
| ShellBags | 55 |
| JumpLists | 47 |
| Tổng | 307.559 |

## Manual Review

- **CASE02-C1** đối chiếu cùng đường dẫn archive qua DestList và Recent LNK. Rules R01/R02/R03.
- **CASE02-C2** xem liên hệ đường dẫn cha-con giữa ShellBag và đường dẫn archive trong một vùng thời gian. Rules R01/R02/R03.
- **CASE02-C3** kiểm tra Prefetch Notepad và LNK tham chiếu cùng đường dẫn tài liệu. Rules R01/R03/R04. H2 hỗ trợ mức liên kết ứng dụng và file.

Các candidate đều ở trạng thái unverified. File `manual_review.csv` giữ event IDs thực, timeline UTC, nguồn, giới hạn và evidence references. Enrichment trả NO_DATA cho cả ba ứng viên. Báo cáo HTML nằm cạnh Canonical SQLite. Phân tích giới hạn ở Desktop; các tham chiếu không chứng minh truyền dữ liệu hay xác định người thao tác.

## Evidence checklist

Gốc run là `D:\doan\CASE02-Raw\runs\ewf-20261202-040956`. Mỗi mục dưới đây là vị trí kiểm tra khi chụp minh chứng. Các mục thiếu dữ liệu dùng log hoặc summary tương ứng.

| # | Ảnh cần đối chiếu | Output hoặc trạng thái |
| --- | --- | --- |
| 01 | Archive checksum | `manifests/archive-*.json` ở evidence root |
| 02 | E01 segments | `manifests/e01-segments.json`, `image-verification.log` |
| 03 | Read-only mount | Bind mount readonly của E01 và log extraction |
| 04 | Windows version | `registry-context.json` |
| 05 | User profile inventory | `registry-context.json`, `extracted/raw-artifacts.json` |
| 06 | Raw artifact manifest | `extracted/raw-artifacts.json` |
| 07 | EZ Tools extraction | `eztools-20261202-041102/run.log` |
| 08 | CSV validation | `canonical-04/prepared/ingestion_summary.json`, `quarantine.json` |
| 09 | Canonical normalization | `canonical-04/normalized.json` |
| 10 | SQLite verification | `canonical-04/verification.json`, `extended-01/verification.json` |
| 11 | Correlation findings | `canonical-04/findings.json` |
| 12 | Cross-validation | `canonical-04/cross-validation.json` |
| 13 | Plaso extraction | `plaso-20261202-041104/pinfo.txt` |
| 14 | Data Quality Gate | `extended-01/quality/quality_summary.json` |
| 15 | Extended Timeline | Dashboard mở `extended-01/CASE02/timeline.db` |
| 16 | Manual Review | Dashboard mở `canonical-04/timeline.db` |
| 17 | Evidence Enrichment | `canonical-04/enrichment.json` ghi NO_DATA |
| 18 | Reporting | `canonical-04/review-report.html` |
| 19 | Regression tests | `regression/pytest.log` |
| 20 | CASE01/CASE02 comparison | [CASE01_CASE02_COMPARISON.md](CASE01_CASE02_COMPARISON.md) |
