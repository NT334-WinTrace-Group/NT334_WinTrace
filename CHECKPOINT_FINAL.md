# WinTrace — Feature freeze

| Snapshot | Commit | Kết quả đã lưu |
| --- | --- | --- |
| CASE01 baseline | `1bc9fd42c8f855f9c71c4f4cb7d26302cb3a7815` | 317 tests + 14 subtests. 692 Canonical events, 6.198 findings (519 HIGH), 212.756 Extended events. H1 PARTIAL, H2 PASS, H3/H4 NO_DATA. Enrichment 14 → 20. |
| CASE02 experiment | `69ce3634b5eab006d6e3993ecdceb0a9f5729b90` | 330 tests + 21 subtests. 919 Canonical events, 8.734 findings (779 HIGH), 307.559 Extended events. H2 PASS một match; H1/H3/H4 NO_DATA. |
| Scoring experiment | `960d8540b4a5878bb6946cb3531cb552c8d486ed` | Nhánh riêng `improve/scoring` từ CASE01. 319 tests + 14 subtests. Cap mặc định tắt. Khi bật giữ 6.198 candidates và score gốc, HIGH 519 → 232. Trong mẫu cũ, 16 cặp bị hạ đều là LIMITED. Holdout chưa có nhãn. |

Commit bổ sung `9b4b830848cf8766a6ddf51915fe9582c2700e50` trên nhánh [PR #23](https://github.com/NT334-WinTrace-Group/NT334_WinTrace/pull/23) chứa tài liệu và công cụ đánh giá. Commit chứa checkpoint này ghi nhận bàn giao. Cả hai commit dùng cùng snapshot thực nghiệm CASE02 ở bảng trên. Hai branch được giữ riêng. Tag release chờ duyệt.

## Evidence và tài liệu

- CASE01 dùng `D:\doan\WinTrace-Final\results\CASE01`, `D:\doan\CASE01-Raw\case01` và `D:\doan\WinTrace-Final-Evidence`.
- CASE02 dùng `D:\doan\CASE02-Raw\runs\ewf-20261202-040956`. Canonical ở `canonical-04`; Extended ở `extended-01\CASE02`. Archive, segment và media hash đã đối chiếu. Có 280 raw artifacts được kiểm SHA-256.
- `acceptance-20261202` trong run CASE02 chứa log pytest, so sánh scoring, reference validation, SQLite checks, provenance và bộ review mù 30 cặp. Worksheet reviewer giữ nguyên các ô trống. [Release verification](docs/FINAL_RELEASE_VERIFICATION.md) · [Reference validation](docs/CASE02_REFERENCE_VALIDATION.md) · [Human review](docs/CASE02_HIGH_FINDINGS_EVALUATION.md)
- Runbook và checklist gốc ở [CASE02_SETUP.md](docs/CASE02_SETUP.md) và [CASE02_EXPERIMENT_REPORT.md](docs/CASE02_EXPERIMENT_REPORT.md). Scoring và psort được ghi trong `docs/improve` của worktree `D:\doan\WinTrace-Scoring`.

## Minh chứng freeze

`acceptance-20261202\freeze-images` chứa tám ảnh trích xuất từ logs, CSV, JSON và truy vấn SQLite chỉ đọc: regression, Canonical, Extended, H1–H4, Manual Review, cap, reference validation và hash verification. Ảnh thứ chín chụp báo cáo HTML đã lưu trong Chrome. Báo cáo HTML có phạm vi review chọn lọc; dùng `verification.json` cho tổng số findings toàn kho.

Nếu cần ảnh giao diện hoặc minh chứng độc lập:

- [ ] Chụp tab Timeline Canonical và Extended từ hai SQLite đã lưu.
- [ ] Chụp tab H1–H4 và dropdown Manual Review CASE02 trong dashboard, hoặc các phần tương ứng của báo cáo HTML đã xuất.
- [ ] Chụp cùng một finding CASE01 ở hai export scoring đã lưu, gồm score gốc, confidence thực tế và lý do cap.
- [ ] Chụp log pytest, bảng CSV reference validation và manifest hash đang mở trong công cụ của người kiểm tra.

## Giới hạn

CASE02 chỉ bao phủ Desktop artifacts đã thu thập. Thiếu chứng cứ cho việc xác nhận thao tác xóa, truyền dữ liệu và user attribution. Đồng hồ máy nạn nhân và UTC của parser được giữ riêng. Confidence là mức ưu tiên review. Các bảng đối chiếu công khai và nhãn hỗ trợ AI chưa cung cấp ground truth toàn kho. Human review chờ nhãn thật; tag release chờ người dùng duyệt.
