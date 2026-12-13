# Kiểm thử CASE02

Suite chạy bằng Python của WinTrace PR20 Review với `TEMP`, `TMP` và `--basetemp` bên trong workspace. Kết quả đạt 330 tests và 21 subtests. Log được lưu trong evidence package.

## Synthetic

Fixture kiểm tra case xung đột qua CLI, event ID, CSV/provenance và SQLite. Kiểm tra timestamp đủ giây, offset khác nhau quanh DST, sentinel, volume prefix, duplicate mapping, source order, duplicate CSV, PrevRun, ngữ cảnh SID Recycle Bin và hai export Plaso có cùng số record. Smoke test synthetic đi qua CSV, SQLite, UI, Manual Review, Reporting và Enrichment.

## CASE01 regression

Chạy cùng input `analysis/phuc-artifacts/case01_supporting_events.csv` và `results/case01_shellbags_events.csv` trên reviewed head và trên code sửa. Đối chiếu toàn bộ normalized JSON và findings theo ID và content. Xem [CASE01_CASE02_COMPARISON.md](CASE01_CASE02_COMPARISON.md).

## Chứng cứ Windows 10 thực

- Canonical dùng CSV EZ Tools thực, đối chiếu hash raw artifact, logical record và SQLite integrity trước khi chạy correlation, H1–H4 và Manual Review.
- LNK có 51 giá trị target timestamp khớp FILETIME trong cấu trúc file ở precision microsecond.
- Trong 637 mốc Prefetch Canonical, 320 trùng chính xác timestamp Plaso của cùng artifact và 317 lệch tối đa một microsecond. Một bản ghi Plaso có thể đối chiếu nhiều cột run trùng nhau. Kết quả kiểm tra chéo hai parser ở mức timestamp của artifact, với chữ ký nén MAM trên 196 file.
- Extended dùng pinfo, psort và Quality Gate, đối chiếu SHA-256 export và inventory, kiểm tra unique event IDs, case ID và integrity. Kiểm tra toàn bộ provenance path/hash và đối chiếu 20 record với dòng nguyên gốc trong psort CSV.
- Streamlit AppTest trên dữ liệu thật xác nhận ba candidate tại Manual Review, thao tác Prepare export tạo nút tải HTML và dashboard đọc được 307.559 event Extended. Hash 280 artifact vẫn khớp manifest sau khi chạy parser.
- Log và kết quả chi tiết ở thư mục run ngoài Git. Tệp `verification.json` lưu các phép kiểm trên artifact và provenance.
