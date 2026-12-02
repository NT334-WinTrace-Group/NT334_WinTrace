# CASE02 HIGH findings review

Snapshot `69ce3634b5eab006d6e3993ecdceb0a9f5729b90`, run `canonical-04`. Từ 8.734 findings, lọc 779 HIGH, sắp theo `finding_id` rồi lấy 30 mẫu không hoàn lại bằng `random.Random(42).sample` trên Python 3.14.3. Giữ thứ tự chọn. `sampling.json` chốt danh sách IDs cùng SHA-256.

Worksheet CSV mở được trực tiếp trong Excel. Bộ giao reviewer nằm ở `D:\doan\CASE02-Raw\runs\ewf-20261202-040956\acceptance-20261202\high-review-delivery`.

- Canonical SQLite SHA-256 `979cb7d8b9c658f5bbc5c56adb02a8f53d251aedb82bee2282a6da144d76079f`.
- Findings JSON SHA-256 `b9210ae64f4bd421ef7aa1d3884e1ff522e618f1a312bb694043ac8319774542`.
- `case02_high_sample.csv` giữ evidence provenance, timestamp, ngữ cảnh volume, logical source record và cờ cùng artifact/cùng parser row. `case02_source_records.json` chứa rows nguồn, định danh theo CSV SHA-256 và số record.
- `case02_human_review.csv` là worksheet mù. Các ô reviewer, nhãn, lý do, kiểm raw và ngày đều trống. Score, rules và nhãn AI nằm trong hai tệp riêng.
- `case02_ai_review.csv` chứa nhãn gợi ý và căn cứ từng cặp. Mở sau khi nhập nhãn nếu cần so sánh.

Trong mẫu này cả 30 findings liên kết hai parser rows khác nhau và có metadata hoặc path relation thiếu direct reference theo kiểm tra của bộ xuất. Review hỗ trợ bằng AI gán LIMITED cho cả 30. Worksheet human chưa có nhãn.

SUPPORTED yêu cầu một liên hệ điều tra cụ thể. LIMITED dùng cho quan hệ kỹ thuật hoặc ngữ cảnh metadata. UNSUPPORTED dùng khi không xác lập liên hệ có ý nghĩa theo câu hỏi điều tra. UNCERTAIN dùng khi thiếu dữ liệu cho phép lựa chọn. Reviewer kiểm tra raw theo đường dẫn và hash với manifest trước khi đánh dấu.

```powershell
$Python = 'D:\doan\WinTrace-PR20-Review\.venv\Scripts\python.exe'
$Canonical = 'D:\doan\CASE02-Raw\runs\ewf-20261202-040956\canonical-04'
& $Python scripts/evaluate_case02_high.py sample "$Canonical\timeline.db" "$Canonical\findings.json" '<new-review-package>'
& $Python scripts/evaluate_case02_high.py aggregate '<review-package>' '<reviewer1-completed.csv>' '<reviewer2-completed.csv>'
```

Chỉ đưa tệp có nhãn thật vào lệnh aggregate. Kappa dùng các reviewer độc lập có cùng tập findings đã hoàn thành, để trống khi phân bố không cho phép tính. Báo cáo agreement và disagreements theo reviewer. Chưa có kết quả human review. Tỷ lệ SUPPORTED là mô tả mẫu.
