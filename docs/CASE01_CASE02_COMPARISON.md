# So sánh CASE01 và CASE02

| Mục | CASE01 | CASE02 |
| --- | --- | --- |
| Nguồn | NIST CFReDS Data Leakage Case | DFIR Madness Desktop image |
| Hệ điều hành | Windows 7 | Windows 10 build 19041 |
| Canonical events | 692 | 919 |
| Automated candidates | 6.198 | 8.734 |
| Extended records | 212.756 | 307.559 |
| Manual review | Các câu hỏi NIST riêng | Liên hệ archive, thư mục và tham chiếu ứng dụng-tài liệu |
| Đối chiếu định dạng | Parser độc lập có phạm vi Prefetch v23 và DestList v1 | PECmd và Plaso cho Windows 10 Prefetch, đối chiếu trực tiếp FILETIME LNK |

Tái chạy Canonical CASE01 tại reviewed head `b670ab1` và tại nhánh sửa. Normalized JSON và findings JSON khớp SHA-256, gồm 692 event IDs, 6.198 finding IDs, rules, scores và evidence references. Khi so với file lịch sử tại `WinTrace-Final`, ID, rule, score và evidence references cũng khớp. Lần tái chạy reviewed head có thêm `source_label` cho 309 event và `validation_status: unverified` cho 6.198 findings so với file lịch sử.

Phạm vi thu thập, artifact distribution và khả năng liên kết đường dẫn khác nhau theo case. Chênh lệch findings phản ánh số candidate được tạo theo heuristic. Bộ dữ liệu hiện chưa có labels để đo Precision, Recall hay Accuracy.
