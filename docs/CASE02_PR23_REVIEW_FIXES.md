# Xử lý review PR #23

| Mục | Thay đổi | Kiểm tra |
| --- | --- | --- |
| P01 | CASE02 lấy case ID từ CLI, hàng CSV, provenance và namespace event. Xung đột bị từ chối. SID của Recycle Bin và profile của artifact là ngữ cảnh nguồn. | Fixture xung đột, CLI-only CASE02 và đối chiếu case ID trong SQLite thực. |
| P02 | Timestamp CASE02 cần đủ đến giây và offset tường minh hoặc offset parser được cấu hình. Sentinel và overflow đi vào lỗi/quarantine. Giữ timestamp nguyên văn cùng UTC. | Offset vùng DST khác nhau trong fixture, `--dt ...K` trên EZ Tools và đối chiếu FILETIME LNK. |
| P03 | Từ chối mapping trùng hoặc xung đột. Chỉ áp dụng prefix chính xác có tham chiếu chứng cứ, bao gồm prefix volume của PECmd. | Mẫu prefix boundary và đối chiếu GPT, NTFS cùng MountedDevices trên image thật. |
| P04 | Canonical ghi path và SHA-256 CSV, số record, phiên bản parser, path và SHA-256 artifact theo manifest. Extended giữ provenance export và raw inventory. | CSV trùng basename, hash hoặc source hive; kiểm tra actual exports. |
| P05 | ID Canonical dựa trên acquisition, parser, hash CSV, logical record và cột timestamp. ID Plaso CASE02 thêm hash export. | Đảo thứ tự CSV, hai Plaso export dùng cùng số record, đối chiếu CASE01 reviewed head. |
| P06 | FilesLoaded là tham chiếu cấp record Prefetch. PreviousRun giữ tham chiếu nguyên văn để review, không dùng tham chiếu đó làm input R03/R04/H2. | Fixture PreviousRun và PECmd/Plaso cùng đọc Prefetch Windows 10. |
| P07 | Canonical kiểm tra source là metadata $I và xác nhận đường dẫn gốc khi có raw inventory. Metadata LNK và DestList không kích hoạt điều kiện tương tác CASE02. | Fixture RBCmd và điều kiện interaction. Image không cung cấp $I trong phạm vi extraction. |
| P08 | SBECmd chạy theo profile/hive. RECmd đọc SOFTWARE, SYSTEM và user hives, Plaso phân tích Registry trong Extended. | Kiểm tra phiên bản Windows, profile, MountedDevices, UserAssist, RecentDocs và các thống kê Plaso. |

Bộ đọc độc lập Prefetch v23 và DestList v1 của CASE01 không được dùng để thẩm định CASE02.
