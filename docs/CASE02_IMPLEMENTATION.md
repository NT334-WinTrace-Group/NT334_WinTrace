# Triển khai WinTrace CASE02

WinTrace đọc Windows 10 Desktop E01 của DFIR Madness. CASE02 sử dụng kho Canonical và Extended riêng. Bộ phân tích chạy trên bản sao artifact có manifest SHA-256. Docker chỉ đọc nguồn và chạy với mạng tắt.

- `scripts/extract_case02_ewf.py` đọc EWF qua libewf, định vị phân vùng Windows bằng Sleuth Kit rồi xuất các artifact được chọn cùng đường dẫn trên image, inode, kích thước và SHA-256.
- `scripts/prepare_case02.py` kiểm tra schema CSV và đối chiếu artifact với inventory. Dòng không có timestamp hỗ trợ, dòng trùng và timestamp lỗi được ghi vào quarantine. CSV SBECmd thiếu cột nguồn dùng khai báo hive rõ ràng cho từng file. JLECmd CustomDestinations chỉ sinh timestamp metadata của LNK nhúng khi trường tương ứng có giá trị.
- `scripts/prepare_case02_plaso.py` giữ số thứ tự bản ghi logic, SHA-256 CSV psort, path trên image và phiên bản Plaso. Bản ghi thiếu timestamp hợp lệ hoặc không đối chiếu được với inventory đi vào quarantine.
- Normalizer và Plaso Adapter kiểm tra case ID và giữ CASE02 trong namespace riêng. Correlation sử dụng ngữ nghĩa timestamp CASE02 cho điều kiện tương tác. So khớp đường dẫn dùng bộ đệm hữu hạn cho các thành phần đường dẫn đã chuẩn hóa.
- Manual Review đọc `manual_review.csv` cạnh SQLite CASE02. Tệp evidence-backed và HTML kết quả lưu ngoài Git. Chọn CASE02 trong sidebar để xem candidates và liên kết event.

Chi tiết quy trình chạy và vị trí output nằm trong [CASE02_SETUP.md](CASE02_SETUP.md).
