# CASE02 Reference Answer Validation

Nguồn tham chiếu là [đáp án DFIR Madness](https://dfirmadness.com/answers-to-szechuan-case-001/) và [kịch bản](https://dfirmadness.com/the-stolen-szechuan-sauce/). Snapshot `69ce3634b5eab006d6e3993ecdceb0a9f5729b90`.

## Tiêu chí trước khi truy vấn

| Sự kiện | Mốc tham chiếu UTC, 2020-09-19 | Điều kiện |
| --- | --- | --- |
| Desktop OS | Không có | Giá trị ProductName hoặc parser nhận dạng hệ điều hành từ SOFTWARE. |
| Profile/Desktop logon | Không có | ProfileList và thư mục khớp để xác nhận profile. Logon cụ thể cần logon records. |
| coreupdate.exe chạy | Không có mốc chính xác | Prefetch có tên executable khớp nguyên vẹn và timestamp execution. Tách tên có hậu tố r. |
| Download Desktop | 02:40, gần đúng | Browser cache/history với đối tượng và URL, hoặc PCAP. |
| Persistence service | 02:41, gần đúng | SYSTEM Services với ImagePath khớp đối tượng và thông tin Start, tách key last-write với thời điểm cài. |
| Persistence Registry | 02:41, gần đúng | User/system startup key với giá trị trỏ đến đối tượng. |
| loot.zip tạo | 02:46, gần đúng | MFT/USN hoặc record trực tiếp tạo archive. LNK target metadata và DestList chỉ hỗ trợ tham chiếu đường dẫn. |
| loot.zip xóa hoặc truyền đi | 02:48, gần đúng | Tách chứng cứ xóa (MFT/USN/$I) và truyền (PCAP/network logs). |
| Lateral RDP | 02:35:55, PCAP | Desktop EVTX logon/RDP hoặc PCAP với endpoint thích hợp. |
| Data DC và timestomp | Khoảng 02:30–02:38 | Phân vùng DC và timeline filesystem của DC. |

Dùng dung sai ±2 phút cho mốc gần đúng khi đối chiếu một timestamp **cùng ngữ nghĩa**. Giữ UTC parser nguyên văn. Kiểm tra riêng mốc chênh giờ mà tác giả giải thích, chỉ trình bày chênh lệch quan sát được khi có đối tượng phù hợp. Không hiệu chỉnh hàng loạt.

## Kết quả

Truy vấn chỉ đọc lọc 5 rows Canonical và 64 rows Extended để lập 14 mục đối chiếu. Tệp CSV giữ event IDs, timestamp, nguồn, tiêu chí và giới hạn. Kết quả gồm 3 MATCHED, 3 PARTIAL, 1 NOT_FOUND, 6 OUT_OF_SCOPE và 1 UNCERTAIN.

- **MATCHED** cho Windows 10 build 19041, profile inventory và trạng thái cấu hình service. RECmd đọc SYSTEM với transaction logs và xác nhận Auto Start cùng ImagePath. Mốc 03:42:42 UTC là key LastWrite.
- **PARTIAL** cho thực thi executable có tên gần giống đáp án, Run persistence và tham chiếu archive. Prefetch PECmd/Plaso ghi `COREUPDATER.EXE` lúc 03:40:49 UTC, có UserAssist bổ sung. Run value hiện diện lúc key LastWrite 03:44:03 UTC. Hai timestamp key không đủ xác định thời điểm cài đặt. LNK target FILETIME 03:46:15 UTC khớp trực tiếp raw header; DestList cập nhật 03:46:18 UTC. Các dấu vết này chưa chứng minh thao tác tạo, xóa hay truyền archive.
- **NOT_FOUND** cho record execution có tên file chính xác `coreupdate.exe` trong Prefetch đã thu thập.
- **OUT_OF_SCOPE** cho logon cụ thể, download, RDP, truyền và xóa archive, và các sự kiện filesystem của DC.
- **UNCERTAIN** cho clock correction. SYSTEM ghi Pacific Standard Time và ActiveTimeBias 420 phút. Đáp án mô tả router UTC−6 và VM UTC−7, đồng thời nêu một đối chiếu RDP giữa PCAP và super timeline. Chênh xấp xỉ một giờ ở nhóm artifact liên quan có thể định hướng review. Không có PCAP hoặc EVTX tương ứng trong snapshot để hiệu chỉnh các record. Giữ nguyên toàn bộ timestamp UTC.

## Tái lập và minh chứng

- [ ] Chụp SHA và trạng thái mở chỉ đọc của hai SQLite. SQL ở `scripts/case02_reference_validation.sql`, chạy trên từng DB với SQLite URI `?mode=ro`.
- [ ] Chụp ProductName, build và ProfileList từ `registry-context.json`. Ẩn thông tin profile/SID trong bản chia sẻ công khai.
- [ ] Đối chiếu một event execution Prefetch giữa Canonical và Extended, sau đó mở đúng logical record trong CSV nguồn.
- [ ] Kiểm tra RECmd với `-f <SYSTEM> --kn ControlSet001\Services\coreupdater` và `-f <SOFTWARE> --kn Microsoft\Windows\CurrentVersion\Run`.
- [ ] Đối chiếu LNK target creation với FILETIME offset 28 của artifact; giữ checksum trước và sau.
- [ ] Kiểm tra cột reference UTC và actual artifact UTC trong CSV. Giữ các dòng NOT_FOUND, OUT_OF_SCOPE và UNCERTAIN khi xuất.

Evidence package `D:\doan\CASE02-Raw\runs\ewf-20261202-040956\acceptance-20261202` giữ truy vấn, parser logs và `reference_validation.csv`. Tái lập truy vấn bằng `query.py` và CSV đối chiếu bằng `build_reference.py` từ workspace với thư mục output `.acceptance`. Đáp án công khai là reference timeline gần đúng. Bảng này đánh giá khả năng truy xuất dấu vết trong phạm vi nguồn thu thập.
