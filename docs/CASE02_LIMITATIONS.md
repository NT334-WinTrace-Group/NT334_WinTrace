# Giới hạn CASE02

- Phạm vi là Windows 10 Desktop E01 và các artifact được chọn. Kết quả không bao phủ DC, RAM, PCAP, hệ thống khác hoặc toàn bộ dấu vết NTFS.
- Raw timestamp giữ precision gốc. Timestamp UTC nội bộ của Python có độ phân giải microsecond. Metadata target LNK, ghi cập nhật DestList và timestamp ShellBag có ngữ nghĩa nguồn khác nhau.
- Tham chiếu file trong Prefetch hỗ trợ liên kết chương trình và đường dẫn. Hai parser đọc cùng một artifact chỉ cung cấp kiểm tra chéo ở cấp parser.
- Artifact trong profile và SID của profile không đủ để quy hoạt động cho một người. R05 và H3–H4 thiếu chứng cứ $I trong phạm vi phân tích.
- Chỉ volume có đủ căn cứ từ GPT, NTFS và MountedDevices được quy về ký tự ổ gốc. Volume khác giữ nguyên hoặc đánh dấu unresolved.
- Các CustomDestinations rỗng hoặc không có timestamp hỗ trợ được ghi trong log/quarantine. RECmd xuất ngữ cảnh Registry riêng; Extended giữ các Registry event của Plaso.
- Chưa có ground truth gán nhãn cho các candidate. Các mức confidence của WinTrace là điểm heuristic.
