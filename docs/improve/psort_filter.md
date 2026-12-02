# CASE01 psort filters

Thực hiện từ workspace gốc. Image Plaso pin theo digest. Docker không có mạng và mount storage read-only. Output mới nằm trong thư mục riêng.

```powershell
$Storage = 'D:\doan\WinTrace-Final-Evidence\08_Plaso\CASE01_artifacts.plaso'
$Out = 'D:\doan\WinTrace-CASE02\.acceptance\psort'
$Image = 'log2timeline/plaso@sha256:3de91dfa0dd6885bf76f8a0c14ba4ce48e174e2acab97157aa0bbabe5a2d108e'
$Fields = 'datetime,timestamp_desc,source,source_long,message,parser,data_type,display_name,tag'
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/input/case.plaso,readonly" --mount "type=bind,source=$Out,target=/output" $Image psort --status_view none --output_time_zone UTC -o dynamic --fields $Fields -w /output/time.csv /input/case.plaso "date >= '2015-03-23T20:24:00+00:00' and date <= '2015-03-24T00:00:00+00:00'"
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/input/case.plaso,readonly" --mount "type=bind,source=$Out,target=/output" $Image psort --status_view none --output_time_zone UTC -o dynamic --fields $Fields -w /output/lnk.csv /input/case.plaso "parser is 'lnk'"
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/input/case.plaso,readonly" --mount "type=bind,source=$Out,target=/output" $Image psort --status_view none --output_time_zone UTC -o dynamic --fields $Fields -w /output/lnk-chain-v2.csv /input/case.plaso "parser_chain contains 'lnk'"
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/input/case.plaso,readonly" --mount "type=bind,source=$Out,target=/output" $Image psort --status_view none --output_time_zone UTC -o dynamic --fields $Fields -w /output/olecf-parser.csv /input/case.plaso "parser contains 'olecf'"
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/input/case.plaso,readonly" --mount "type=bind,source=$Out,target=/output" $Image psort --status_view none --output_time_zone UTC -o dynamic --fields $Fields -w /output/destlist.csv /input/case.plaso "data_type is 'olecf:dest_list:entry'"
```

| Export | Logical records | Wall time | Exit |
| --- | ---: | ---: | ---: |
| Time UTC | 137 | 72,77 s | 0 |
| Parser is lnk | 0 | 91,10 s | 0 |
| Parser chain contains lnk | 0 | 61,19 s | 0 |
| Parser contains olecf | 0 | 91,73 s | 0 |
| Data type DestList | 31 | 67,08 s | 0 |

Filter trường parser trả CSV header-only trong phiên bản đang dùng dù CSV gốc có LNK. Lần thử dựng lại CLI từ JSON arguments cũng gặp lỗi cú pháp Docker và được giữ log riêng. Bộ lọc data type cho kết quả kiểm tra được: cả 31 rows có parser `olecf/olecf_automatic_destinations`. Filter thời gian có cảnh báo về cách chuyển đổi ngày implicit. Min/max thực là 20:24:01.247477 và 21:02:50.150169 UTC ngày 2015-03-23.

Đối chiếu tuple toàn bộ các cột CSV với source logical record gốc. CASE01-PLASO-176742 xuất hiện đúng một lần trong time và DestList. 176732 và 176747 xuất hiện đúng một lần trong time và không có trong DestList. 212410 ngoài khoảng và không xuất hiện ở hai export kiểm tra. Số record của CSV mới phụ thuộc filter; giữ ID tham chiếu của CSV gốc.
