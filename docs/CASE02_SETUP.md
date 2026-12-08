# Thiết lập và tái lập CASE02

CASE02 dùng Windows 10 Desktop Disk Image của The Stolen Szechuan Sauce. [DFIR Madness](https://dfirmadness.com/the-stolen-szechuan-sauce/)

## Acquisition đã thực hiện

PowerShell kiểm tra dung lượng ổ D và dùng `Get-FileHash` cho MD5 cùng SHA-256 của `DESKTOP-E01.zip`. MD5 khớp `71C5C3509331F472ABCDF81EB6EFFF07`. SHA-256 là `ADE4C11A695BDCBE89D76CA0949AC918456549FCCA9E4558502FFC286C8D16AD`. Kiểm tra tên, số lượng và dung lượng entry trước khi dùng .NET ZipFile để trích E01–E04 và sidecar vào `D:\doan\CASE02-Raw\disk_image`. Manifest chứa đường dẫn archive và thông tin segment trong `D:\doan\CASE02-Raw\manifests`.

Ổ G báo chống ghi. ACL của mount chặn đọc Prefetch và Registry, nên acquisition tiếp tục bằng libewf và Sleuth Kit trong Docker với E01 bind mount chỉ đọc. MD5 và SHA-1 của luồng image 16.106.127.360 byte khớp sidecar FTK.

## Extraction

Đặt `$Out` thành thư mục run mới. Run thực tế nằm tại `D:\doan\CASE02-Raw\runs\ewf-20261202-040956`.

```powershell
$Evidence = 'D:\doan\CASE02-Raw'
$Out = "$Evidence\runs\<new-run>"
$Image = 'log2timeline/plaso@sha256:3de91dfa0dd6885bf76f8a0c14ba4ce48e174e2acab97157aa0bbabe5a2d108e'
$Python = 'D:\doan\WinTrace-PR20-Review\.venv\Scripts\python.exe'
New-Item -ItemType Directory -Path $Out
Copy-Item scripts/extract_case02_ewf.py "$Out\extract_ewf.py"
docker run --rm --pull=never --network none --mount "type=bind,source=$Evidence\disk_image,target=/evidence,readonly" --mount "type=bind,source=$Out,target=/run-out" --entrypoint python3 $Image /run-out/extract_ewf.py /evidence/20200918_0417_DESKTOP-SDN1RPT.E01 /run-out/extracted
```

Manifest `extracted/raw-artifacts.json` lưu cấu trúc gốc, inode, kích thước, SHA-256 và các lựa chọn không có dữ liệu. Windows partition bắt đầu tại LBA 239616. RECmd xác nhận Windows 10 Enterprise Evaluation build 19041, thông tin máy, profile và SID tham chiếu.

EZ Tools dùng bản đã có ở `D:\DFIR\Tools`. Lệnh và phiên bản thực của PECmd, LECmd, JLECmd, SBECmd và RECmd nằm trong `eztools-20261202-041102/run.log`. Các parser Canonical chạy với `--dt yyyy-MM-ddTHH:mm:ss.fffffffK` để giữ offset. Evidence hive có Pacific Standard Time và daylight bias. Parser CSV có offset UTC tường minh. Vì parser chạy trên bản sao, các thời điểm SourceCreated/Modified/Accessed không được dùng làm thời điểm nguồn. RBCmd sẵn có, nhưng extraction không tìm thấy metadata $I.

## Canonical

Lần chạy `canonical-04` dùng `case02.json` liên kết CSV, raw inventory và mapping có căn cứ. Giữ `naive_offset_minutes: null` khi export có offset. SBECmd CSV thiếu SourceFile cần `raw_artifact_path` trỏ đến hive xuất dữ liệu. Giữ CSV gốc để đối chiếu logical record.

```powershell
$Canonical = "$Out\canonical"
& $Python scripts/prepare_case02.py "$Canonical\case02.json" "$Canonical\prepared"
& $Python -m src.pipeline --input "$Canonical\prepared\case02_events.csv" --case-id CASE02 --output "$Canonical\normalized.json" --database "$Canonical\timeline.db"
```

Kiểm tra JSON, SQLite integrity, unique event ID và case ID trước correlation. Run thực đã đếm 421.821 cặp cho 919 event và chạy toàn bộ. Xem `verification.json`, `findings.json` và `cross-validation.json`. Trong dashboard, chọn SQLite và findings của Canonical. File `manual_review.csv` cạnh SQLite cung cấp ba candidate CASE02.

## Extended Plaso

Plaso 20261027 chạy trên artifact đã xác minh, với volume đầu vào read-only và Docker không mạng. Psort dùng `--output_time_zone UTC`.

```powershell
$Raw = "$Out\extracted\raw"
$Storage = "$Out\plaso"
$Export = "$Out\plaso-export"
New-Item -ItemType Directory -Path $Storage,$Export
$Parsers = 'prefetch,lnk,olecf/olecf_automatic_destinations,custom_destinations,winreg,recycle_bin'
$Fields = 'datetime,timestamp_desc,source,source_long,message,parser,data_type,display_name,tag'
docker run --rm --pull=never --network none --mount "type=bind,source=$Raw,target=/evidence,readonly" --mount "type=bind,source=$Storage,target=/output" $Image log2timeline --storage-file /output/CASE02_artifacts.plaso --parsers $Parsers --status_view none /evidence
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/storage,readonly" $Image pinfo /storage/CASE02_artifacts.plaso
docker run --rm --pull=never --network none --mount "type=bind,source=$Storage,target=/storage,readonly" --mount "type=bind,source=$Export,target=/output" $Image psort --output_time_zone UTC -o dynamic --fields $Fields -w /output/CASE02_plaso_full.csv /storage/CASE02_artifacts.plaso
& $Python scripts/prepare_case02_plaso.py "$Export\CASE02_plaso_full.csv" "$Out\quality" --raw-inventory "$Out\extracted\raw-artifacts.json" --plaso-version 20261027
& $Python -c 'import csv; csv.field_size_limit(2**31-1); from src.pipeline import main; raise SystemExit(main())' --input "$Out\quality\CASE02_plaso_valid.csv" --case-id CASE02 --source-label case02-desktop-plaso --output-dir "$Out\extended" --output normalized.csv --format csv --database timeline.db
```

Kiểm tra exit code của từng lệnh. Bỏ trống nguồn findings khi mở SQLite Extended trên dashboard. Các kho Canonical, Extended và CASE01 được giữ riêng. Xem số liệu và checklist ở [CASE02_EXPERIMENT_REPORT.md](CASE02_EXPERIMENT_REPORT.md).
