# CASE01 sau confidence cap

Nhánh riêng `improve/scoring` bắt đầu từ `1bc9fd42c8f855f9c71c4f4cb7d26302cb3a7815`. Cờ mặc định tắt. Khi bật, mức `confidence_level` là mức ưu tiên thực tế. `confidence_cap_reason` xuất hiện trên những finding bị hạ và hiện trong UI và HTML report. Score gốc vẫn đi cùng mức ưu tiên mới.

```powershell
$Python = 'D:\doan\WinTrace-PR20-Review\.venv\Scripts\python.exe'
& $Python -m src.pipeline --input analysis/phuc-artifacts/case01_supporting_events.csv --shellbags results/case01_shellbags_events.csv --case-id CASE01 --output-dir ../scoring-off --output normalized.json --findings findings.json
& $Python -m src.pipeline --input analysis/phuc-artifacts/case01_supporting_events.csv --shellbags results/case01_shellbags_events.csv --case-id CASE01 --output-dir ../scoring-on --output normalized.json --findings findings.json --cap-metadata-confidence
$env:TEMP = (Resolve-Path ../scoring-temp).Path
$env:TMP = $env:TEMP
& $Python -m pytest -q --basetemp ../scoring-temp/pytest-final
```

| Kết quả | Tắt | Bật |
| --- | ---: | ---: |
| Candidates | 6.198 | 6.198 |
| HIGH | 519 | 232 |
| MEDIUM | 3.168 | 3.455 |
| LOW | 2.511 | 2.511 |

Đối chiếu theo từng finding ID: 287 HIGH chuyển MEDIUM. Tất cả các trường cũ khác khớp, gồm score, rules và references. Chạy tắt khớp SHA-256 JSON khi tái chạy snapshot đã review. Full pytest **319 tests + 14 subtests**, exit 0, gồm test có và không có R04.

Mẫu 30 IDs cũ, seed 42, dùng nhãn đã lưu. Thành phần ban đầu 25 LIMITED, 1 UNSUPPORTED, 4 SUPPORTED. Trong 16 cặp bị hạ, cả 16 là LIMITED, 0 UNSUPPORTED, 0 SUPPORTED. Vì vậy chưa thấy cặp SUPPORTED bị hạ trong mẫu cũ. Không suy rộng chất lượng từ chính mẫu đó.

Holdout chọn 30 ID từ phần HIGH chưa nằm trong mẫu cũ, sắp theo ID và lấy mẫu bằng seed 43. 17 bị hạ. Holdout chưa có nhãn để đánh giá cặp SUPPORTED bị hạ. Giữ IDs, log so sánh JSON và pytest trong evidence package.
