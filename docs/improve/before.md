# CASE01 trước confidence cap

Snapshot code đóng băng `1bc9fd42c8f855f9c71c4f4cb7d26302cb3a7815`. Nguồn `WinTrace-Final/results/CASE01/{normalized,findings}.json`.

| Giá trị semantic_class | Events | Tỷ lệ |
| --- | ---: | ---: |
| user_interaction | 213 | 30.78% |
| target_metadata | 207 | 29.91% |
| program_execution | 95 | 13.73% |
| program_execution_approx | 95 | 13.73% |
| registry_write_context | 17 | 2.46% |
| device_first_connection | 2 | 0.29% |
| registry_write_unattributed | 63 | 9.10% |
| missing | 0 | 0.00% |

- Có semantic_class: 692/692 (100.00%).
- HIGH: 519. Có R04: 0. Hai event user_interaction: 222.
- Ít nhất một target_metadata: 260. Ít nhất một registry_write_unattributed: 43. Hợp hai nhóm: 287.
- Thuộc điều kiện cap và không có R04: 287.
- Chỉ đếm giá trị lưu trong event. Các nhóm có thể chồng lấn.
