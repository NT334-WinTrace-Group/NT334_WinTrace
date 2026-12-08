# WinTrace – Super Timeline Creation and Analysis

> **Môn học:** NT334 – Pháp chứng kỹ thuật số (Digital Forensics)  
> **Đồ án:** Phân tích và Xây dựng Super Timeline trên hệ điều hành Windows  

---

## Giới thiệu tổng quan
**WinTrace** là giải pháp phân tích pháp chứng kỹ thuật số tập trung vào việc tạo và phân tích **Super Timeline** từ nhiều nguồn bằng chứng độc lập trên Windows (Prefetch, ShellBags, LNK, Windows Event Logs EVTX, Recycle Bin).

Dự án áp dụng công cụ trích xuất công nghiệp **Plaso (`log2timeline` / `psort`)**, chuẩn hóa sự kiện theo **Event Schema** thống nhất, thực hiện **Cross-Validation** (đối chiếu chéo giữa các nguồn) và áp dụng **Correlation Rules (R01 - R05)** để tái dựng chuỗi hành vi của người dùng và hệ thống với độ tin cậy pháp chứng cao.

## Quickstart (Windows PowerShell)

Create and activate a virtual environment, install the pinned Python
dependencies, and run the tests:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-lock.txt
python -m pytest -q
```

`requirements.txt` contains the supported dependency ranges;
`requirements-lock.txt` pins the resolved Windows/Python 3.12 dependency set.
Plaso is an external forensic runtime and is not included in this Python lock.

Import the committed CASE01 parser outputs into one case-isolated SQLite
database and verify repeat-import idempotency:

```powershell
.\scripts\run_case01_day17.ps1
```

For a direct CLI run:

```powershell
python src\pipeline.py `
  --input analysis\phuc-artifacts\case01_supporting_events.csv `
  --shellbags results\case01_shellbags_events.csv `
  --case-id CASE01 `
  --source-label case01-supporting-tools `
  --output-dir results `
  --output normalized.json `
  --database timeline.db `
  --findings findings.json
```

The command writes to `results\CASE01\`, keeps the canonical ShellBags CSV as
the single ShellBags event source, and preserves parser/source labels. A
`filestat` row is not counted as Prefetch/EVTX/LNK parser activity.

Open the dashboard on that case (local only, database opened read-only):

```powershell
python -m streamlit run src\app.py
```

Run the pipeline command above first; it creates `results\CASE01\timeline.db`
and `results\CASE01\findings.json`, which the dashboard opens by default. Then
open http://localhost:8501. Stop it with Ctrl+C. See [the UI smoke
checklist](./docs/week3_day20_ui_smoke.md), [export
rules](./docs/week3_day19_ui_export.md) and [UI changelog and known
limits](./docs/week3_day21_ui_release.md).

This import exercises committed parser outputs; it does not run Plaso against
the CASE01 disk image. See [the Day 17 execution report](./docs/week3_day17_execution.md)
for the input checksums and runtime limitations, [the Day 18 data API
contract](./docs/week3_day18_data_api.md), [the Day 19 error contract](./docs/week3_day19_error_contract.md),
and [the Day 20-21 validation record](./docs/week3_day20_21_validation.md).
## Week 3 non-UI verification
See [the reproducible guide](docs/week3_non_ui_guide.md) for CASE01 validation, report export, SQLite benchmark, and test commands.


## Experimental Windows 10 case
CASE02 uses the DFIR Madness Windows 10 Desktop E01. The experiment produced separate Canonical and Extended timelines. Select the corresponding CASE02 database and, for Canonical, its findings file in the dashboard. See the [runbook](docs/CASE02_SETUP.md) and [experiment report](docs/CASE02_EXPERIMENT_REPORT.md).
## AI Assistant với Microsoft Foundry Local

Khởi động Foundry Local trên máy Windows trước khi mở tab **AI Assistant**. WinTrace dùng REST qua loopback và phần dashboard hiện có vẫn mở được khi chưa cấu hình model.

1. Với Foundry CLI, cài bằng `winget install --exact --id Microsoft.FoundryLocal`. Chạy `foundry server start --port 39839 --idle-timeout 0` rồi `foundry model load phi-4-mini`. Lấy ID đã load từ `foundry model list --loaded` và phiên bản từ `foundry --version`.
2. Có thể dùng SDK Windows chính thức nếu gói CLI không tải được. Cài `foundry-local-sdk-winml==1.2.4` trong môi trường Python riêng, sau đó chạy `python -m scripts.start_foundry_local --data-dir .venv/foundry-data --download` từ thư mục repository bằng Python của môi trường đó. Chỉ thêm `--download` khi cho phép tải model. Giữ terminal runtime mở.
3. Trong PowerShell chạy Streamlit, cấu hình địa chỉ và ID đúng như runtime hiển thị:

   ```powershell
   $env:WINTRACE_FOUNDRY_ENDPOINT = 'http://127.0.0.1:39839'
   $env:WINTRACE_FOUNDRY_MODEL = '<ID chính xác của model đã load>'
   $env:WINTRACE_FOUNDRY_VERSION = '<phiên bản runtime đã kiểm tra>'
   python -m streamlit run src/app.py --server.address 127.0.0.1
   ```

4. Chọn case, finding hoặc manual candidate, ngôn ngữ và xem context trước khi bấm **Analyze finding** hoặc **Analyze selection**. Dùng **Download AI Analysis JSON** để tải riêng kết quả vượt qua kiểm tra cấu trúc và citation. Kết quả mang nhãn **AI-generated – Requires human review**.

Nếu Manual Review đã xác định các record Plaso Extended trong cùng acquisition, chọn tối đa bốn record rồi gửi cùng manual candidate sang AI Assistant. Context ghi rõ lớp Canonical và Extended.

Từ thư mục repository, chạy `python -m scripts.evaluate_foundry_ai --output .venv/case01-ai-evaluation` để đo trên 10 mẫu CASE01. Nếu lượt chạy bị gián đoạn, dùng thêm `--resume` với cùng thư mục, model và hash dữ liệu. Giữ raw responses trong thư mục cục bộ được phép xử lý dữ liệu điều tra. Xem [kết quả kiểm thử và đánh giá tổng hợp](docs/windows11-forensic-tools/verification-summary.json).

