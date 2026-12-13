# Hướng dẫn Phát triển, Vận hành & Kiểm thử

## 1. Yêu cầu Môi trường & Cài đặt

- **Python:** `>= 3.10` (môi trường cục bộ dùng `.venv`)
- **Node.js:** `>= 20.0.0` (chạy unit test JS qua `node --test`)
- **Playwright Chromium:** dùng cho bộ kiểm thử trình duyệt và audit UI/UX

```powershell
# Tạo và kích hoạt môi trường ảo (nếu chưa có)
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

## 2. Ba Chế độ Khởi chạy Ứng dụng

### Chế độ 1: Standalone Preview (Zero Setup)
Mở trực tiếp [`../../index.html`](../../index.html) bằng trình duyệt (Chrome, Edge, Firefox) qua `file://`. Phù hợp để duyệt nhanh bố cục 5 trang (gồm Telegram ChatOps mô phỏng ở mức `Visual parity`), Chart.js, slide-over drawer và responsive mà không cần chạy backend Python.

### Chế độ 2: Full Dynamic App (FastAPI + HTMX + SQLite Auth)
Dùng khi cần kiểm thử đầy đủ HTMX partial swapping, lọc tìm kiếm, Scenarios Lab, export CSV, SQLite Auth và Passkey:

```powershell
$env:ENV="development"
$env:DEMO_MODE="true"
.\.venv\Scripts\python.exe run.py
```

- Localhost PC: `http://127.0.0.1:8000/login` (dùng `http://localhost:8000/login` khi thử Passkey/WebAuthn).
- Mobile / LAN (cùng Wi-Fi): `http://<LAN-IP>:8000/login` (do `run.py` tự dò IP LAN).
- `DEMO_MODE` mặc định tắt và bị từ chối hoàn toàn khi `ENV=production`.

### Chế độ 3: `/api/v1` Console (Kết nối Backend OpenAPI 3.1.0)
Mở trực tiếp `/console` ở chế độ mặc định (`APP_MODE=legacy`), hoặc đặt `APP_MODE=api_v1` để phục vụ ngay tại `/`:

```powershell
$env:APP_MODE="api_v1"
$env:API_BASE_URL="http://localhost:8000/api/v1"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```

### Tích hợp Telegram ChatOps (`TELEGRAM_MODE`) & Phạm vi Kiểm chứng Live
- Mặc định `TELEGRAM_MODE=simulated` và `TELEGRAM_POLLING_ENABLED=false` (khai báo trong `.env.example`): mọi thao tác trên `/telegram` và nút gửi từ Alert Drawer chạy cục bộ qua `SimulatedTelegramTransport`, không gọi ra `api.telegram.org`.
- Chỉ bật `TELEGRAM_MODE=live` khi đã nạp `TELEGRAM_BOT_TOKEN`, `TELEGRAM_ALLOWED_CHAT_IDS` và `TELEGRAM_APP_URL` qua biến môi trường (tuyệt đối không lưu trong DB hay commit vào Git). Giữ `TELEGRAM_POLLING_ENABLED=false` khi dùng webhook (`POST /api/telegram/webhook` kèm `TELEGRAM_WEBHOOK_SECRET`), khi `ENV=test`, hoặc khi `APP_MODE=api_v1` (tránh `409 Conflict` với bot `NetworkSec`).
- **Lưu ý trạng thái kiểm chứng hiện tại:** Toàn bộ kiểm thử tự động trong repo dùng transport giả lập. Các hạng mục cần nghiệm thu live trên môi trường đích (Ubuntu/PostgreSQL) trước khi bật vận hành thật gồm: gọi `api.telegram.org` thật, áp dụng migration `010_telegram_control_plane.sql` trên PostgreSQL thật, và chạy đủ bộ test `psycopg`/`aiogram`/`mypy` phía `NetworkSec` (chi tiết tại [`../adr/005-telegram-chatops-integration.md`](../adr/005-telegram-chatops-integration.md)).

## 3. Tài khoản Thật & Cấu hình Production

1. Cấu hình `.env` từ `.env.example`: đặt `ENV=production`, `DEMO_MODE=false`, `AUTH_SECRET_KEY` (tối thiểu 32 ký tự ngẫu nhiên), `AUTH_DB_PATH`, `WEBAUTHN_RP_ID` và `WEBAUTHN_ORIGINS` (HTTPS).
2. Quản lý tài khoản vận hành qua CLI `scripts/manage_auth.py` (mật khẩu nhập ẩn, không truyền trên dòng lệnh):

```powershell
.\.venv\Scripts\python.exe scripts/manage_auth.py create admin --role admin
.\.venv\Scripts\python.exe scripts/manage_auth.py list
.\.venv\Scripts\python.exe scripts/manage_auth.py reset-password admin
.\.venv\Scripts\python.exe scripts/manage_auth.py set-role admin tier2
.\.venv\Scripts\python.exe scripts/manage_auth.py revoke-sessions admin
.\.venv\Scripts\python.exe scripts/manage_auth.py disable admin
```

## 4. Các Lệnh Kiểm tra & Nghiệm thu

### Kiểm tra nhanh (CI Gate)
```powershell
# 1. Lint Python
.\.venv\Scripts\ruff.exe check app tests scripts run.py

# 2. Unit & integration tests Python
.\.venv\Scripts\python.exe -m pytest -q --basetemp=.pytest_basetemp --ignore=tests/test_browser_behavior.py --ignore=tests/test_passkey_e2e.py --ignore=tests/test_api_v1_console.py --ignore=tests/test_signin_demo_accessibility.py --cov=app --cov-report=term-missing --cov-fail-under=80

# 3. Unit tests JavaScript
node --test static/js/__tests__/api-v1-client.test.mjs static/js/__tests__/feed-scheduler.test.mjs static/js/__tests__/i18n.test.mjs
```

> Lưu ý trên Windows: Nếu thư mục `%LOCALAPPDATA%\Temp\pytest-of-<USER>` gặp `PermissionError`, luôn truyền `--basetemp=.pytest_basetemp` (đã cấu hình ignore trong `.gitignore`).

### Kiểm thử Trình duyệt E2E & QA Pipeline Toàn diện
```powershell
# QA Pipeline 1 lệnh (Stage 1 Coding + Stage 2 Playwright UI/UX Audit + Stage 3 Evidence tại evidence/runs/)
.\.venv\Scripts\python.exe .agents/skills/qa-pipeline/scripts/run_qa_pipeline.py --label manual-check

# Chỉ chạy Coding Gate (bỏ qua Playwright UI)
.\.venv\Scripts\python.exe .agents/skills/qa-pipeline/scripts/run_qa_pipeline.py --skip-ui --label coding-only

# Bộ nghiệm thu cô lập Sprint 3 (sinh evidence/manual_acceptance_auto/)
.\.venv\Scripts\python.exe scripts/run_manual_acceptance.py --require-clean
```

Đối với bộ Playwright E2E đầy đủ (`tests/test_api_v1_console.py`, `tests/test_browser_behavior.py`, `tests/test_passkey_e2e.py`), khởi chạy server cô lập với `ENV=test`, `DEMO_MODE=true` trên cổng `8000` rồi chạy:

```powershell
.\.venv\Scripts\python.exe -m pytest -q --basetemp=.pytest_basetemp tests/test_api_v1_console.py tests/test_browser_behavior.py tests/test_passkey_e2e.py
```
