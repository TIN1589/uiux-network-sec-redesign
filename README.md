# Network Event Management (v2.4 / VNPT N4.2)

Giao diện và máy chủ điều hành an toàn thông tin hạ tầng mạng theo kiến trúc **Hypermedia-Driven (`FastAPI + Jinja2 + HTMX 2.0`)** kết hợp **Standalone Preview (`index.html`)** và **Console `/console` (`/api/v1` OpenAPI 3.1.0)**.

## Điểm nhấn Kiến trúc & Tính năng

- **Hypermedia-Driven & Minimal Footprint:** Không phụ thuộc Node.js build pipeline hay CDN ngoài; HTMX hoán đổi cục bộ `#main-content` (`hx-push-url="true"`), tối ưu bộ nhớ (~27–33 MB RAM backend) và cold start `< 1s`.
- **Dual-Mode Preview (`index.html`):** Hỗ trợ mở tĩnh trực tiếp qua `file://` không cần Python, song song với bản Dynamic đầy đủ qua `run.py`.
- **Triage & Điều tra Sâu:** Thanh KPI 5 cột, hàng đợi Alert Queue điều hướng bàn phím (`/` tìm, `j/k` duyệt, `Enter` mở Drawer, `Esc` đóng), Slide-over Drawer xem Syslog thô, Playbook, hành động `[Simulated] Containment`, và MITRE ATT&CK Scenarios Lab đo Delta SLA (`<= 5.0s`).
- **Xác thực Bền vững SQLite & Passkey (WebAuthn):** Lưu user/session/WebAuthn trong SQLite (`app/auth_store.py`), `DEMO_MODE` fail-closed trên production, quản trị vòng đời tài khoản qua `scripts/manage_auth.py`, đăng nhập discoverable Passkey và CSRF/RBAC 3 cấp (`admin`, `tier2`, `tier1`).
- **Console `/console` (`/api/v1` OpenAPI 3.1.0):** Client SPA (`static/js/v1/`) lưu Bearer JWT thuần trong closure RAM (`credentials: 'omit'`), tự động mở rộng CSP `connect-src` từ `API_BASE_URL` và phân quyền RBAC (`admin`, `analyst`, `viewer`).
- **Telegram ChatOps & Song ngữ VI/EN:** Tích hợp quản trị Telegram hai chiều trên Dual-Mode (`TELEGRAM_MODE=simulated` mặc định không gọi mạng ngoài, `live` qua env, chống lặp ping-pong và anti-409 polling guard) tại `/telegram`, `/console` (`/api/v1/telegram/*`) và `Visual parity` trên `index.html`, cùng chuyển đổi ngôn ngữ Việt/Anh (`ADR-004`, `ADR-005`).
- **PWA, Dual-Theme & Chống Rò rỉ RAM:** Light/Dark theme trước first paint (`theme-init.js`), 5 cơ chế triệt tiêu rò rỉ (`chart.destroy()`, bounded log DOM, single-timer `feed-scheduler.js`, CSS GPU topology motion, `devicePixelRatio` sync).

## Cấu trúc Dự án & Ranh giới Codebase

| Thành phần | Vai trò |
| :--- | :--- |
| `app/` | FastAPI app (`main.py`), SQLite auth/WebAuthn store (`auth_store.py`), mock feed & topology (`app/ui/`) |
| `templates/` | Jinja2 layouts (`base.html`, `base_public.html`), pages, partials HTMX, components, auth & UI macros |
| `static/` | CSS design tokens, self-hosted fonts (`Inter`, `JetBrains Mono`), vendored `htmx`/`chart.js`, JS ES6+ & `/api/v1` SPA (`static/js/v1/`), PWA assets |
| `index.html` | Bản xem trước tĩnh độc lập (Zero-setup Standalone Preview) |
| `run.py` | Script khởi chạy FastAPI/Uvicorn hỗ trợ dò IP LAN cho kiểm thử mobile |
| `tests/` & `static/js/__tests__/` | Bộ kiểm thử `pytest` (unit, security, WebAuthn, Playwright E2E) và `node --test` |
| `scripts/` | CLI quản trị tài khoản (`manage_auth.py`), nghiệm thu cô lập (`run_manual_acceptance.py`), script minh chứng |
| `docs/` | Đặc tả (`docs/specs/`), quyết định kiến trúc (`docs/adr/`), hướng dẫn vận hành & demo (`docs/guides/`) |

> Thư mục sinh ra cục bộ (đã cấu hình trong `.gitignore`, không phải runtime source): `evidence/`, `scratch/`, `graphify-out/`, `data/*.sqlite3*`.

## Khởi chạy & Kiểm tra Nhanh

```powershell
# 1. Xem nhanh tĩnh (không cần Python): mở trực tiếp index.html trên trình duyệt

# 2. Chạy Dynamic App với dữ liệu & tài khoản demo (non-production)
$env:ENV="development"; $env:DEMO_MODE="true"
.\.venv\Scripts\python.exe run.py

# 3. Chạy Console /api/v1 (OpenAPI 3.1.0) tại /
$env:APP_MODE="api_v1"; $env:API_BASE_URL="http://localhost:8000/api/v1"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8080

# 4. Kiểm tra chất lượng mã nguồn & test
.\.venv\Scripts\ruff.exe check app tests scripts run.py
.\.venv\Scripts\python.exe -m pytest -q --basetemp=.pytest_basetemp --ignore=tests/test_browser_behavior.py --ignore=tests/test_passkey_e2e.py --ignore=tests/test_api_v1_console.py --ignore=tests/test_signin_demo_accessibility.py --cov=app --cov-report=term-missing --cov-fail-under=80
node --test static/js/__tests__/api-v1-client.test.mjs static/js/__tests__/feed-scheduler.test.mjs static/js/__tests__/i18n.test.mjs
```

## Tài liệu Liên quan

- [Mục lục Tài liệu](./docs/README.md)
- [Quy chuẩn Thiết kế Giao diện (UI Design System)](./docs/specs/ui-design-system.md)
- [Quy chuẩn Dashboard SIEM & Ma trận MITRE ATT&CK](./docs/specs/siem-dashboard-standards.md)
- [ADR-001: Kiến trúc Hypermedia-Driven & Dual-Mode Parity](./docs/adr/001-hypermedia-dual-mode-architecture.md)
- [ADR-002: Xác thực Bền vững SQLite & Passkey (WebAuthn)](./docs/adr/002-persistent-auth-and-webauthn-passkeys.md)
- [ADR-003: Tích hợp Console `/console` & Backend `/api/v1`](./docs/adr/003-api-v1-console-integration.md)
- [ADR-004: Giao diện Song ngữ Việt/Anh (`VI/EN`)](./docs/adr/004-bilingual-ui-vi-en.md)
- [ADR-005: Tích hợp Telegram ChatOps Hai Chiều](./docs/adr/005-telegram-chatops-integration.md)
- [Hướng dẫn Phát triển, Vận hành & Kiểm thử](./docs/guides/development-and-testing.md)
- [Tờ Kiến trúc & Chỉ số Vận hành Thực tế (1-Page Datasheet)](./docs/guides/client-datasheet-1page.md)
- [Kịch bản Thẩm định & Tình huống Giả lập](./docs/guides/demo-scenarios.md)
- [Sổ tay Kịch bản Thuyết trình & Đấu nối Hệ thống](./docs/guides/demo-and-presentation.md)
