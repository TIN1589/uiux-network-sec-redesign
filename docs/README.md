# Tài liệu Dự án Network Event Management (v2.4 / VNPT N4.2)

Thư mục `docs/` được chia thành 3 nhóm để tách biệt đặc tả chuẩn hóa, quyết định kiến trúc và hướng dẫn vận hành / trình diễn.

## Cấu trúc

- `specs/` — Đặc tả quy chuẩn thiết kế giao diện và nghiệp vụ SIEM / MITRE ATT&CK cho hạ tầng mạng:
  - [siem-dashboard-standards.md](./specs/siem-dashboard-standards.md) — Quy chuẩn phân tầng Dashboard SIEM, Ma trận MITRE ATT&CK mạng (6 Tactics, 10 Techniques), Schema cảnh báo, Deduplication 15 phút, Triage Lifecycle & Containment `[Simulated]`, Audit Log & RBAC.
  - [ui-design-system.md](./specs/ui-design-system.md) — Design Tokens, khung trang, quy tắc từng thành phần, WCAG AA, Responsive (`1440 / 1024 / 768 / 390`), quy ước đặt tên Figma/CSS và Definition of Done.
- `adr/` — Architecture Decision Records ghi lại các quyết định kiến trúc và ràng buộc triển khai thực tế:
  - [001-hypermedia-dual-mode-architecture.md](./adr/001-hypermedia-dual-mode-architecture.md) — Kiến trúc Hypermedia-Driven (`FastAPI + Jinja2 + HTMX 2.0`), Minimal Footprint RAM, 5 cơ chế Zero Memory Leak, Dual-Mode Parity (`index.html`), ASSUMPTION-01/04/05 và múi giờ UTC -> GMT+7.
  - [002-persistent-auth-and-webauthn-passkeys.md](./adr/002-persistent-auth-and-webauthn-passkeys.md) — Xác thực bền vững SQLite (`app/auth_store.py`), session timeout, fail-closed `DEMO_MODE`, CLI quản trị `scripts/manage_auth.py` và Passkey (WebAuthn).
  - [003-api-v1-console-integration.md](./adr/003-api-v1-console-integration.md) — Tích hợp `/console` & `APP_MODE=api_v1` (OpenAPI 3.1.0), Bearer JWT chỉ lưu trên RAM (`credentials: 'omit'`), dynamic CSP `connect-src` và RBAC 3 vai trò.
  - [004-bilingual-ui-vi-en.md](./adr/004-bilingual-ui-vi-en.md) — Giao diện song ngữ Việt/Anh (`en`/`vi`), từ điển tập trung `app/i18n/catalog.json`, cookie `nem_lang`, runtime JS `window.NEMI18n`, chuyển ngôn ngữ tại chỗ trên `/console` & `index.html`, và bảng thuật ngữ giữ nguyên.
  - [005-telegram-chatops-integration.md](./adr/005-telegram-chatops-integration.md) — Tích hợp Telegram ChatOps hai chiều trên Dual-Mode (`TELEGRAM_MODE=simulated|live`, `/api/v1/telegram/*`, `APP_MODE=legacy|api_v1`), chống vòng lặp ping-pong, vệ sinh token/webhook secret fail-closed, anti-409 polling guard và `Visual parity` trên `index.html`.
- `guides/` — Hướng dẫn phát triển, kiểm thử, kịch bản thẩm định và thuyết trình:
  - [client-datasheet-1page.md](./guides/client-datasheet-1page.md) — Tờ Kiến trúc & Chỉ số Vận hành Thực tế (1-Page Datasheet: 1-Origin HTTPS, Air-gapped, Footprint RAM, SLA & kiểm toán).
  - [development-and-testing.md](./guides/development-and-testing.md) — Cài đặt, 3 chế độ khởi chạy, CLI quản trị tài khoản production, lệnh kiểm thử (`ruff`, `pytest`, `node --test`, Playwright, QA Pipeline).
  - [demo-scenarios.md](./guides/demo-scenarios.md) — So sánh bản cũ vs bản redesign, 6 tình huống production mô phỏng và kịch bản 5 bước thẩm định UI/UX.
  - [demo-and-presentation.md](./guides/demo-and-presentation.md) — Sổ tay kịch bản thuyết trình 7 chặng, ma trận 5 điểm chạm đấu nối kỹ thuật và bộ Q&A phản biện.
  - [screen-flow-mapping.md](./guides/screen-flow-mapping.md) — Danh mục mã màn hình Screen Flow (`M01`..`M07`) dùng cho FigJam và bảng mapping route/HTMX/RBAC cho dev.

## Tham chiếu Xem trước Tĩnh

- Bản preview tĩnh độc lập không cần backend Python: [../index.html](../index.html)
