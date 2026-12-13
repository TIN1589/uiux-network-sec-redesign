# ADR-005: Tích hợp Telegram ChatOps Hai Chiều (Dual-Mode & `/api/v1`)

- **Trạng thái:** Đã chốt
- **Tham chiếu:** [`../specs/siem-dashboard-standards.md`](../specs/siem-dashboard-standards.md), [`001-hypermedia-dual-mode-architecture.md`](001-hypermedia-dual-mode-architecture.md), [`003-api-v1-console-integration.md`](003-api-v1-console-integration.md), [`004-bilingual-ui-vi-en.md`](004-bilingual-ui-vi-en.md), `.env.example`
- **Mã truy vết:** `NEM-BOT-01` .. `NEM-BOT-06`, `NEM-SEC-BOT-01` .. `NEM-SEC-BOT-03`, `NEM-PARITY-BOT-01`

## Bối cảnh

Trong quy trình tác chiến SOC theo [`../specs/siem-dashboard-standards.md`](../specs/siem-dashboard-standards.md), analyst cần nhận cảnh báo mức độ cao ngay qua kênh Telegram và có thể phản hồi nhanh (tiếp nhận, tạm hoãn/mute, mở điều tra) hoặc điều hướng thẳng về màn hình chi tiết cảnh báo trên web. Vì kiến trúc của ứng dụng hỗ trợ song song hai chế độ vận hành (`APP_MODE=legacy` HTMX cục bộ và `APP_MODE=api_v1` / `/console` đấu nối với backend `NetworkSec` theo [`003-api-v1-console-integration.md`](003-api-v1-console-integration.md)) cùng bản xem trước tĩnh `index.html`, tích hợp Telegram ChatOps phải đáp ứng đồng thời:

1. Hoạt động an toàn mặc định ở chế độ mô phỏng (`TELEGRAM_MODE=simulated`) mà không cần token thật và không phát sinh kết nối mạng ra ngoài trong môi trường dev/test.
2. Không rò rỉ bí mật (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`), giữ nguyên mô hình Bearer JWT chỉ trên RAM tại `/console`, và fail-closed ở mọi ranh giới xác thực/CSRF/RBAC/webhook.
3. Tránh vòng lặp đồng bộ hai chiều (ping-pong loop) giữa thao tác trên Web UI và callback từ Telegram, đồng thời ngăn xung đột `409 Conflict` khi chạy polling/webhook.

## Quyết định

1. **Kiến trúc Dual-Mode cho Telegram ChatOps:**
   - **Chế độ Legacy (`APP_MODE=legacy`):** Backend FastAPI cục bộ cung cấp `TelegramService` (`app/telegram_service.py`) với lớp trừu tượng `TelegramTransport` gồm hai cài đặt:
     - `SimulatedTelegramTransport` (mặc định khi `TELEGRAM_MODE=simulated`): ghi nhận tin nhắn, nút inline và nhật ký gửi vào bộ nhớ phục vụ demo/kiểm thử không phụ thuộc mạng ngoài.
     - `UrllibTelegramTransport` (khi `TELEGRAM_MODE=live`): gọi Telegram Bot API qua HTTPS với bộ lọc ngưỡng `TELEGRAM_MIN_SEVERITY`, rate limiter và cơ chế mute có TTL.
     - Hỗ trợ nhận cập nhật từ Telegram qua webhook (`POST /api/telegram/webhook`) hoặc opt-in `getUpdates` polling có điều kiện bảo vệ.
   - **Chế độ `/console` và `APP_MODE=api_v1`:** Giao diện SPA tại `/console` (hoặc `/` khi `APP_MODE=api_v1`) gọi trực tiếp control-plane của backend `NetworkSec` qua họ endpoint `/api/v1/telegram/*` thông qua `static/js/v1/api-client.js` (Bearer JWT chỉ lưu trong JS RAM closure, `credentials: 'omit'`, tuyệt đối không dùng `localStorage`/`sessionStorage`/`document.cookie`).

2. **Hợp đồng Endpoint `/api/v1/telegram/*` và Legacy `/api/telegram/*`:**

   | Nhóm chức năng | Hợp đồng `/api/v1/telegram/*` (`NetworkSec` / `/console`) | Tuyến Legacy (`APP_MODE=legacy`) | Quyền thao tác |
   |---|---|---|---|
   | Trạng thái kết nối & cấu hình an toàn | `GET /api/v1/telegram/status` | `GET /api/telegram/status` | Authenticated (`viewer` trở lên / `tier1`+) |
   | Cập nhật cấu hình phi bí mật | `PATCH /api/v1/telegram/settings` | `PATCH/POST /api/telegram/settings` | `analyst` / `admin` (`tier2` / `admin`) |
   | Gửi tin nhắn kiểm tra | `POST /api/v1/telegram/test` | `POST /api/telegram/test` | `analyst` / `admin` (`tier2` / `admin`) |
   | Gửi thông báo cảnh báo thủ công | `POST /api/v1/telegram/alerts/{alert_id}/notify` | `POST /api/telegram/alerts/{event_id}/notify` | `analyst` / `admin` (`tier2` / `admin`) |
   | Quản lý quy tắc Mute (Rule/Target) | `GET/POST /api/v1/telegram/mutes`, `DELETE /api/v1/telegram/mutes/{mute_id}` | `GET/POST /api/telegram/mutes`, `DELETE /api/telegram/mutes/{mute_id}` | Đọc: mọi vai trò; Ghi/Xóa: `analyst` / `admin` (`tier2` / `admin`) |
   | Nhật ký gửi & đồng bộ | `GET /api/v1/telegram/deliveries` | `GET /api/telegram/deliveries` | Authenticated (`viewer` trở lên / `tier1`+) |
   | Webhook nhận callback từ Telegram | Quản lý tại runtime bot phía `NetworkSec` | `POST /api/telegram/webhook` | Secret header `X-Telegram-Bot-Api-Secret-Token` |
   | Trang quản trị Telegram | View `Telegram` trong `/console` | `/telegram` (và HTMX partials) | Authenticated (`viewer` chỉ đọc trên `/console`) |

   - Mọi `callback_data` gắn trên nút inline keyboard của Telegram bắt buộc kiểm tra độ dài `<= 64` bytes theo giới hạn Telegram Bot API.

3. **Chống Vòng lặp Đồng bộ Hai Chiều (Ping-Pong Loop Prevention):**
   - Mọi thao tác thay đổi trạng thái cảnh báo mang nhãn nguồn gốc `source`:
     - `source='operator'`: phát sinh từ Web UI HTMX hoặc `/console`. Hệ thống cập nhật trạng thái cảnh báo và phát thông báo/cập nhật tin nhắn đồng bộ sang Telegram nếu cảnh báo đáp ứng ngưỡng hoặc đã có `message_id` liên kết.
     - `source='telegram'`: phát sinh từ inline callback hoặc lệnh bot trên Telegram. Hệ thống cập nhật trạng thái cảnh báo kèm thông tin `ackedBy`/audit trail (kế thừa ASSUMPTION-05 trong [`001-hypermedia-dual-mode-architecture.md`](001-hypermedia-dual-mode-architecture.md)) và **dừng phát ngược** sự kiện Web->Telegram cho chính chuyển đổi trạng thái đó.
   - Cơ chế phân tách `source='telegram'` và `source='operator'` đảm bảo mỗi chuyển đổi trạng thái chỉ đi một chiều tại một thời điểm, loại bỏ hoàn toàn vòng lặp gửi lại vô hạn.

4. **Vệ sinh Bí mật & Token (`NEM-SEC-BOT-01`):**
   - `TELEGRAM_BOT_TOKEN` và `TELEGRAM_WEBHOOK_SECRET` chỉ được phép đọc từ biến môi trường (`os.environ`).
   - Cấm lưu hai giá trị này vào SQLite, PostgreSQL, file cấu hình sinh động, payload JSON/HTML/JS hoặc state trên trình duyệt.
   - Mọi hàm ghi log, audit delivery log và xử lý ngoại lệ phải redact chuỗi có dạng `bot<token>` (và secret header nếu có) trước khi lưu hoặc trả thông báo lỗi. Các endpoint `status`/`settings` chỉ trả về cờ boolean trạng thái cấu hình (ví dụ `bot_token_configured: true|false`), không bao giờ trả giá trị bí mật thô.

5. **Xác thực Fail-Closed, CSRF, RBAC & Webhook (`NEM-SEC-BOT-02`):**
   - Trên `NetworkSec` `/api/v1/telegram/*`, giữ nguyên cơ chế xác thực hiện hành (`require_api_user` / Bearer JWT và `require_api_csrf` cho cookie session + `X-CSRF-Token`). Trên `/console`, `static/js/v1/rbac.js` khóa mọi nút thay đổi cấu hình, gửi thử, gửi cảnh báo và thêm/xóa mute đối với vai trò `viewer` (`read-only`), chỉ cho phép `analyst` và `admin`.
   - Trên `redesign` legacy `/api/telegram/*`: toàn bộ route ghi (`settings`, `test`, `send`, `mutes`) bắt buộc có session đăng nhập hợp lệ, kiểm tra vai trò `tier2` hoặc `admin`, và đối soát `X-CSRF-Token` bằng `hmac.compare_digest`.
   - `POST /api/telegram/webhook` áp dụng cơ chế fail-closed: trả `503` nếu `TELEGRAM_WEBHOOK_SECRET` chưa được thiết lập; trả `403` nếu thiếu hoặc sai header `X-Telegram-Bot-Api-Secret-Token` (so sánh bằng `hmac.compare_digest`). Mọi `chat_id` không nằm trong allowlist `TELEGRAM_ALLOWED_CHAT_IDS` đều bị từ chối xử lý.

6. **Chống `409 Conflict` khi Polling & Cô lập Kiểm thử (`NEM-SEC-BOT-03`):**
   - Mặc định `TELEGRAM_MODE=simulated` và `TELEGRAM_POLLING_ENABLED=false`.
   - Vòng lặp `getUpdates` polling trong `app/main.py` chỉ được phép khởi động khi đồng thời thỏa mãn bốn điều kiện: `TELEGRAM_MODE == "live"`, `TELEGRAM_POLLING_ENABLED == true`, `ENV != "test"`, và `APP_MODE != "api_v1"`.
   - Khi triển khai `APP_MODE=api_v1` (nơi `NetworkSec` bot trực tiếp nhận update) hoặc khi chạy qua webhook, giữ `TELEGRAM_POLLING_ENABLED=false` để tránh lỗi `409 Conflict` do hai tiến trình cùng gọi `getUpdates` trên một bot token.
   - Bộ kiểm thử (`pytest`, `node --test`, Playwright QA) tuyệt đối không gọi tới `api.telegram.org`; mọi kịch bản test phải inject `SimulatedTelegramTransport` hoặc mock transport.

7. **Múi giờ (`UTC -> GMT+7`), Song ngữ (`VI/EN`) & Deep-Links:**
   - Toàn bộ timestamp của delivery log, mute TTL và audit đồng bộ lưu ở UTC ISO-8601 (`datetime.now(timezone.utc)`); cấm `datetime.utcnow()`. Chỉ tầng trình bày (nội dung tin nhắn Telegram và bảng UI) định dạng sang `Asia/Ho_Chi_Minh` (`GMT+7`).
   - Giao diện trang Telegram và các toast/nhãn tuân thủ từ điển song ngữ [`004-bilingual-ui-vi-en.md`](004-bilingual-ui-vi-en.md) (`textContent`, không dùng `| safe` hay `innerHTML` cho chuỗi dịch).
   - Tin nhắn Telegram đính kèm deep-link dựng từ `TELEGRAM_APP_URL`:
     - Legacy HTMX: `{TELEGRAM_APP_URL}/alerts/{event_id}` tự động mở chi tiết cảnh báo trong drawer khi người dùng truy cập.
     - `/console` (`/api/v1`): `{TELEGRAM_APP_URL}/console?alert={id}` tự động mở đúng cảnh báo tương ứng sau khi xác thực.

8. **Mức độ Dual-Mode Parity (`NEM-PARITY-BOT-01`):**
   - `Visual parity`: Bản xem trước tĩnh `index.html` cung cấp mục điều hướng và chế độ hiển thị mô phỏng Telegram ChatOps (trạng thái bot mô phỏng, cấu hình hiển thị, gửi thử cục bộ và nhật ký giả lập) phục vụ trình diễn offline mà không có kết nối mạng.
   - `Dynamic only`: Webhook `POST /api/telegram/webhook`, polling `getUpdates`, đồng bộ hai chiều thực tế với `UrllibTelegramTransport` hoặc backend `/api/v1/telegram/*`.

## Hệ quả

- Đội ngũ phát triển và kiểm thử có thể trình diễn đầy đủ luồng ChatOps trên máy cục bộ với `TELEGRAM_MODE=simulated` mà không cần tạo bot token thật hay mở tunnel public.
- Khi chuyển sang môi trường kết nối thật (`TELEGRAM_MODE=live` hoặc `APP_MODE=api_v1`), hợp đồng bảo mật token, webhook secret, RBAC và chống lặp ping-pong giữ nguyên nhất quán giữa hai repo.
- Bất kỳ biến môi trường Telegram mới nào cũng phải khai báo rõ trong `.env.example` và giữ ranh giới kiểm thử cô lập hoàn toàn khỏi `api.telegram.org`.

## Bảng mã truy vết (`NEM-*`)

| Mã truy vết | Phạm vi yêu cầu |
|---|---|
| `NEM-BOT-01` | Core `TelegramService`, `TelegramTransport` (`SimulatedTelegramTransport` / `UrllibTelegramTransport`), lọc `TELEGRAM_MIN_SEVERITY`, rate limiting và mute rules có TTL. |
| `NEM-BOT-02` | Đồng bộ 2 chiều Web <-> Telegram chống lặp ping-pong (`source='telegram'` vs `source='operator'`) và kiểm soát `callback_data <= 64` bytes. |
| `NEM-BOT-03` | Deep-links từ Telegram về đúng chi tiết cảnh báo: `/alerts/{event_id}` (Legacy) và `/console?alert={id}` (`/api/v1`) dựa trên `TELEGRAM_APP_URL`. |
| `NEM-BOT-04` | Giao diện `/telegram` HTMX song ngữ VI/EN, nút gửi Telegram từ Alert Drawer, delivery log và hiển thị UTC -> `Asia/Ho_Chi_Minh` (`GMT+7`). |
| `NEM-BOT-05` | Tích hợp `/console` với `/api/v1/telegram/*`, tuân thủ RBAC (`analyst`/`admin` mutate, `viewer` read-only) và Bearer JWT RAM-only. |
| `NEM-BOT-06` | Chuẩn hóa cấu hình `.env.example` và tài liệu quyết định kiến trúc tại `docs/adr/005-telegram-chatops-integration.md`. |
| `NEM-SEC-BOT-01` | `TELEGRAM_BOT_TOKEN` & `TELEGRAM_WEBHOOK_SECRET` chỉ nạp từ env, không lưu DB, không trả về API/HTML/JS, redact `bot<token>` trong log/error. |
| `NEM-SEC-BOT-02` | Fail-closed auth, `X-CSRF-Token` (`hmac.compare_digest`), RBAC (`tier2`/`admin` ở legacy, `analyst`/`admin` ở `/console`), webhook `503`/`403` và `TELEGRAM_ALLOWED_CHAT_IDS`. |
| `NEM-SEC-BOT-03` | Anti-`409 Conflict` polling guard (không polling khi `ENV=test`, `APP_MODE=api_v1`, hoặc `TELEGRAM_MODE=simulated`) và cấm gọi `api.telegram.org` trong test. |
| `NEM-PARITY-BOT-01` | `Visual parity` cho trải nghiệm Telegram ChatOps mô phỏng trên Standalone `index.html`. |

## Trạng thái Kiểm chứng & Hạng mục Chờ Nghiệm thu Live

- **Đã kiểm chứng (tự động trên môi trường mô phỏng/cô lập):**
  - `redesign`: đạt Ruff lint, `pytest` unit/guardrails (`app/` coverage `86%`), `node --test` (`api-v1-client`, `feed-scheduler`, `i18n`), Playwright E2E và UI/UX QA audit song ngữ VI/EN (kể cả `/telegram`, nút gửi Telegram trên Alert Drawer, `/console` và `Visual parity` trên `index.html`) với `SimulatedTelegramTransport`.
  - `NetworkSec`: các unit test lưu trữ, đồng bộ hai chiều và `/api/v1/telegram/*` chạy trên giả lập (in-memory/fake storage và mock Telegram gateway).
- **Chưa kiểm chứng live (rủi ro còn mở, cần chạy trên môi trường đích Ubuntu/PostgreSQL):**
  - Chưa gọi `api.telegram.org` thật ở `TELEGRAM_MODE=live` (bao gồm kiểm tra gửi tin, sửa thẻ và callback thực tế trên bot thật).
  - Chưa chạy migration `006_telegram_control_plane.sql` trên cơ sở dữ liệu PostgreSQL thật.
  - Chưa chạy đầy đủ nhánh kiểm thử cần `psycopg`, `aiogram` và kiểm tra kiểu `mypy` trong `NetworkSec` do `.venv` Windows hiện tại chưa cài các gói này (xem `docs/testing.md` và `docs/deployment.md` bên `NetworkSec`).
