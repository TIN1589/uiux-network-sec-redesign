# ADR-003: Tích hợp Console `/console` & Backend `/api/v1` (OpenAPI 3.1.0)

- **Trạng thái:** Đã chốt
- **Tham chiếu:** `app/main.py`, `templates/pages/console_v1.html`, `static/css/console_v1.css`, `static/js/v1/`, `tests/test_api_v1_console.py`, `static/js/__tests__/api-v1-client.test.mjs`

## Bối cảnh

Bên cạnh chế độ HTMX legacy demo phục vụ trình diễn trực tiếp trên dữ liệu mô phỏng, dự án cần một giao diện tác chiến chuẩn hợp đồng OpenAPI 3.1.0 để đấu nối trực tiếp với backend `/api/v1` bên ngoài mà vẫn giữ được CSP chặt chẽ, bảo vệ Bearer JWT trước XSS và phân quyền 3 vai trò.

## Quyết định

1. **Chế độ Phục vụ Kép (`APP_MODE`):**
   - Mặc định `APP_MODE=legacy`: phục vụ HTMX dashboard tại `/` và phục vụ SPA `/api/v1` tại route `/console`.
   - Khi đặt `APP_MODE=api_v1` kèm `API_BASE_URL` (ví dụ `http://localhost:8000/api/v1`), ứng dụng phục vụ shell `/console` ngay tại `/`.
2. **Bảo mật Token & Dynamic CSP:**
   - `static/js/v1/api-client.js` giữ Bearer JWT hoàn toàn trong closure trên RAM (`credentials: 'omit'`), tuyệt đối không ghi vào `localStorage` hay `sessionStorage`.
   - Phản hồi `401` xóa token ngay lập tức; phản hồi `403` giữ nguyên phiên và thông báo thiếu quyền RBAC.
   - `security_headers_middleware` trong `app/main.py` trích xuất origin từ `API_BASE_URL` và tự động bổ sung vào directive `connect-src` của `Content-Security-Policy`.
3. **Phạm vi View & RBAC (`static/js/v1/rbac.js`):**
   - Hỗ trợ 3 vai trò `admin`, `analyst`, `viewer` trên toàn bộ nhóm view P0 (`Dashboard`, `Events`, `Alerts`, `Topology`, `Reports` có đọc `Content-Disposition` và `X-Report-Truncated`), P1 (`Devices`) và P2 Admin (`Users`, `Rules`, `Audit Logs`).
   - Giao diện `/console` (`static/css/console_v1.css`) hỗ trợ đầy đủ responsive xuống tới `375px`.

## Hệ quả

- Hợp đồng `/api/v1` được bảo vệ độc lập bằng cả `tests/test_api_v1_console.py` (Python + Playwright) lẫn `static/js/__tests__/api-v1-client.test.mjs` (`node --test`).
- Thay đổi cấu hình `API_BASE_URL` chỉ cần qua biến môi trường, không phải sửa mã nguồn JavaScript hay template.
