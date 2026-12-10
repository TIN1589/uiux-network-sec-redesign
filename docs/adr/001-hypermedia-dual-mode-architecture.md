# ADR-001: Kiến trúc Hypermedia-Driven, Dual-Mode Parity & Bất biến Runtime

- **Trạng thái:** Đã chốt (v2.4 / VNPT N4.2)
- **Tham chiếu:** `app/main.py`, `templates/`, `static/`, `index.html`

## Bối cảnh

Hệ thống Network Event Management phục vụ giám sát an ninh mạng trên hạ tầng viễn thông VNPT với hai nhu cầu song song:
1. Vận hành nhẹ trên máy chủ biên (Edge), khởi động nhanh, không phụ thuộc Node.js build pipeline hay `node_modules` bên thứ ba.
2. Cho phép người thẩm định mở xem trước bố cục UI/UX nhanh chóng mà không cần cài đặt Python/FastAPI.

## Quyết định

1. **Kiến trúc Hypermedia-Driven (`FastAPI + Jinja2 + HTMX 2.0 + Chart.js 4.x + Vanilla CSS/ES6+`):**
   - Server render đầy đủ trang và các fragment HTML trong `templates/partials/` phục vụ HTMX hoán đổi cục bộ vào `#main-content` kèm `hx-push-url="true"`.
   - Toàn bộ tài nguyên JS/CSS/font được self-host trong `static/vendor/` và `static/fonts/`, không phụ thuộc CDN ngoài và không yêu cầu Node.js để build production.
2. **Năm cơ chế chống rò rỉ bộ nhớ cho ca trực 24/7:**
   - Hủy Chart.js (`chart.destroy()`) trước mỗi lần HTMX swap canvas mới (`static/js/charts.js`).
   - Giới hạn DOM dòng log feed (`templates/ui/_log_feed.html` + `app/ui/mock_feed.py`) ở kích thước cố định thay vì append vô hạn.
   - `static/js/feed-scheduler.js` duy trì đúng 1 timer kèm `Visibility Guard` (`visibilitychange` / `pagehide`).
   - Hoạt họa topo dùng CSS `@keyframes` và `offset-path` trên GPU Compositor, tuân thủ `prefers-reduced-motion: reduce`.
   - Đồng bộ `Chart.defaults.devicePixelRatio` theo `window.devicePixelRatio || 1`.
3. **Hợp đồng Dual-Mode Parity với `index.html`:**
   - Mọi tính năng giao diện phải được khai báo thuộc một trong ba mức:
     - **Full parity:** Dynamic và Standalone có cùng hành vi (ví dụ: theme toggle).
     - **Visual parity:** Cùng cấu trúc và hình thức; Standalone dùng fixture mẫu (ví dụ: incident trail, demo navigation).
     - **Dynamic only:** Chỉ hoạt động với backend và có fallback/thông báo rõ trên Standalone (ví dụ: resolve incident, thao tác Auth/WebAuthn).
   - Mọi thay đổi lớn về layout/component trong `templates/` phải đánh giá đồng bộ với `index.html`.
4. **Tính toàn vẹn múi giờ (`UTC -> GMT+7`):**
   - Toàn bộ timestamp trong state backend lưu ở UTC ISO-8601 (`datetime.now(timezone.utc)`); cấm `datetime.utcnow()` trong mã mới.
   - Chỉ presentation layer chuyển đổi sang `Asia/Ho_Chi_Minh` (`GMT+7`).
5. **Các giả định kỹ thuật cốt lõi (Assumptions):**
   - **ASSUMPTION-01 (4-State UI <-> 2-Flag DB Bridge):** `state_to_db_flags()` và `db_flags_to_state()` trong `app/main.py` ánh xạ 2 chiều giữa 4 trạng thái UI (`New`, `Acknowledged`, `Investigating`, `Resolved`) và 2 cờ DB (`acknowledged`, `suppressed`).
   - **ASSUMPTION-04 (CSV Formula Injection Guard):** Xuất CSV làm sạch các ô bắt đầu bằng `=`, `+`, `-`, `@`, `|`, `%` bằng tiền tố dấu nháy đơn `'`.
   - **ASSUMPTION-05 (Audit Trail):** Mọi thao tác tiếp nhận/đóng án/containment ghi vết `ackedBy` và mốc thời gian UTC ISO.

## Hệ quả

- Bộ nhớ runtime nhẹ (~27–33 MB RAM khi đo kiểm FastAPI/Uvicorn) và cold start dưới 1 giây.
- Mọi thay đổi giao diện bắt buộc giữ đúng hợp đồng DOM Selector (`id`, class trạng thái `active`/`hidden`/`show`, `hx-*`) và được kiểm chứng bằng cả `pytest` lẫn Playwright trên hai chế độ Dynamic và Standalone.
