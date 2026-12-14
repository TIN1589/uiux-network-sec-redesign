# ADR-004: Hỗ trợ Giao diện Song ngữ Tiếng Việt / Tiếng Anh (VI/EN)

- **Trạng thái:** Đã chốt
- **Tham chiếu:** [`../specs/ui-design-system.md`](../specs/ui-design-system.md), [`001-hypermedia-dual-mode-architecture.md`](001-hypermedia-dual-mode-architecture.md), [`003-api-v1-console-integration.md`](003-api-v1-console-integration.md), `app/main.py`, `templates/`, `static/js/`, `index.html`
- **Mã truy vết:** `NEM-UI-I18N-01` .. `NEM-UI-I18N-08`, `NEM-PARITY-I18N-01`, `NEM-API-I18N-01`

## Bối cảnh

Theo đặc tả đóng băng tại [`../specs/ui-design-system.md`](../specs/ui-design-system.md) (Mục 1 và Mục 6), ngôn ngữ giao diện baseline của Network Event Management là tiếng Anh, trong khi ghi chú do analyst nhập có thể là tiếng Việt. Trong thực tế triển khai cho bối cảnh demo VNPT N4.2, bảo vệ đồ án và vận hành quản lý sự kiện mạng nội bộ, người dùng cần chuyển đổi linh hoạt giữa tiếng Anh (`en`) và tiếng Việt (`vi`) ngay trên giao diện mà không làm phá vỡ bộ test baseline, không thêm dependency nặng bên ngoài và không ảnh hưởng tới hợp đồng API/HTMX hay cơ chế lưu token trên RAM của `/console`.

Vì `docs/specs/ui-design-system.md` là Frozen Baseline, mọi mở rộng về ngôn ngữ hiển thị được ghi nhận chính thức tại ADR này thay vì chỉnh sửa trực tiếp đặc tả gốc.

## Quyết định

1. **Kiến trúc song ngữ (Phương án A — Catalog chuẩn hóa không dependency ngoài):**
   - Áp dụng từ điển dịch tập trung (catalog phía server cho Jinja2/FastAPI và catalog JS đồng bộ cho các chuỗi render client, `/console` và Standalone `index.html`) thay vì thư viện i18n bên thứ ba hay dịch tự động trên DOM.
   - Ngôn ngữ hỗ trợ: đúng tập allowlist `("en", "vi")`. Ngôn ngữ mặc định là `en` nhằm giữ nguyên hành vi baseline và toàn bộ bộ test hiện có.
   - Cho phép ghi đè mặc định hệ thống qua biến môi trường `DEFAULT_UI_LANG` (`en` hoặc `vi`); mọi giá trị khác đều bị bỏ qua và rơi về `en`.

2. **Lưu trữ tùy chọn ngôn ngữ theo chế độ chạy:**
   - **Dynamic App (FastAPI + Jinja2 + HTMX):** Sử dụng cookie `nem_lang` với các thuộc tính `Path=/`, `Max-Age=31536000`, `SameSite=Lax`, bổ sung `Secure` khi phục vụ qua HTTPS. Đây chỉ là tùy chọn hiển thị, không phải dữ liệu xác thực. Server luôn đối soát cookie theo allowlist `("en", "vi")`; giá trị không hợp lệ hoặc bị sửa tay sẽ rơi về ngôn ngữ mặc định, không gây lỗi `500` và không phản chiếu lại ra HTML.
   - **Standalone Preview (`index.html`):** Sử dụng `localStorage` với khóa `nem-lang` (tương tự `nem-theme`).
   - **Ràng buộc bảo mật `/console`:** Tuyệt đối không chạm `static/js/v1/api-client.js`; Bearer JWT tiếp tục nằm hoàn toàn trong JS RAM closure (`credentials: 'omit'`).

3. **Quy ước khóa, nội suy tham số và fallback:**
   - Định dạng khóa catalog: `<area>.<element>[.<variant>]`, viết chữ thường, phân tách bằng `.` và `_` (ví dụ: `nav.overview`, `alerts.filter.status_new`, `common.cancel`, `toast.alert_acknowledged`).
   - Tham số nội suy chỉ dùng dạng `{name}` và thay thế bằng regex `\{(\w+)\}`. Cấm dùng `str.format` hoặc `format_map`. Nếu thiếu tham số truyền vào thì giữ nguyên chuỗi `{name}`.
   - Thứ tự fallback: `vi` -> `en` -> chính khóa catalog.
   - Bảo vệ XSS: hàm `t()` phía server luôn trả về `str` thường (không trả `Markup`); mã JS chỉ gán chuỗi đã dịch qua `textContent` hoặc `setAttribute`, cấm gán qua `innerHTML`.

4. **Phạm vi thuật ngữ giữ nguyên và nội dung được dịch:**

   | Nhóm nội dung | Quy tắc xử lý |
   |---|---|
   | **Thuật ngữ giữ nguyên tiếng Anh** | Tên và ID MITRE ATT&CK (Tactic/Technique), `Critical`/`High`/`Medium`/`Low`, `SIEM`, `NEM`, `IP`, `Syslog`, `Firewall`, `Router`, `Switch`, `Passkey`, `JWT`, `RBAC`, `CSV`, `GMT+7`, tên thiết bị và hostname, tên cảnh báo và payload log trong dữ liệu mẫu (`app/ui/mock_feed.py`, `app/ui/topology.py`), ghi chú do người dùng nhập. |
   | **Thành phần giao diện được dịch** | Điều hướng, tiêu đề, nhãn nút, bộ lọc, trạng thái workflow, nhãn KPI, tooltip, `aria-label`, placeholder, empty state, toast và thông báo lỗi hiển thị cho người dùng. |
   | **Hợp đồng dữ liệu & DOM** | Chỉ đổi phần hiển thị. Giữ nguyên `value` của form, query param, `id`, thuộc tính `hx-*`, class trạng thái và giá trị enum gửi lên server. |
   | **Thời gian & định dạng số** | Lưu timestamp ở UTC, hiển thị `Asia/Ho_Chi_Minh` (`GMT+7`) như hiện tại; định dạng số và ngày theo `vi-VN` hoặc `en-US` tùy ngôn ngữ đang chọn. |

   **Bảng ánh xạ trạng thái workflow chuẩn hóa:**

   | Giá trị nội bộ / Tiếng Anh (`en`) | Nhãn hiển thị Tiếng Việt (`vi`) |
   |---|---|
   | `New` | `Mới` |
   | `Acknowledged` | `Đã tiếp nhận` |
   | `In progress` | `Đang xử lý` |
   | `Resolved` | `Đã xử lý` |
   | `False positive` | `Cảnh báo sai` |

5. **Mức độ Dual-Mode Parity (`NEM-PARITY-I18N-01`):**
   - `Full parity`: Nút chuyển ngôn ngữ VI/EN và toàn bộ nhãn giao diện dùng chung giữa Dynamic App và Standalone `index.html`.
   - `Dynamic only`: Các chuỗi phản hồi phát sinh từ server như toast HTMX.

## Hệ quả

- **Dashboard HTMX (`/`):** Khi người dùng chuyển ngôn ngữ, trình duyệt thực hiện reload trang sau khi cập nhật cookie `nem_lang` để đồng bộ toàn bộ khung sidebar, topbar, `<html lang>` và nội dung trang. Các endpoint partial (`/views/*`, `/api/alerts/*`) đọc cùng cookie `nem_lang` nên không xảy ra hiện tượng trộn ngôn ngữ sau mỗi lần HTMX swap.
- **Console `/console` (`/api/v1`):** Không reload trang khi đổi ngôn ngữ; giao diện render lại tại chỗ trên client vì Bearer JWT chỉ tồn tại trong RAM closure và sẽ mất phiên nếu reload.
- **Thông điệp lỗi API:** Payload JSON từ `HTTPException(detail=...)` và backend `/api/v1` giữ nguyên tiếng Anh vì đây là hợp đồng API; tầng client ánh xạ thông báo hiển thị theo mã trạng thái HTTP.
- **Ảnh hưởng bố cục:** Văn bản tiếng Việt thường dài hơn tiếng Anh khoảng 20–35%, đòi hỏi kiểm tra tràn layout, cắt chữ ở nút bấm/tiêu đề bảng và đảm bảo không rò rỉ khóa catalog thô tại các viewport chuẩn (`1440×900`, `1024×768`, `390×844`).

## Bảng mã truy vết (`NEM-*`)

| Mã truy vết | Phạm vi yêu cầu |
|---|---|
| `NEM-UI-I18N-01` | Hệ thống catalog, allowlist `("en", "vi")`, `DEFAULT_UI_LANG` mặc định `en`, fallback `vi -> en -> key`. |
| `NEM-UI-I18N-02` | Cookie `nem_lang` (`Path=/`, `Max-Age=31536000`, `SameSite=Lax`, `Secure` trên HTTPS), kiểm tra hợp lệ an toàn, không lỗi `500` hay phản chiếu HTML. |
| `NEM-UI-I18N-03` | Nội suy tham số bằng regex `\{(\w+)\}`, không dùng `str.format`/`format_map`, bảo toàn `{name}` khi thiếu tham số. |
| `NEM-UI-I18N-04` | An toàn XSS: `t()` trả `str` thường, JS chỉ dùng `textContent` / `setAttribute`, cấm `innerHTML` cho chuỗi dịch. |
| `NEM-UI-I18N-05` | Dịch đầy đủ navigation, KPI, bộ lọc, trạng thái workflow, placeholder, tooltip, `aria-label`, empty state và bảo toàn bảng thuật ngữ giữ nguyên. |
| `NEM-UI-I18N-06` | Đồng bộ ngôn ngữ trên HTMX partials (`/views/*`, `/api/alerts/*`) và toast từ server (`Dynamic only`). |
| `NEM-UI-I18N-07` | Định dạng số/ngày theo `vi-VN` / `en-US` trong khi giữ nguyên UTC -> `Asia/Ho_Chi_Minh` (`GMT+7`). |
| `NEM-UI-I18N-08` | Kiểm soát độ dài chuỗi tiếng Việt không gây tràn ngang (`scrollWidth <= clientWidth + 1`) và không lộ khóa thô ở `1440/1024/390`. |
| `NEM-PARITY-I18N-01` | Đồng bộ nút chuyển và nhãn dùng chung với Standalone `index.html` qua `localStorage` khóa `nem-lang`. |
| `NEM-API-I18N-01` | `/console` render lại tại chỗ không mất phiên JWT trên RAM; giữ nguyên lỗi JSON tiếng Anh từ API và dịch ở client theo HTTP status code. |
