# Kịch bản Thẩm định & Tình huống Giả lập Production

Tài liệu tổng hợp bảng đối chiếu bản cũ với bản redesign mới, 6 tình huống an ninh mạng mẫu và kịch bản 5 bước dành cho người thẩm định kiểm tra UI/UX.

---

## 1. So sánh Bản Giao diện Cũ vs Bản FE Redesign (v2.4)

| Tiêu chí đánh giá | Bản giao diện cũ (Legacy UI) | Bản FE Redesign mới (v2.4) | Lợi ích nghiệp vụ & kỹ thuật |
| :--- | :--- | :--- | :--- |
| **Kiến trúc & Runtime** | Server-rendered thô sơ, logic phân mảnh | **FastAPI + Jinja2 + HTMX 2.0 + Chart.js + Vanilla ES6+** | Không cần Node.js build pipeline, không phụ thuộc framework nặng. |
| **Mức chiếm dụng RAM** | ~25 MB nhưng hạn chế tính năng | **~27–33 MB RAM đo thực tế** (mục tiêu 35–45 MB) | Tối ưu cho máy chủ biên viễn thông (Edge). |
| **Tốc độ khởi động** | ~2–3 giây | **< 1 giây** với Uvicorn ASGI | Sẵn sàng phục vụ tức thì, không mất thời gian build bundle. |
| **Cơ chế cập nhật dữ liệu** | Full Page Reload, chớp nháy | **HTMX partial swapping** (`hx-push-url="true"`) | Mượt như SPA, giữ nguyên URL và lịch sử Back/Forward. |
| **Kiểm soát ca trực (Triage)** | Bảng văn bản đơn điệu | **Thanh KPI 5 cột** (`Total`, `Critical`, `High`, `Medium`, `Low`) | Lọc nhanh hàng đợi, nhận diện sự cố trong 3 giây. |
| **Điều tra sâu (Deep Dive)** | Mở trang mới (mất ngữ cảnh) | **Slide-over Drawer** trượt từ phải sang | Đọc Syslog thô, xem MITRE ATT&CK, copy 1-click giữ nguyên vị trí bảng. |
| **Bảng màu & Thị giác** | Trắng gắt gây mỏi mắt | **Warm Stone `#f3f1ec`**, card `#ffffff`, dark sidebar `#121212` + chế độ Dark | Giảm mỏi mắt ca trực đêm dài chuẩn VNPT. |
| **Đáp ứng đa thiết bị** | Cố định, vỡ trên mobile | **3 Breakpoints**: Desktop `248px`, Tablet `72px` rail, Mobile off-canvas | Tương thích từ màn hình lớn tới smartphone on-call. |
| **Kiểm định thực nghiệm** | Không có công cụ kiểm thử | **MITRE ATT&CK Scenarios Lab** đo Delta SLA (`< 5.0s`) | Phục vụ bảo vệ đồ án và nghiệm thu kỹ thuật VNPT N4.2. |
| **Bảo mật giao diện** | Nguy cơ XSS khi in log thô | Jinja autoescaping + CSRF HMAC + **Chống CSV Formula Injection** | Ngăn thực thi công thức độc hại khi xuất CSV. |

---

## 2. Danh mục 6 Tình huống Production Mô phỏng

Bộ dữ liệu mẫu tích hợp sẵn **17 cảnh báo an ninh viễn thông**, **7 thiết bị mạng lõi** và **6 ca kiểm thử kịch bản tấn công**:

1. **Bão dò quét SSH & Đăng nhập thành công (Credential Access):** `EVT-2610-092`, `EVT-2610-051` (`T1110` Brute Force & `T1078` Valid Accounts) trên `vnpt-edge-fw-01` và `vnpt-core-router-01` — 45 lần sai mật khẩu SSH trong 20s từ `198.51.100.44`, theo sau bởi 1 lần đăng nhập từ `10.0.99.10`.
2. **Tấn công Từ chối Dịch vụ Tầng Mạng (SYN Flood DoS):** `EVT-2610-079` (`T1498.001`) trên `vnpt-edge-fw-01` — 14,500 pps SYN từ `203.0.113.99` vào `10.0.10.15:443`.
3. **Trinh sát Mạng diện rộng (Nmap Port Scan):** `EVT-2610-089` (`T1046`) trên `vnpt-edge-fw-01` — quét dải cổng 1–1024 từ `203.0.113.45` vào DMZ `10.0.10.20`.
4. **Đầu độc Topo Mạng L2/L3 (Root Bridge Injection & BGP Flapping):** `EVT-2610-099`, `EVT-2610-095`, `EVT-2610-090` (`T1557` & `T1584.004`) trên `vnpt-agg-switch-05` và `vnpt-core-router-01` — BPDU giả mạo từ `10.254.0.99` vào cổng `Gi0/24` và BGP flap trên tuyến Core Uplink.
5. **Cảnh báo Thiết bị Im Lặng (Silent Device Telemetry Drop):** `vnpt-access-sw-02` dừng phát sinh log quá 15 phút, chuyển trạng thái `Silent` kèm ghi chú cảnh báo.
6. **Đo kiểm SLA Kịch bản Tấn công (Attack Scenarios Lab):** `SC-01` đến `SC-06` (Nmap, Hydra, Yersinia, Hping3), Detection rate 100%, Avg detection time `2.4s` (đạt ngưỡng SLA `< 5.0s`), hỗ trợ Export CSV an toàn.

---

## 3. Kịch bản 5 Bước Thẩm định Giao diện cho Thành viên

1. **Overview & Lọc thời gian:** Chạy `run.py` -> mở `http://127.0.0.1:8000` -> kiểm tra 5 thẻ KPI (`Total 14`, `Critical 4`, `High 4`, `Medium 4`, `Low 2` ở `24h`) -> chuyển `1h` / `24h` / `7d` để xác nhận KPI và Chart.js tự cập nhật qua HTMX.
2. **Alert Queue (`/alerts`):** Chuyển trang bằng sidebar hoặc bấm thẻ `Critical` -> gõ `198.51` (debounce `200ms`) -> chọn `Severity = Critical` để thu hẹp đúng 4 sự cố.
3. **Slide-over Drawer:** Nhấp vào một hàng cảnh báo -> kiểm tra `Copy` Syslog thô -> thử `Mark Investigating` / `Mark Resolved` -> nhấn `Escape` hoặc click backdrop để đóng Drawer.
4. **Devices (`/devices`):** Kiểm tra 7 thiết bị mạng lõi, phân biệt thiết bị `Reporting` (xanh) và `Silent` (vàng cam).
5. **Attack Scenarios (`/scenarios`):** Điền form `Record attack test result` (MITRE technique, `Start`, `Observed`) -> xác nhận tính Delta tự động và badge `Within target` khi `<= 5.0s` -> bấm `Export CSV`.
