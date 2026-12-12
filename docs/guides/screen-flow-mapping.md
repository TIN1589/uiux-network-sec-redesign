# Screen Flow (Wireflow) & Dev Mapping — Network Event Management (v2.4 / VNPT N4.2)

Tài liệu này định nghĩa bộ **Screen Flow 2 lớp** dùng chung giữa đối tác thẩm định (trên FigJam) và đội ngũ phát triển (đối chiếu trực tiếp với route, HTMX target, JS controller và phân quyền RBAC trong repo).

## 1. Quy ước Trực quan & Baseline Chụp Màn hình

- **Viewport & Theme chuẩn:** `1440×900` Light (`#f3f1ec` Warm Stone) làm luồng chính cho toàn bộ `M01`..`M07`; Dark Mode và Mobile (`390×844`) nằm trong nhánh phụ QA (`evidence/runs/`).
- **Quy ước mũi tên trên FigJam:**
  - **Nét liền xanh lá (Happy Path):** Luồng thao tác thành công của người dùng chuẩn quyền; điểm xuất phát của mũi tên đặt đúng tại nút bấm hoặc vùng kích hoạt trên ảnh chụp.
  - **Nét đứt đỏ / cam (Error / Guard / RBAC):** Luồng sai thông tin, chưa đăng nhập (`303`/`401`), thiếu quyền (`403` / ẩn nút `data-min-role`), hoặc hủy thao tác.
- **Mã truy vết (`NEM-*`):** Gắn xuyên suốt giữa bảng đặc tả, ảnh chụp màn hình và cổng kiểm thử (`NEM-SEC`, `NEM-FUNC`, `NEM-UI`, `NEM-API`).

---

## 2. Bảng Mapping Màn hình cho Dev (`M01`..`M07`)

### Luồng F1 — Auth, Passkey & Session Guard (`NEM-SEC`)

| Mã | Màn hình | Điểm chạm (Trigger) | Route / API / HTMX | Điều kiện rẽ nhánh & Lỗi | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `M01` | Login Page | Mở `/login`, bấm `#signin-btn`, `#passkey-signin-btn`, hoặc `a[href="/auth/forgot"]` | `GET /login`, `POST /login` (`hx-post`), `POST /api/auth/webauthn/authenticate/options` & `/verify` | Nếu đã có cookie phiên hợp lệ -> HTTP `303` về `/`. Lỗi CSRF -> `403`. | Public |
| `M01-Err` | Invalid Login Feedback | Bấm `#signin-btn` với mật khẩu sai | `POST /login` -> HTTP `422` (`hx-target="#auth-feedback"`, `hx-swap="innerHTML"`) | Hiển thị thông báo chung `"Incorrect username or password."` nhằm chống vét cạn tài khoản (non-enumerating). | Public |
| `M01-Guard` | Auth Route Guard | Truy cập trực tiếp `/`, `/alerts`, `/devices`, `/scenarios` khi chưa đăng nhập | `GET /alerts` (middleware kiểm tra cookie `session_id`) -> HTTP `303` | Chuyển hướng về `/login` kèm form sạch, không rò rỉ dữ liệu dashboard. | Public |
| `M02` | Overview Dashboard | Đăng nhập thành công hoặc bấm tab `Overview`, chọn window `1h`/`24h`/`7d` | `GET /`, `GET /views/overview`, `GET /api/overview/stats?window=1h\|24h\|7d` | Hủy instance Chart.js (`chart.destroy()`) trước mỗi lần HTMX swap `#main-content`. | `tier1+` |
| `M02-Passkey` | Passkeys & Trusted Devices Modal | Bấm `#analyst-avatar-btn` -> `#passkey-manager-trigger` | `#passkey-manager-modal`, `POST /api/auth/webauthn/register/options` & `/verify`, `DELETE /api/auth/webauthn/credentials/{id}` | Yêu cầu xác minh lại mật khẩu (step-up) và kiểm tra `RP ID`, `origins`, `user_verification`, `sign_counter`. | `tier1+` |

### Luồng F2 — Alert Triage, Slide-Over Drawer & Containment (`NEM-FUNC`, `NEM-SEC`)

| Mã | Màn hình | Điểm chạm (Trigger) | Route / API / HTMX | Điều kiện rẽ nhánh & Lỗi | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `M03` | Alert Queue | Bấm sidebar `Alerts` hoặc thẻ KPI từ Overview; phím tắt `/`, `j`, `k`, `Enter` | `GET /alerts`, `GET /views/alerts` (`hx-target="#main-content"`, `hx-push-url="true"`) | Tìm kiếm debounce `200ms`; phím tắt bỏ qua khi focus nằm trong input, IME hoặc có `Ctrl`/`Alt`/`Meta`. | `tier1+` |
| `M03-Filter` | HTMX Filtered Queue | Bấm pill `New` (`button.state-pill[hx-get*='state=New']`) hoặc lọc Severity/Asset/MITRE | `GET /api/alerts/filter?state=New` -> swap `#al-table-body` | Không tải lại toàn trang; giữ nguyên header và thanh tìm kiếm. | `tier1+` |
| `M04` | Alert Inspection Drawer | Nhấp hàng `#al-table-body tr.clickable` hoặc nhấn `Enter` khi chọn hàng | `GET /api/alerts/{event_id}/drawer` -> `#alert-drawer-container` | Hiển thị MITRE ATT&CK, Aggregated hits, Raw Syslog (`textContent` + nút Copy), Playbook, Containment `[Simulated]`, Timeline. Nhấn `Escape` hoặc backdrop để đóng. | `tier1+` |
| `M04-Tier1` | RBAC Restricted Drawer | Tài khoản `tier1` mở chi tiết cảnh báo trạng thái `New` | `GET /api/alerts/{event_id}/drawer` + `applyRolePermissions('tier1')` | UI ẩn toàn bộ nút `[data-min-role="tier2"]` (Containment, Mark investigating, Resolve), chỉ giữ `Acknowledge` (`tier1`). Backend trả `403` nếu gọi API `tier2+`. | `tier1` |
| `M04-Contain` | Simulated Containment Executed | Bấm `[Simulated] Push ACL Drop` (hoặc Quarantine Port / BGP RTBH) | `POST /api/alerts/{event_id}/action/{action_name}` (gắn `X-CSRF-Token`) | Trả HTML drawer mới + header `HX-Trigger` hiển thị Toast `[SIMULATED] Executed...` và ghi `AUDIT_LOGS`. Thiếu CSRF hoặc dưới quyền `tier2` -> `403`. | `tier2+` |
| `M04-Resolve` | Alert Resolved with Disposition | Chọn `#dw-disposition-trigger` -> bấm `Resolve` (`.drawer-btn-resolve`) | `POST /api/alerts/{event_id}/resolve` (`disposition`, `notes`) | Chuyển trạng thái sang `Resolved`, hiển thị `.drawer-resolved-banner` kèm `resolvedBy` và timestamp GMT+7. | `tier2+` |

### Luồng F3 — Monitored Devices & MITRE ATT&CK Scenarios Lab (`NEM-FUNC`, `NEM-SEC`)

| Mã | Màn hình | Điểm chạm (Trigger) | Route / API / HTMX | Điều kiện rẽ nhánh & Lỗi | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `M05` | Monitored Devices | Bấm sidebar `Devices`; bấm liên kết sự cố trên thẻ thiết bị | `GET /devices`, `GET /views/devices`, drill-down `hx-get="/views/alerts?asset={name}"` | Phân biệt 7 thiết bị lõi theo trạng thái `Reporting` (xanh) và `Silent` (cảnh báo dừng telemetry quá 15 phút). | `tier1+` |
| `M06` | Attack Scenarios & MITRE Matrix | Bấm sidebar `Attack scenarios`, bấm thẻ kỹ thuật MITRE `T1xxx` | `GET /scenarios`, `GET /views/scenarios`, `GET /api/scenarios/calculate-delta`, `GET /api/export/scenarios.csv` | Matrix 6 tactics x 10 techniques drill-down sang `/alerts?technique=...`. Xuất CSV bọc tiền tố `'` chống Formula Injection (`=`, `+`, `-`, `@`, `|`, `%`). | `admin` / `tier2` |
| `M06-Record` | Scenario Recorded | Điền form `#scenario-test-form` -> bấm `#sc-submit-btn` (`Record test`) | `POST /api/scenarios` -> swap `#scenarios-table-container` | Đánh dấu dòng mới (`highlighted`), tính Delta SLA (`<= 5.0s` -> `Within target`), kích hoạt Toast qua `HX-Trigger`. | `admin` |
| `M06-Tier1` | RBAC Read-Only Scenarios | Tài khoản `tier1` truy cập `/scenarios` | `GET /scenarios` + `applyRolePermissions('tier1')` | UI ẩn form `#sc-form-card[data-min-role="admin"]` và nút `Export CSV[data-min-role="tier2"]`; backend trả `403` cho `POST`/`DELETE /api/scenarios`. | `tier1` |

### Luồng F4 — Operational `/console` (`/api/v1` Bearer In-Memory) (`NEM-API`, `NEM-SEC`)

| Mã | Màn hình | Điểm chạm (Trigger) | Route / API / HTMX | Điều kiện rẽ nhánh & Lỗi | Role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `M07` | Console Sign-In | Mở `/console`, nhập `#v1-login-username`, `#v1-login-password`, bấm `#v1-login-submit` | `GET /console`, `POST /api/v1/auth/login` (`credentials: 'omit'`) | JWT giữ hoàn toàn trong JS RAM closure (`createMemoryAuthStore`), cấm `localStorage`/`sessionStorage`; CSP `connect-src` suy xuất từ `API_BASE_URL`. | Public |
| `M07-401` | Console Unauthorized (401) | Đăng nhập sai thông tin hoặc token hết hạn / bị thu hồi | `POST /api/v1/auth/login` -> `401` hoặc callback `onUnauthorized` | `401` xóa ngay token trong RAM, ẩn `#v1-app-shell` và quay về `#v1-signin-view` kèm `#v1-login-error` / `#v1-login-notice`. | Public |
| `M07-Dash` | Console Authenticated Dashboard | Đăng nhập `/api/v1` thành công | `GET /api/v1/storage/health`, `GET /api/v1/dashboard/summary`, `GET /api/v1/grafana/link` | Render `#v1-app-shell`, cập nhật `#v1-storage-health-pill` và menu điều hướng theo `static/js/v1/rbac.js` (`admin` 9 mục, `analyst` 6 mục, `viewer` 3 mục). | `admin` / `analyst` / `viewer` |
| `M07-403` | Console Forbidden Banner (403) | Bấm mục/thao tác vượt quyền hoặc server trả `403` (ví dụ `GET /api/v1/users`) | Callback `onForbidden` trong `static/js/v1/console-app.js` | Giữ nguyên phiên đang đăng nhập và hiển thị `#v1-global-banner` kèm `X-Request-ID` (khác `401` không đăng xuất). | Restricted |

---

## 3. Sơ đồ Luồng Màn hình (Mermaid Reference cho FigJam)

### F1 — Auth, Passkey & Session Guard

```mermaid
flowchart LR
  M01["M01 Login (/login)"] -->|"#signin-btn (valid)"| M02["M02 Overview (/)"]
  M01 -.->|"#signin-btn (HTTP 422)"| M01Err["M01-Err Invalid Feedback"]
  M01Guard["M01-Guard Unauthenticated (/alerts)"] -.->|"HTTP 303 Redirect"| M01
  M02 -->|"#analyst-avatar-btn -> Passkeys"| M02Passkey["M02-Passkey Manager Modal"]
```

### F2 — Alert Triage, Drawer & Simulated Containment

```mermaid
flowchart LR
  M02["M02 Overview (/)"] -->|"Sidebar / KPI Card"| M03["M03 Alert Queue (/alerts)"]
  M03 -->|"Pill state=New"| M03Filter["M03-Filter Queue (New)"]
  M03Filter -->|"Click row / Enter"| M04["M04 Alert Drawer (Admin/Tier2)"]
  M03Filter -.->|"Click row as tier1"| M04Tier1["M04-Tier1 RBAC Restricted"]
  M04 -->|"Push ACL Drop (CSRF)"| M04Contain["M04-Contain Toast & Audit"]
  M04Contain -->|"Disposition -> Resolve"| M04Resolve["M04-Resolve Resolved Banner"]
```

### F3 — Devices & Attack Scenarios Lab

```mermaid
flowchart LR
  M02["M02 Overview (/)"] -->|"Sidebar Devices"| M05["M05 Devices (/devices)"]
  M05 -->|"Click device alerts"| M03["M03 Alert Queue (/alerts)"]
  M02 -->|"Sidebar Scenarios"| M06["M06 Scenarios & MITRE (/scenarios)"]
  M06 -->|"#sc-submit-btn (admin)"| M06Record["M06-Record Table Updated"]
  M06 -.->|"Visit as tier1"| M06Tier1["M06-Tier1 Form & Export Hidden"]
```

### F4 — Operational `/console` (`/api/v1`)

```mermaid
flowchart LR
  M07["M07 Console Sign-In (/console)"] -->|"POST /api/v1/auth/login (200)"| M07Dash["M07-Dash Admin Shell"]
  M07 -.->|"Invalid / Expired (401)"| M07401["M07-401 Error / Reset RAM Token"]
  M07Dash -.->|"Restricted endpoint (403)"| M07403["M07-403 Global Banner (Keep Session)"]
```

---

## 4. Tái tạo Bộ ảnh Chụp Đồng nhất

Chạy script tự động trên server FastAPI cô lập (`ENV=test`, `DEMO_MODE=true`, DB tạm tự dọn sau khi chạy):

```powershell
.\.venv\Scripts\python.exe scripts/capture_screenflow.py
```

Kết quả được lưu ngoài Git tại `evidence/runs/<YYYYMMDD-HHmmss>_screenflow/` gồm:
- `screenshots/`: đủ 19 ảnh `1440×900` Light đặt tên theo đúng mã (`M01_login.png` .. `M07-403_console-forbidden.png`).
- `MANIFEST.md` & `manifest.json`: bảng đối soát từng ảnh, commit SHA `HEAD`, nhánh và trạng thái kiểm tra console/HTTP error.
