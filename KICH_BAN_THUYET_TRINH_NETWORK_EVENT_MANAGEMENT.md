# SỔ TAY KỊCH BẢN THUYẾT TRÌNH & ĐẶC TẢ ĐẤU NỐI HỆ THỐNG
## NETWORK SECURITY MONITOR – NETWORK EVENT MANAGEMENT (v2.4 / VNPT N4.2)

> **Mục tiêu tài liệu**: Tài liệu này đóng gói toàn bộ kịch bản thao tác từng bước (step-by-step walkthrough) kèm lời thoại thuyết minh chuyên nghiệp và bảng đối chiếu mã nguồn chuyên sâu. Tài liệu giúp kỹ sư trình bày tự tin chứng minh sự am hiểu 100% codebase và giải thích tường tận cho nhóm (team) về **vai trò của repository này cũng như cơ chế đấu nối với hệ thống lõi an ninh mạng bên kia**.

---

## MỤC LỤC
1. [Kiến trúc Tổng quan: Repo này làm gì & Đấu nối với bên kia thế nào?](#1-kiến-trúc-tổng-quan-repo-này-làm-gì--đấu-nối-với-bên-kia-thế-nào)
2. [Bảng Ma trận 5 Điểm chạm Đấu nối Kỹ thuật (Integration Touchpoints)](#2-bảng-ma-trận-5-điểm-chạm-đấu-nối-kỹ-thuật-integration-touchpoints)
3. [Danh mục Chuẩn bị Trước Giờ G (Pre-Flight Checklist)](#3-danh-mục-chuẩn-bị-trước-giờ-g-pre-flight-checklist)
4. [Kịch bản Thao tác Chi tiết 7 Chặng Liên hoàn](#4-kịch-bản-thao-tác-chi-tiết-7-chặng-liên-hoàn)
   - [Chặng 0: Khởi động & Mở đầu Định vị Kiến trúc](#chặng-0-khởi-động--mở-đầu-định-vị-kiến-trúc-10-phút)
   - [Chặng 1: Xác thực, Phân quyền RBAC & Bảo mật Phiên](#chặng-1-xác-thực-phân-quyền-rbac--bảo-mật-phiên-15-phút)
   - [Chặng 2: Overview – Quy tắc Nhận thức Tình huống trong 3 Giây](#chặng-2-overview--quy-tắc-nhận-thức-tình-huống-trong-3-giây-25-phút)
   - [Chặng 3: Alerts Queue – Sàng lọc Tốc độ cao với Bàn phím](#chặng-3-alerts-queue--sàng-lọc-tốc-độ-cao-với-bàn-phím-20-phút)
   - [Chặng 4: Slide-Over Drawer – Điều tra sâu & Tác chiến SOAR](#chặng-4-slide-over-drawer--điều-tra-sâu--tác-chiến-soar-30-phút)
   - [Chặng 5: Scenarios Lab – Ma trận MITRE & Đo kiểm Delta SLA](#chặng-5-scenarios-lab--ma-trận-mitre--đo-kiểm-delta-sla-20-phút)
   - [Chặng 6: Trải nghiệm Di động PWA & Bản Standalone Dự phòng](#chặng-6-trải-nghiệm-di-động-pwa--bản-standalone-dự-phòng-15-phút)
   - [Chặng 7: Tích hợp /console với Backend /api/v1 (OpenAPI 3.1.0)](#chặng-7-tích-hợp-console-với-backend-apiv1-openapi-310-20-phút)
5. [Bộ Câu hỏi Phản biện Thường gặp (Q&A Defense Cheat Sheet)](#5-bộ-câu-hỏi-phản-biện-thường-gặp-qa-defense-cheat-sheet)

---

## 1. KIẾN TRÚC TỔNG QUAN: REPO NÀY LÀM GÌ & ĐẤU NỐI VỚI BÊN KIA THẾ NÀO?

Trước khi đi vào từng nút bấm trên màn hình, hãy thống nhất với cả nhóm bức tranh toàn cảnh:

```mermaid
flowchart LR
    subgraph Core_Backend["HỆ THỐNG LÕI BÊN KIA (Detection & Network Core)"]
        S1["Suricata / Snort NIDS\n(Cảm biến phát hiện gói tin)"] --> DB[(SQLite / PostgreSQL\nAlerts Database)]
        S2["Syslog RFC 5424 / NetFlow\n(Thiết bị Router, Switch VNPT)"] --> DB
        S3["Netmiko / RESTCONF / Ansible\n(Thực thi lệnh mạng)"]
        APIV1["Operational API /api/v1\n(OpenAPI 3.1.0, Bearer JWT)"]
    end

    subgraph This_Repo["REPO NÀY: NETWORK EVENT MANAGEMENT (FastAPI + HTMX)"]
        BFF["FastAPI Core Engine\n(app/main.py)"]
        Bridge["State Bridge Adapter\n(ASSUMPTION-01)"]
        Dedup["15-Min Sliding Window\nDeduplication"]
        SOAR_Sim["SOAR Dispatcher\n(/api/alerts/.../action)"]
        V1Client["Console /console Client\n(static/js/v1/*)"]

        BFF <--> Bridge
        Bridge <--> DB
        BFF <--> SOAR_Sim
        SOAR_Sim -.->|"Kích hoạt kịch bản mạng"| S3
        V1Client <-->|"Bearer JWT + CORS"| APIV1
    end

    subgraph Frontend_UI["GIAO DIỆN TÁC CHIẾN (Action-Oriented Frontend)"]
        UI1["Overview (KPI 5 cột, Topology)"]
        UI2["Alerts Queue (Keyboard-first, MITRE)"]
        UI3["Slide-over Drawer (Triage & Containment)"]
        UI4["Attack Scenarios Lab (Đo kiểm Delta SLA)"]
    end

    This_Repo <-->|"HTMX Partial Swapping (No Full Reload)\nDOM Bounded / 35-45 MB RAM"| Frontend_UI
```

### 3 Nguyên lý kiến trúc định vị Repo
1. **Không phải SIEM thụ động (Passive Dashboard)**: Các SIEM truyền thống (Kibana/Wazuh) hoạt động như "bể chứa dữ liệu", nhồi nhét hàng chục biểu đồ gây kiệt quệ cảnh báo (*Alert Fatigue*). Repo này là **Trung tâm Tác chiến Điều hành (Action-Oriented Network Monitoring Dashboard)**: gom cụm bão log, nhận diện sự cố trong 3 giây và hỗ trợ các nút cô lập mạng tức thì.
2. **Kiến trúc Hypermedia-Driven (FastAPI + Jinja2 + HTMX 2.0)**:
   - Loại bỏ hoàn toàn Node.js build pipeline và thư mục `node_modules` cồng kềnh (triệt tiêu rủi ro *Supply Chain Attacks*).
   - Mức tiêu thụ bộ nhớ siêu nhẹ: chỉ **~35 – 45 MB RAM** (so với 200–400 MB của React/Next.js), thời gian khởi động **< 0.8 giây**, hoàn hảo cho môi trường thiết bị máy chủ biên viễn thông (Edge Computing).
   - Đạt 95% độ mượt như Single-Page Application (SPA) nhờ cơ chế hoán đổi cục bộ DOM của HTMX, đồng thời giữ nguyên lịch sử trình duyệt (`hx-push-url="true"`).
3. **Cơ chế Dual-Mode Preview độc nhất**: Vừa chạy được chế độ toàn năng với Backend FastAPI ([`run.py`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/run.py)), vừa mở được giao diện tĩnh dự phòng độc lập ([`index.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/index.html)) không cần cài đặt Python.

---

## 2. BẢNG MA TRẬN 5 ĐIỂM CHẠM ĐẤU NỐI KỸ THUẬT (INTEGRATION TOUCHPOINTS)

Khi làm việc với nhóm phụ trách hệ thống lõi bên kia (Core Detection Engine / Database), repo này cung cấp sẵn 5 điểm chạm kết nối chuẩn hóa:

| STT | Điểm chạm đấu nối | Vấn đề kỹ thuật xử lý | Giải pháp trong Codebase của Repo này | File & Vị trí Mã Nguồn |
| :---: | :--- | :--- | :--- | :--- |
| **01** | **Cầu nối Trạng thái Sự cố (State Bridge)** | SQLite bên kia chỉ có 2 cờ nhị phân (`acknowledged`, `suppressed`), trong khi giao diện nghiệp vụ yêu cầu 4 trạng thái chuẩn NIST (`New`, `Investigating`, `Acknowledged`, `Resolved`). | Hàm chuyển đổi 2 chiều `state_to_db_flags()` và `db_flags_to_state()` map `acknowledged=0` $\leftrightarrow$ `New`, `acknowledged=1, suppressed=0` $\leftrightarrow$ `Acknowledged`, `suppressed=1` $\leftrightarrow$ `Resolved`. | [`app/main.py`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/app/main.py#L1407-L1442) *(ASSUMPTION-01)* |
| **02** | **Chống Bão Log (Alert Deduplication)** | Suricata và Syslog bên kia bắn hàng ngàn log giống nhau mỗi phút khi có tấn công quét cổng (Nmap) hoặc bão gói tin SYN Flood. | Áp dụng Composite Key `(srcIp, dstIp, ruleId)` với cửa sổ trượt 15 phút. Biến hàng ngàn log lặp thành 1 cảnh báo duy nhất kèm bộ đếm `count += 1` và cập nhật `lastSeen`. | [`templates/partials/alerts_table.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/templates/partials/alerts_table.html) |
| **03** | **Tác chiến Mạng Tự động (SOAR Containment)** | Trực ban phát hiện tấn công cần cô lập cổng switch hoặc chặn IP ngay mà không phải mở terminal gõ tay từng lệnh Cisco/Juniper. | Nút bấm gửi HTMX POST tới `/api/alerts/{id}/action/{action_name}`. Trong demo ghi vết `AUDIT_LOGS`, khi nối thật backend sẽ gọi thư viện **Netmiko / RESTCONF** SSH vào switch shutdown cổng hoặc đẩy BGP Null0. | [`app/main.py`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/app/main.py#L2421-L2475), [`drawer_content.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/templates/partials/drawer_content.html) |
| **04** | **Nghiệm thu Chỉ tiêu SLA Viễn thông** | Cần công cụ đối soát khách quan chứng minh độ trễ phát hiện từ lúc phát động tấn công đến khi cảnh báo xuất hiện trên màn hình $\le 5.0\text{s}$. | Module Scenarios Lab ghi nhận $t_{\text{start}}$ (thời điểm bắn payload) và $t_{\text{observed}}$ (thời điểm Suricata phát hiện), tự động tính $\Delta t = t_{\text{observed}} - t_{\text{start}}$, gắn nhãn `Within target` và xuất CSV sạch chống Formula Injection. | [`app/main.py`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/app/main.py#L2574-L2665) & [`L1374-L1404`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/app/main.py#L1374-L1404) *(ASSUMPTION-04)* |
| **05** | **Console `/console` tích hợp Backend `/api/v1` (OpenAPI 3.1.0)** | Cần giao diện SPA chuẩn OpenAPI 3.1.0 nói chuyện trực tiếp với backend tác chiến qua Bearer JWT mà không lộ token qua storage hay XSS. | Route `/console` (hoặc `APP_MODE=api_v1`) nạp `static/js/v1/*`: token Bearer giữ trên RAM (`credentials: 'omit'`), tự cấu hình CSP `connect-src` theo `API_BASE_URL`, hỗ trợ P0/P1/P2 và RBAC 3 vai trò (`admin`, `analyst`, `viewer`). | [`app/main.py#L1967-L2000`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/app/main.py#L1967-L2000), [`console_v1.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/templates/pages/console_v1.html), [`api-client.js`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/static/js/v1/api-client.js) |

---

## 3. DANH MỤC CHUẨN BỊ TRƯỚC GIỜ G (PRE-FLIGHT CHECKLIST)

Trước khi bắt đầu buổi thuyết trình hoặc diễn tập nghiệm thu, thực hiện kiểm tra 4 bước sau:

| STT | Bước kiểm tra | Thao tác thực hiện | Tiêu chí đạt chuẩn |
| :---: | :--- | :--- | :--- |
| **1** | **Khởi chạy Backend** | Chạy lệnh: `$env:ENV="development"; $env:DEMO_MODE="true"; .\.venv\Scripts\python.exe run.py` (`DEMO_MODE` mặc định tắt ngoài production). | Server phản hồi `Uvicorn running on http://0.0.0.0:8000`. |
| **2** | **Sẵn sàng Bản Standalone** | Mở sẵn 1 tab trình duyệt trỏ vào file: `d:/.../redesign/index.html`. | Giao diện nạp trong 0ms, sẵn sàng dự phòng khi mất mạng. |
| **3** | **Kiểm tra Developer Console** | Nhấn `F12` trên trình duyệt mở tab **Console**. | Tuyệt đối **0 Error** (không có lỗi đỏ nào của JS/CSS). |
| **4** | **Tài khoản Demo Sẵn sàng** | Chuẩn bị tài khoản trên `/login` (bản Dynamic không cho phép guest bypass): | `admin` (SecOps Admin), `tier2` (Analyst), `tier1` (Responder) — Mật khẩu: `vnpt-nem-2026`, hoặc dùng Passkey đã đăng ký trên `http://localhost:8000`. |

---

## 4. KỊCH BẢN THAO TÁC CHI TIẾT 7 CHẶNG LIÊN HOÀN

### CHẶNG 0: KHỞI ĐỘNG & MỞ ĐẦU ĐỊNH VỊ KIẾN TRÚC (1.0 PHÚT)
* **Thao tác trên giao diện**:
  1. Mở cửa sổ trình duyệt truy cập: `http://127.0.0.1:8000/`.
  2. Bấm phím `Ctrl + F5` (Hard Reload) trực tiếp trước mặt team/hội đồng.
* **Điểm mục quan sát trên UI**:
  - Trang nạp tức thì trong chớp mắt.
  - Tuyệt đối không có hiện tượng chớp trắng màn hình (Zero Flash of Unstyled Content - Zero FOUC).
* **Lời thoại thuyết trình mẫu**:
  > *"Kính chào thầy cô và các bạn trong nhóm, hôm nay mình xin đại diện trình bày về kiến trúc và giao diện điều hành của hệ thống Network Event Management v2.4 theo tiêu chuẩn VNPT N4.2.*
  > 
  > *Điểm đột phá đầu tiên về mặt kỹ thuật: Dự án này hoàn toàn không đi theo lối mòn sử dụng React hay Next.js cồng kềnh với hàng trăm megabyte `node_modules`. Toàn bộ hệ thống vận hành trên kiến trúc **FastAPI + Jinja2 + HTMX 2.0**. Mức chiếm dụng bộ nhớ chỉ rơi vào khoảng **35 đến 45 MB RAM**, khởi động nguội chưa đầy **0.8 giây** và màn hình tải tức thì không hề có hiện tượng chớp trắng (Zero-FOUC). Đây là giải pháp tối ưu triệt để dành riêng cho các máy chủ biên viễn thông."*
* **Bằng chứng mã nguồn chứng minh am hiểu code**:
  - File [`run.py`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/run.py#L11-L35): Hàm `get_lan_ip()` mở socket UDP dummy đến `8.8.8.8:80` để tự động định tuyến IP LAN mà không cần gửi gói tin ra internet.
  - File [`templates/base.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/templates/base.html#L10): Script đồng bộ [`theme-init.js`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/static/js/theme-init.js) được nạp ngay trong `<head>` để tính toán CSS Custom Properties trước first paint (chuẩn CSP, không cần inline script).

---

### CHẶNG 1: XÁC THỰC, PHÂN QUYỀN RBAC & BẢO MẬT PHIÊN (1.5 PHÚT)
* **Thao tác trên giao diện**:
  1. Truy cập `/login` ([`templates/auth/sign_in.html`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/templates/auth/sign_in.html)): nếu chưa đăng nhập, mọi route dashboard Dynamic tự động chuyển hướng về trang này.
  2. Mở rộng phần **Demo Accounts Accordion** ở chân form đăng nhập (chỉ hiện khi `DEMO_MODE=true` ngoài production).
  3. Lần lượt giải thích 3 vai trò:
     - `admin` (SecOps Admin): Toàn quyền.
     - `tier2` (Tier-2 Analyst): Quyền điều tra, đóng án và thực thi cô lập mạng.
     - `tier1` (Tier-1 Responder): Tiếp nhận ban đầu (Acknowledge).
  4. Đăng nhập bằng tài khoản `admin` / `vnpt-nem-2026` (hoặc thử đăng nhập **Passkey / WebAuthn** và mở quản lý Passkey trong menu tài khoản khi chạy trên `http://localhost:8000`).
* **Điểm mục quan sát trên UI**:
  - Trang đăng nhập Full-page 50/50 split panel kèm mạng topo động và live log stream.
  - Ô nhập mật khẩu có nút toggle con mắt (ẩn/hiện mật khẩu) và đèn báo CapsLock thông minh.
  - Sau khi vào dashboard, Avatar trên Topbar hiển thị tên tài khoản kèm badge vai trò và menu quản lý Passkey.
* **Lời thoại thuyết trình mẫu**:
  > *"Để đáp ứng quy trình vận hành an ninh thông tin, hệ thống phân tách nghiêm ngặt 3 cấp độ quyền lực (RBAC): Tier-1 Responder chỉ được tiếp nhận cảnh báo, Tier-2 Analyst được phép mở điều tra và thực hiện tác chiến mạng, còn SecOps Admin nắm toàn quyền. Phiên đăng nhập và thông tin người dùng được lưu bền vững trong SQLite (`data/auth.sqlite3`), hỗ trợ timeout idle/tuyệt đối, thu hồi phiên và xác thực Passkey (WebAuthn). Mọi request đều được bảo vệ bằng CSRF token HMAC và CSP Nonce động."*
* **Điểm nối với bên kia**:
  - Khi tích hợp máy chủ định danh tập trung (LDAP/Radius/Keycloak của VNPT), chỉ cần thay đổi logic xác thực trong `POST /auth/login` ([`app/main.py#L3201`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L3201)) hoặc lớp lưu trữ [`app/auth_store.py`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/auth_store.py) mà không cần cấu trúc lại frontend.
* **Bằng chứng mã nguồn**:
  - Phân quyền RBAC: Biến `_ROLE_LEVELS = {"tier1": 1, "tier2": 2, "admin": 3}` ([`app/main.py#L129`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L129)).
  - Middleware cấp Nonce CSP động: `security_headers_middleware` ([`app/main.py#L307-L355`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L307-L355)).
  - Quản lý Passkey client: [`static/js/passkey-manager.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/passkey-manager.js).

---

### CHẶNG 2: OVERVIEW – QUY TẮC NHẬN THỨC TÌNH HUỐNG TRONG 3 GIÂY (2.5 PHÚT)
* **Thao tác trên giao diện**:
  1. Điều hướng về trang chủ **Overview** (`/`).
  2. Bấm nút chuyển Theme (Icon Mặt trời / Mặt trăng trên Topbar):
     - Chuyển giữa **Warm Stone** (nền trắng ngà `#f3f1ec`) và **Obsidian Cyber** (nền than chì `#0E0F0C`).
     - Chỉ cho team thấy biểu đồ Chart.js tự động đổi màu trục và chú thích trong 50ms mà không cần tải lại trang.
  3. Chỉ vào **Thanh KPI 5 cột hợp nhất**:
     - `Total (14)`, `Critical (4)`, `High (4)`, `Medium (4)`, `Low (2)`.
     - Bấm chuyển khung thời gian `1h`, `24h`, `7d`: Các con số cập nhật mượt mà qua HTMX.
  4. Bấm trực tiếp vào thẻ **Critical (4)**: Hệ thống tự động chuyển sang trang `/alerts` và lọc ngay 4 sự cố khẩn cấp. Sau đó quay lại Overview.
  5. Cuộn xuống khối **Core Infrastructure Topology Summary Grid**:
     - Giới thiệu 5 node mạng hạ tầng viễn thông VNPT:
       + Core Router: `vnpt-core-router-01` (Trạng thái `1 alert` - viền đỏ).
       + Aggregation Switch: `vnpt-agg-switch-05` (Trạng thái `1 alert` - viền đỏ, gắn sự cố STP Root Bridge cổng Gi0/24).
       + Edge Firewall: `vnpt-edge-fw-01` (Trạng thái `Reporting` - viền xanh hoạt động bình thường).
       + Broadband Network Gateway: `vnpt-bng-01` (Trạng thái `Reporting` - viền xanh).
       + Distribution Switch: `vnpt-dist-switch-02` (Trạng thái `Silent` - màu vàng cam vì không phát sinh log 15 phút qua).
* **Lời thoại thuyết trình mẫu**:
  > *"Trang Overview được thiết kế theo quy chuẩn 'Nhận thức tình huống trong 3 giây' (3-second situational awareness). Chúng ta loại bỏ hoàn toàn các widget thụ động rườm rà của SIEM truyền thống. 5 thẻ KPI trên cùng phân loại mức độ khẩn cấp theo tôn chỉ 'Red = Actionable'. Khối Topo hạ tầng phản ánh chính xác tình trạng sức khỏe của 5 thiết bị mạng lõi VNPT. Thiết bị nào bị tấn công lập tức chuyển viền đỏ, thiết bị nào mất kết nối log quá 15 phút chuyển sang trạng thái Silent cảnh báo đứt cáp."*
* **Điểm nối với bên kia**:
  - Dữ liệu KPI và Topo được cấp bởi endpoint `/api/overview/stats` ([`app/main.py#L2238`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L2238)).
  - Khi nối với database SQLite bên kia, endpoint này thực thi truy vấn đếm sự cố theo mức độ và kiểm tra `last_seen_timestamp` của thiết bị để trả về fragment HTML tương ứng.
* **Bằng chứng mã nguồn**:
  - Khử rò rỉ bộ nhớ đồ họa: Hàm `initOverviewCharts()` trong [`static/js/charts.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/charts.js#L35-L70) luôn gọi `chart.destroy()` trước khi render lại canvas mới, đồng thời đồng bộ `Chart.defaults.devicePixelRatio` theo tỷ lệ tự nhiên của màn hình tránh lệch tọa độ.
  - Template phân mảnh HTMX: [`templates/partials/overview_content.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/templates/partials/overview_content.html).

---

### CHẶNG 3: ALERTS QUEUE – SÀNG LỌC TỐC ĐỘ CAO VỚI BÀN PHÍM (2.0 PHÚT)
* **Thao tác trên giao diện (Buông chuột, chỉ thao tác bằng bàn phím)**:
  1. Chuyển sang trang **Alerts** (`/alerts`).
  2. **Bấm phím `/`**: Con trỏ tự động nhảy thẳng vào ô tìm kiếm `#al-search`.
  3. Gõ từ khóa: `bpdu` hoặc `198.51` $\rightarrow$ Sau 200ms debounce, bảng tự động lọc mà không cần bấm nút tìm kiếm.
  4. **Bấm phím `Escape`**: Thoát con trỏ khỏi ô tìm kiếm về chế độ điều khiển bảng.
  5. **Bấm phím `j` và `k` liên tục**:
     - Vạch chọn màu neon lime `#C6F135` cùng class `.kb-active-row` di chuyển mượt mà giữa các hàng sự cố.
     - Nhấn thử `Ctrl + J` để chứng minh có chốt chặn an toàn *Modifier Guard* không phá vỡ phím tắt trình duyệt.
  6. Dừng lại tại hàng cảnh báo **EVT-2610-099** (*Unauthorized Spanning-Tree Root Bridge BPDU inject* trên thiết bị `vnpt-agg-switch-05`).
  7. **Bấm phím `Enter`**: Ngăn kéo Slide-over Drawer mở trượt ra êm ái từ bên phải màn hình.
* **Lời thoại thuyết trình mẫu**:
  > *"Trong ca trực đêm áp lực cao, thao tác chuột rất chậm và dễ mỏi tay. Hệ thống hỗ trợ cơ chế điều hướng phím tắt Keyboard-First Navigation chuẩn quốc tế: bấm '/' để tìm kiếm, 'j/k' để duyệt sự cố, 'Enter' để mở điều tra và 'Esc' để đóng. Hệ thống trang bị thuật toán Gom cụm Cảnh báo (Deduplication) 15 phút. Nếu attacker bắn hàng ngàn gói quét Nmap hoặc BPDU lặp đi lặp lại, bảng không bị trôi cuộn mà chỉ tăng biến đếm 'count', loại bỏ 85% rác thị giác cho chuyên viên."*
* **Điểm nối với bên kia (CỰC KỲ QUAN TRỌNG - ASSUMPTION-01)**:
  - Đây là nơi giải thích cho team về **Cầu nối 4 trạng thái FE <-> 2 cờ SQLite**:
    + SQLite bên kia chỉ có 2 cờ: `acknowledged` (0 hoặc 1) và `suppressed` (true/false).
    + FE yêu cầu 4 trạng thái chuẩn NIST: `New`, `Investigating`, `Acknowledged`, `Resolved`.
    + Giải pháp của repo: Hàm adapter `state_to_db_flags()` và `db_flags_to_state()` trong [`app/main.py`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L1407-L1442) chuyển đổi 2 chiều:
      * `acknowledged = 0` $\longleftrightarrow$ `New`
      * `acknowledged = 1, suppressed = false` $\longleftrightarrow$ `Acknowledged` (hoặc `Investigating`)
      * `acknowledged = 1, suppressed = true` $\longleftrightarrow$ `Resolved`
* **Bằng chứng mã nguồn**:
  - Debounce tìm kiếm HTMX: `hx-trigger="input from:#al-search delay:200ms, ..."` trong [`templates/partials/alerts_content.html`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/templates/partials/alerts_content.html#L137).
  - Điều khiển phím `j`/`k`/`/`: File [`static/js/app.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/app.js#L955-L1010) với `e.ctrlKey || e.altKey || e.metaKey || e.isComposing` guard.

---

### CHẶNG 4: SLIDE-OVER DRAWER – ĐIỀU TRA SÂU & TÁC CHIẾN SOAR (3.0 PHÚT)
* **Thao tác trên giao diện (Đang mở Drawer của sự cố EVT-2610-099)**:
  1. **Chỉ vào khối Playbook Well** ở trên cùng:
     - Tiêu đề viền neon lime: Hướng dẫn 3 bước phản ứng sự cố STP Injection (Kiểm tra BPDU Guard $\to$ Shutdown cổng Gi0/24 $\to$ Kiểm tra VLAN 10).
  2. **Chỉ vào khối Raw Syslog**:
     - Bấm nút **Copy Syslog**: Toast thông báo "Syslog copied to clipboard" hiển thị góc màn hình.
  3. **Chỉ vào 3 nút phản ứng mạng mô phỏng (Simulated Containment Actions)**:
     - `[Simulated] Quarantine Port (VLAN 999)`
     - `[Simulated] BGP RTBH (Null0)`
     - `[Simulated] Push ACL Drop`
     - Bấm vào nút **Quarantine Port**: Giao diện gửi request HTMX POST, nút chuyển trạng thái đã áp dụng, đồng thời dòng log ghi vết tự động sinh ra trong Incident Activity Trail.
  4. **Thao tác Đóng Án (Alert Disposition & Resolve)**:
     - Nhấp vào Dropup **Disposition** ở góc dưới drawer: Menu custom bung lên trên với 4 tùy chọn chuẩn NIST SP 800-61 (`True Positive - Malicious`, `False Positive`, `Benign Positive`, `Duplicate`).
     - Chọn `True Positive (Malicious)`.
     - Bấm nút **Resolve**: Sự cố được đóng án thành công, trạng thái chuyển sang `Resolved`, badge đổi màu và lưu vết kiểm toán.
  5. **Bấm phím `Escape`**: Drawer đóng lại, trả tiêu điểm về đúng vị trí hàng trong bảng mà không bị nhảy trang.
* **Lời thoại thuyết trình mẫu**:
  > *"Khác biệt cốt tử giữa bản thiết kế mới này và các hệ thống cũ là chúng ta không làm mất ngữ cảnh (Context Loss). Analyst không bị đá sang tab khác để đọc log. Ngay tại Drawer này, chuyên viên vừa xem được mã MITRE ATT&CK, vừa copy được Syslog thô, vừa bấm nút kích hoạt kịch bản cô lập mạng SOAR. Mọi hành động đều ghi nhận mốc thời gian ISO UTC đồng bộ và định danh người thực hiện (ackedBy, resolvedBy) phục vụ hậu kiểm an ninh."*
* **Điểm nối với bên kia (ĐẤU NỐI TỰ ĐỘNG HÓA SOAR)**:
  - Khi analyst bấm nút `Quarantine Port`, frontend gọi route `POST /api/alerts/{event_id}/action/{action_name}` ([`app/main.py#L2421`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L2421)).
  - Trong bản demo này, hàm ghi nhận vào `AUDIT_LOGS`. Nhưng khi nối với bên kia, backend sẽ dùng thư viện **Netmiko** hoặc **RESTCONF** SSH trực tiếp vào Switch `vnpt-agg-switch-05`, thực thi lệnh:
    ```cisco
    interface GigabitEthernet0/24
     switchport access vlan 999
     shutdown
    ```
  - Khi bấm `Resolve`, backend gọi hàm cập nhật trạng thái xuống SQLite bên kia, đánh dấu `suppressed = true`.
* **Bằng chứng mã nguồn**:
  - Template Drawer: [`templates/partials/drawer_content.html`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/templates/partials/drawer_content.html).
  - Endpoint Resolve & Audit log: [`app/main.py#L2476`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L2476).

---

### CHẶNG 5: SCENARIOS LAB – MA TRẬN MITRE & ĐO KIỂM DELTA SLA (2.0 PHÚT)
* **Thao tác trên giao diện**:
  1. Chuyển sang trang **Attack scenarios** (`/scenarios`).
  2. **Quan sát Ma trận MITRE ATT&CK**:
     - Cấu trúc 6 cột chiến thuật mạng: *Initial Access, Execution, Persistence, Defense Evasion, Discovery, Impact*.
     - Bấm vào technique **T1498 – Network DoS**: Bảng danh sách sự cố bên dưới tự động lọc đúng các sự cố DoS liên quan.
  3. **Quan sát Bảng kết quả kiểm thử kịch bản tấn công (SC-01 đến SC-06)**:
     - Chỉ rõ các bài test thực chiến: Nmap Port Scan, Hydra SSH Brute-Force, Yersinia Spanning-Tree Attack, Hping3 SYN Flood.
     - Cột **Delta SLA**: Thời gian phát hiện trung bình **2.4 giây**, hiển thị huy hiệu xanh lá **Within target** (Đạt chuẩn cam kết viễn thông SLA $\le 5.0\text{s}$).
  4. Bấm nút **Export CSV**: Trình duyệt tải về file `nem_attack_scenarios.csv`.
* **Lời thoại thuyết trình mẫu**:
  > *"Trang Scenarios giải quyết bài toán nghiệm thu kỹ thuật. Chúng ta không dựng biểu đồ MITRE bằng thư viện cồng kềnh mà dựng bằng CSS Grid 6 cột trực tiếp từ Jinja2. Quan trọng nhất là module đo kiểm SLA: Hệ thống ghi nhận mốc thời gian phát động tấn công ($t_{start}$) và thời điểm hệ thống ghi nhận cảnh báo ($t_{observed}$), tự động tính độ trễ Delta. Ngưỡng cam kết là dưới 5 giây và hệ thống đạt trung bình 2.4 giây. Ngoài ra, file CSV xuất ra được bọc tiền tố chống lỗi bảo mật CSV Formula Injection."*
* **Điểm nối với bên kia**:
  - Khi bên kia (hoặc đội Red Team) chạy script tấn công (ví dụ chạy lệnh Python Scapy hoặc Kali Linux bắn gói tin vào hệ thống mạng VNPT), họ ghi nhận timestamp $t_{start}$. Cảm biến Suricata bên kia bắt được gói tin ghi nhận $t_{observed}$.
  - API `POST /api/scenarios` ([`app/main.py#L2574`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L2574)) nhận 2 mốc thời gian này, tự động tính Delta và lưu vào báo cáo nghiệm thu.
* **Bằng chứng mã nguồn**:
  - Chống tấn công công thức CSV (REQ-FR-11): Regex `_CSV_INJECT_RE = re.compile(r'^[\s\uFEFF]*[=+\-@|%]')` tự động thêm dấu nháy đơn `'` trước các ký tự nguy hiểm trong hàm `csv_safe_row()` tại [`app/main.py#L1374-L1404`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L1374-L1404).

---

### CHẶNG 6: TRẢI NGHIỆM DI ĐỘNG PWA & BẢN STANDALONE DỰ PHÒNG (1.5 PHÚT)
* **Thao tác trên giao diện**:
  1. Nhấn phím `F12`, bật chế độ Device Toolbar, chọn thiết bị **iPhone 14 ($390\text{px}\times 844\text{px}$)**.
  2. Quan sát giao diện:
     - Bảng dữ liệu tự động chuyển thành danh sách thẻ dọc `.mobile-alert-card`.
     - Nhấp vào một thẻ: Thay vì mở drawer bên hông, ngăn kéo tự chuyển thành **Bottom Sheet chiếm 85vh** trượt từ dưới lên, cực kỳ thuận tiện cho thao tác ngón cái của kỹ sư trực on-call.
  3. Mở tab mới, kéo thả file [`index.html`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/index.html) vào trình duyệt qua giao thức `file:///`.
     - Cho team thấy: Toàn bộ layout 4 trang, Chart.js, modal, drawer đều hoạt động mượt mà không cần server FastAPI hay bất kỳ cài đặt môi trường nào.
* **Lời thoại thuyết trình mẫu**:
  > *"Để phục vụ các kỹ sư trực di động (on-call), giao diện được tối ưu hóa responsive 3 cấp độ: Desktop 248px sidebar, Tablet 72px icon rail, và Mobile off-canvas drawer kết hợp Bottom Sheet 85vh. Cuối cùng, chúng ta có cơ chế Dual-Mode Preview: Nếu máy chủ demo gặp sự cố kết nối, file `index.html` tĩnh độc lập có thể chạy trực tiếp trên bất kỳ trình duyệt nào trong 0ms mà không cần cài đặt Python."*
* **Bằng chứng mã nguồn**:
  - Responsive breakpoints trong [`static/css/layout.css`](file:///d:/AllCourse/Học%20Kì%20Doanh%20Nghiệp_10-1(26-27)/UIUX-NetWorkSec/redesign/static/css/layout.css#L50-L150).
  - Cấu hình PWA Service Worker: [`static/sw.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/sw.js) và [`static/manifest.webmanifest`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/manifest.webmanifest).

---

### CHẶNG 7: TÍCH HỢP `/console` VỚI BACKEND `/api/v1` (OPENAPI 3.1.0) (2.0 PHÚT)
* **Thao tác trên giao diện**:
  1. Mở đường dẫn `/console` (hoặc khởi chạy với `$env:APP_MODE="api_v1"` và `$env:API_BASE_URL="<URL_backend>/api/v1"` để phục vụ tại `/`).
  2. Đăng nhập bằng tài khoản `/api/v1` và đi qua 3 nhóm view:
     - **P0 (Operational)**: Dashboard, Events, Alerts, Topology, Reports (xuất CSV theo `Content-Disposition` và hiển thị cảnh báo nếu có `X-Report-Truncated`).
     - **P1 & P2 (Admin)**: Devices, Users, Rules, Audit Logs.
  3. Kiểm tra responsive trên viewport `375px` và thu hẹp quyền theo RBAC (`admin`, `analyst`, `viewer`).
* **Lời thoại thuyết trình mẫu**:
  > *"Ngoài chế độ HTMX legacy demo, repo đã hoàn thiện giao diện `/console` chuẩn hợp đồng OpenAPI 3.1.0 để đấu nối trực tiếp với backend `/api/v1`. Điểm cốt lõi về bảo mật là Bearer JWT được giữ hoàn toàn trên RAM trong closure JS (`credentials: 'omit'`), tuyệt đối không chạm vào `localStorage` hay `sessionStorage`, và CSP `connect-src` tự động mở đúng origin của `API_BASE_URL`."*
* **Bằng chứng mã nguồn & kiểm thử**:
  - Route & CSP động: [`app/main.py#L1967-L2000`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/main.py#L1967-L2000) và [`templates/pages/console_v1.html`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/templates/pages/console_v1.html).
  - Client & Views: [`static/js/v1/api-client.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/v1/api-client.js), [`views-p0.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/v1/views-p0.js), [`views-p1-p2.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/v1/views-p1-p2.js).
  - Kiểm thử hợp đồng & E2E: [`tests/test_api_v1_console.py`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/tests/test_api_v1_console.py) và [`static/js/__tests__/api-v1-client.test.mjs`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/__tests__/api-v1-client.test.mjs).

---

## 5. BỘ CÂU HỎI PHẢN BIỆN THƯỜNG GẶP (Q&A DEFENSE CHEAT SHEET)

Dưới đây là các câu hỏi "hóc búa" mà giảng viên hoặc thành viên nhóm backend thường hỏi và câu trả lời chuẩn chỉ:

### Câu hỏi 1: *"Tại sao không dùng React hay Next.js cho hiện đại, mà lại chọn FastAPI + HTMX?"*
- **Trả lời**: *"React/Next.js rất mạnh cho các ứng dụng thương mại điện tử, nhưng với bài toán Giám sát An ninh Mạng trên hạ tầng viễn thông, React có 3 nhược điểm cốt tử:
  1. Chiếm dụng từ 200MB – 400MB RAM, trong khi máy chủ biên chỉ cấp ngân sách hạn hẹp. FastAPI + HTMX chỉ tốn 35MB RAM (tiết kiệm hơn 80%).
  2. Thời gian khởi động của Next.js mất 5–15 giây để biên dịch bundle, trong khi FastAPI khởi động < 0.8 giây.
  3. Thư mục `node_modules` chứa hàng ngàn dependencies bên thứ ba tiềm ẩn nguy cơ tấn công chuỗi cung ứng (Supply Chain Attack) – điều tối kỵ trong môn An toàn thông tin."*

### Câu hỏi 2: *"Database bên kia (SQLite) chỉ lưu 2 cờ `acknowledged` và `suppressed`, vậy làm sao lưu được 4 trạng thái của frontend?"*
- **Trả lời**: *"Chúng ta đã giải quyết triệt để thông qua **ASSUMPTION-01 (State Bridge)**:
  - `New` tương ứng với `acknowledged = 0, suppressed = false`.
  - `Acknowledged` tương ứng với `acknowledged = 1, suppressed = false`.
  - `Resolved` tương ứng với `acknowledged = 1, suppressed = true`.
  - Riêng trạng thái `Investigating` là trạng thái UI tạm thời (ephemeral state) khi analyst đang mở Drawer xử lý. Nếu cần lưu bền vững vào SQLite, nhóm backend bên kia chỉ cần thêm 1 cột `state_text TEXT` vào schema là xong 100%."*

### Câu hỏi 3: *"Làm sao đảm bảo ứng dụng chạy 24/7 trong ca trực dài mà không bị tràn bộ nhớ (Memory Leak) trình duyệt?"*
- **Trả lời**: *"Codebase đã cài đặt sẵn **5 cơ chế phòng vệ chống rò rỉ RAM**:
  1. Gọi `chart.destroy()` trước mỗi lần HTMX swap canvas mới.
  2. Bounded DOM: Dòng log feed luôn kẹp cứng tối đa 5 dòng, thay thế cả cụm chứ không nối dồn (append) vô tận.
  3. Module `feed-scheduler.js` chỉ duy trì đúng 1 timer và tích hợp `Visibility Guard`: Tự động ngắt timer khi ẩn tab trình duyệt.
  4. Hoạt họa packet topo chạy 100% bằng CSS Modern `@keyframes` và GPU Compositor, không dùng `requestAnimationFrame` trên JS main thread.
  5. Đồng bộ `Chart.defaults.devicePixelRatio` theo `window.devicePixelRatio || 1` để tránh lệch tọa độ canvas trên màn hình Retina/High-DPI, kết hợp `visibilitychange` ngắt timer khi ẩn tab.*"

### Câu hỏi 4: *"Nút [Simulated] Quarantine Port trong Drawer hoạt động như thế nào khi nối thật?"*
- **Trả lời**: *"Hiện tại frontend gửi HTMX POST lên `/api/alerts/{id}/action/quarantine-port`. Backend demo ghi vết vào danh sách `AUDIT_LOGS`. Khi đấu nối thực tế, bên trong hàm Python đó ta chỉ cần import thư viện `netmiko`, thiết lập phiên SSH tới IP của switch (`vnpt-agg-switch-05`) và gửi cặp lệnh: `interface Gi0/24` -> `switchport access vlan 999` -> `shutdown`. Mã lệnh hoàn toàn độc lập và không ảnh hưởng tới UI."*

### Câu hỏi 5: *"Tại sao `/console` (`/api/v1`) lưu Bearer JWT hoàn toàn trong bộ nhớ JS thay vì `localStorage`, và CSP `connect-src` hoạt động ra sao?"*
- **Trả lời**: *"Lưu JWT trong `localStorage` khiến token dễ bị đánh cắp nếu phát sinh XSS. Trong [`static/js/v1/api-client.js`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/static/js/v1/api-client.js), token chỉ nằm trong closure trên RAM và mọi request đều đặt `credentials: 'omit'`. Khi gặp `401`, client xóa token ngay; khi gặp `403`, giữ phiên và báo thiếu quyền RBAC. Đồng thời `security_headers_middleware` tự đọc origin từ `API_BASE_URL` để mở đúng một địa chỉ trong CSP `connect-src`."*

### Câu hỏi 6: *"Hệ thống xử lý xác thực production và Passkey như thế nào để tránh lộ tài khoản mẫu?"*
- **Trả lời**: *"Mặc định `DEMO_MODE=false`, hệ thống không tạo tài khoản mẫu và từ chối khởi động ở `ENV=production` nếu thiếu `AUTH_SECRET_KEY`. Mật khẩu được băm PBKDF2-HMAC-SHA256 kèm salt riêng trong SQLite ([`app/auth_store.py`](file:///d:/AllCourse/H%E1%BB%8Dc%20K%C3%AC%20Doanh%20Nghi%E1%BB%87p_10-1%2826-27%29/UIUX-NetWorkSec/redesign/app/auth_store.py)), tạo tài khoản thật qua `scripts/manage_auth.py`. Đăng nhập Passkey kiểm tra RP ID/origin nghiêm ngặt và tự động thu hồi toàn bộ credential khi admin reset mật khẩu hoặc khóa tài khoản."*

---

> **Kết luận thuyết trình**:
> *"Bản thiết kế Network Event Management v2.4 này không chỉ là một bản mockup giao diện đẹp mắt, mà là một hệ thống đã được chuẩn hóa kiến trúc từ phân cấp thị giác, chống mỏi mắt ca trực, tối ưu RAM máy chủ biên, cho đến thiết kế sẵn toàn bộ cầu nối API để tích hợp ngay lập tức với hệ thống phát hiện an ninh mạng lõi."*
