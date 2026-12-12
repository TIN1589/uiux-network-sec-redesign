# TÀI LIỆU QUY CHUẨN THIẾT KẾ DASHBOARD SIEM & MA TRẬN MITRE ATT&CK CHO HẠ TẦNG MẠNG (NETWORK EVENT MANAGEMENT VNPT N4.2)

Tài liệu này chuẩn hóa nguyên tắc thiết kế giao diện, phân tầng người dùng, cấu trúc thị giác, cấu hình kỹ thuật (queries/widgets), vòng đời xử lý sự cố (Incident Lifecycle) và chuẩn hóa dữ liệu cho hệ thống giám sát an ninh mạng viễn thông (Network Event Management - VNPT N4.2).

Hệ thống tập trung chuyên biệt vào hạ tầng thiết bị mạng (Router, Switch, Firewall, BNG, OLT, DNS Resolver) dựa trên các nguồn dữ liệu mạng thực tế: Syslog thiết bị mạng, SNMP Traps, NetFlow/IPFIX và Suricata Network IDS.

> Tài liệu liên quan: [ui-design-system.md](./ui-design-system.md) (Design Tokens & UI Guidelines).

---

## MỤC LỤC
1. [Nguyên Tắc Cốt Lõi Về Phân Tầng Dashboard](#1-nguyên-tắc-cốt-lõi-về-phân-tầng-dashboard)
2. [Quy Chuẩn Thị Giác & Màu Sắc (Dual-Theme)](#2-quy-chuẩn-thị-giác--màu-sắc-dual-theme)
3. [Bố Cục Trang & Phân Bổ Widget Hợp Lý](#3-bố-cục-trang--phân-bổ-widget-hợp-lý)
4. [Đặc Tả Ma Trận MITRE ATT&CK Cho Thiết Bị Mạng (CSS Grid)](#4-đặc-tả-ma-trận-mitre-attck-cho-thiết-bị-mạng-css-grid)
5. [Cấu Trúc Schema Dữ Liệu Sự Cố Mạng (Data Schema)](#5-cấu-trúc-schema-dữ-liệu-sự-cố-mạng-data-schema)
6. [Quy Tắc Gom Nhóm Cảnh Báo (Deduplication / Composite Alert)](#6-quy-tắc-gom-nhóm-cảnh-báo-deduplication--composite-alert)
7. [Vòng Đời Xử Lý Sự Cố & Phân Loại Đóng Án (Triage Lifecycle & Disposition)](#7-vòng-đời-xử-lý-sự-cố--phân-loại-đóng-án-triage-lifecycle--disposition)
8. [Đặc Tả Phản Ứng Mạng Mô Phỏng (Network Containment [Simulated])](#8-đặc-tả-phản-ứng-mạng-mô-phỏng-network-containment-simulated)
9. [Nhật Ký Kiểm Toán Thao Tác & Phân Quyền (Audit Log & RBAC)](#9-nhật-ký-kiểm-toán-thao-tác--phân-quyền-audit-log--rbac)

---

## 1. NGUYÊN TẮC CỐT LÕI VỀ PHÂN TẦNG DASHBOARD

Hệ thống phục vụ 3 nhóm vai trò vận hành trong mạng lưới VNPT Network Event Management:

| Cấp độ | Đối tượng | Mục tiêu chính | Các chỉ số (KPIs/Metrics) trọng tâm | Cơ chế truy cập |
| :--- | :--- | :--- | :--- | :--- |
| **Executive** | Giám đốc kỹ thuật, Trưởng trung tâm vận hành mạng (NOC/NEM) | Nắm bắt bức tranh an ninh mạng tổng thể, mức độ sẵn sàng của hạ tầng viễn thông và tuân thủ SLA. | Tỷ lệ khả dụng thiết bị mạng lõi (Core Availability), Tổng số sự cố theo tuần/tháng, MTTD, MTTR, Tỷ lệ cảnh báo giả (FPR). | Báo cáo định kỳ (CSV) hoặc màn hình Wallboard chế độ Read-only. |
| **Operational** | Trưởng ca trực NEM, Kỹ sư quản trị mạng | Quản lý tải của trực ban, rà soát hiệu quả luật phát hiện (Rule Tuning) và điều phối xử lý nghẽn/tấn công mạng. | Alert Backlog, Top Triggered Rules, Phân bổ tải theo ca trực, Tỷ lệ xử lý đúng SLA. | Đăng nhập tài khoản `admin` (SecOps Admin). |
| **Tactical** | Kỹ sư trực ban NEM (Tier 1/Tier 2) | Sàng lọc (Triage), phân tích Syslog thô, xác định thiết bị mạng bị ảnh hưởng và thực thi cô lập luồng tấn công. | Real-time Alert Stream, Ma trận kỹ thuật ATT&CK mạng, Top Attacker IPs, Top Target Devices, Syslog Payload thô. | Đăng nhập tài khoản `tier1` hoặc `tier2`. |

---

## 2. QUY CHUẨN THỊ GIÁC & MÀU SẮC (DUAL-THEME)

### 2.1. Phân loại mức độ nghiêm trọng (Severity Hierarchy)
- **Critical (Đỏ đậm / `#D92D20`):** Sự cố mạng cấp bách: BGP Route Hijacking, BPDU Root Bridge inject, sụt nguồn quang diện rộng làm đứt tuyến truyền dẫn, tấn công DDoS làm tê liệt Core Router / BNG.
- **High (Đỏ cam / `#DC6803`):** Cần điều tra trong vòng 15–30 phút: SYN Flood vượt ngưỡng trên Firewall biên, brute-force SSH thiết bị mạng, port flap bất thường.
- **Medium (Vàng hổ phách / `#EAB308`):** Hành vi đáng ngờ cần triage: Quét cổng port scanning mức thấp, cấu hình thiết bị thay đổi ngoài khung giờ bảo trì, DHCP Rogue offer.
- **Low / Info (Xanh lam nhạt `#2F6FE4` hoặc Xám trung tính):** Log kiểm tra cấu hình định kỳ, bản tin OSPF neighbor up/down trong khung bảo trì.

### 2.2. Quy tắc "Đỏ có nghĩa là hành động" (Red = Actionable)
- Tuyệt đối không dùng màu đỏ cho các thành phần biểu đồ thông thường, text trang trí hoặc chỉ số tài nguyên hoạt động bình thường.
- Màu đỏ trên màn hình trực NEM đồng nghĩa với việc trực ban phải can thiệp ngay lập tức để bảo vệ luồng lưu lượng mạng.

### 2.3. Hỗ trợ Giao diện Kép (Dual-Theme Strategy)
- **Light Theme (Mặc định cho Console):** Tuân thủ nghiêm ngặt Design Tokens tại [ui-design-system.md](./ui-design-system.md) (nền trang `#f3f1ec`, card trắng `#ffffff`, viền `#e7e4dc`, chữ chính `#141413`).
- **Dark Theme (Dành cho NEM Video Wall 24/7):** Nền tối, độ tương phản WCAG AA ($\ge 4.5:1$) chống mỏi mắt cho trực ban đêm và hiển thị rõ ràng trên màn hình lớn.
- Chuyển đổi theme thông qua thuộc tính `data-theme` trên thẻ `<html>` và lưu trạng thái vào `localStorage` (`nem-theme`).

---

## 3. BỐ CỤC TRANG & PHÂN BỔ WIDGET HỢP LÝ

Để tuân thủ nguyên tắc **6–9 widget/trang** và tránh gây quá tải nhận thức (Cognitive Overload), hệ thống phân tách bố cục rõ ràng:

### 3.1. Trang Overview (Network Event Management - 5 Widget chuẩn)
1. **Unified 5-Column KPI Strip:** Total Alerts, Critical, High, Medium, Low (kèm bộ lọc `1h` / `24h` / `7d`).
2. **Investigation Queue:** Hàng đợi sự cố cần xử lý ưu tiên hàng đầu.
3. **Severity Mix (Donut Chart):** Tỷ lệ phân bổ mức độ cảnh báo hiện hữu.
4. **Alerts Per Hour (Stacked Bar Chart):** Tiến trình cảnh báo theo giờ phân tầng Critical → Low.
5. **Top Source IPs & By Device Type:** Danh sách IP phát tán và chủng loại thiết bị đích (Router, Switch, Firewall, BNG, OLT).
6. **Top Triggered Rules Table:** Thống kê luật phát hiện kích hoạt nhiều nhất.

### 3.2. Tab MITRE Matrix Riêng Biệt (Tránh nhồi nhét lên Overview)
Ma trận nhiệt MITRE ATT&CK cho thiết bị mạng được bố trí thành **một khối/tab chuyên biệt trong Attack scenarios**, cho phép kỹ sư đi sâu vào phân tích kỹ thuật mà không làm rối mắt màn hình trực ban chính.

---

## 4. ĐẶC TẢ MA TRẬN MITRE ATT&CK CHO THIẾT BỊ MẠNG (CSS GRID)

### 4.1. Tập hợp 6 Chiến thuật & Kỹ thuật Mạng Cốt lõi
Hạ tầng thiết bị mạng viễn thông tập trung vào **6 Tactics và 10 Techniques tiêu chuẩn**:

| Tactic ID & Name | Technique ID | Technique Name | Ngữ cảnh sự cố mạng VNPT |
| :--- | :--- | :--- | :--- |
| **TA0001** (Initial Access) | **T1190** | Exploit Public-Facing Application | Khai thác lỗ hổng WebUI quản trị Router/Switch. |
| | **T1078** | Valid Accounts | Lạm dụng tài khoản mặc định / rò rỉ credential đăng nhập SSH. |
| **TA0002** (Execution) | **T1059.008** | Network Device CLI / IOS Shell | Thực thi lệnh trái phép qua Cisco IOS shell, Junos CLI. |
| **TA0003** (Persistence) | **T1542.004** | ROMMON / Firmware Corruption | Sửa đổi ROMMON, cấy firmware độc hại vào bootloader. |
| | **T1542.005** | TFTP Boot Config Modification | Nạp file cấu hình lạ qua giao thức TFTP lúc khởi động lại thiết bị. |
| **TA0005** (Defense Evasion) | **T1562.004** | Disable or Modify System Firewall / ACL | Tự ý sửa đổi ACL, xóa bỏ rule chặn lưu lượng trên Router biên. |
| **TA0007** (Discovery) | **T1046** | Network Service Scanning | Quét cổng dò tìm dịch vụ mạng nội bộ (Nmap SYN scan). |
| | **T1018** | Remote System Discovery (CDP/LLDP) | Thu thập topo mạng lân cận qua bản tin CDP/LLDP trái phép. |
| **TA0040** (Impact) | **T1498** | Network Denial of Service | SYN Flood, BGP Route Flapping, BPDU Root Bridge inject. |
| | **T1499** | Endpoint Denial of Service | PPPoE subscriber flood làm tràn RAM bộ xử lý trên BNG. |

### 4.2. Kiến Trúc Hiển Thị Bằng CSS Grid Thuần
- **Không sử dụng Chart.js:** Do Chart.js không hỗ trợ Heatmap nguyên bản và gây nặng client.
- **Giải pháp:** Dùng **CSS Grid 6 cột** do Jinja2 + HTMX render trực tiếp từ server:
  - Mỗi cột tương ứng 1 Tactic.
  - Các card kỹ thuật hiển thị mã `Txxxx`, tên kỹ thuật và số lượt phát hiện (`hit_count`).
  - Ô nào có `hit_count > 0` sẽ sáng màu theo cấp độ nghiêm trọng; ô bằng 0 hiển thị trạng thái mờ (dimmed) trung tính.

---

## 5. CẤU TRÚC SCHEMA DỮ LIỆU SỰ CỐ MẠNG (DATA SCHEMA)

### 5.1. Cấu trúc trường `threat` an toàn (Bảo vệ Jinja2 Null-Safety)
Nhiều cảnh báo là đo kiểm viễn thông thuần túy (như công suất quang OLT sụt giảm, đứt cáp truyền dẫn) và **không thể gán mã ATT&CK**. Cấu trúc bản ghi cảnh báo chuẩn hóa trong `app/main.py`:

```python
{
    "eventId": "EVT-2610-099",
    "ruleId": "100999",
    "title": "Unauthorized Spanning-Tree Root Bridge BPDU inject",
    "severity": "Critical",
    "device": {
        "hostname": "vnpt-agg-switch-05",
        "type": "switch",
        "interface": "Gi0/24",
    },
    "srcIp": "10.254.0.99",
    "dstIp": "10.0.10.1",
    # Hoặc dict chuẩn ATT&CK, hoặc None cho log viễn thông thuần
    "threat": {
        "framework": "MITRE ATT&CK for Network",
        "tactic": {"id": "TA0040", "name": "Impact"},
        "technique": {
            "id": "T1498",
            "name": "Network Denial of Service",
            "subtechnique": None,
        },
    },
    "lifecycle": {
        "state": "New",        # New, Acknowledged, Investigating, Resolved
        "disposition": None,   # True Positive, False Positive, Benign Positive, Duplicate
        "assignedTo": None,
        "resolvedAt": None,
    },
    "aggregation": {
        "count": 1,
        "firstSeen": "2026-10-26T01:12:03.200Z",
        "lastSeen": "2026-10-26T01:12:04.600Z",
    },
    "rawSyslog": "Oct 26 01:12:04 vnpt-agg-switch-05 %SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port Gi0/24 on VLAN0010...",
}
```

### 5.2. Ràng buộc an toàn trên Jinja2 Template (`templates/partials/drawer_content.html`)
Bắt buộc bọc điều kiện kiểm tra tồn tại để triệt tiêu lỗi `NoneType has no attribute 'technique'`:

```jinja2
{% if alert.threat and alert.threat.technique %}
  <a href="https://attack.mitre.org/techniques/{{ alert.threat.technique.id }}"
     target="_blank" rel="noopener noreferrer"
     class="nem-btn-link font-mono" title="{{ alert.threat.technique.name }}">
    {{ alert.threat.technique.id }} · {{ alert.threat.technique.name }}
  </a>
{% else %}
  <span class="nem-badge badge-neutral">
    Network Telemetry (Non-ATT&CK)
  </span>
{% endif %}
```

---

## 6. QUY TẮC GOM NHÓM CẢNH BÁO (DEDUPLICATION / COMPOSITE ALERT)

### 6.1. Bộ 3 Khóa Nhận Diện Hợp Nhất (Tuple Composite Key)
Để tránh gom nhầm các thiết bị mạng ở các khu vực khác nhau khi cùng bị một IP tấn công, thuật toán gom cụm dựa trên **3 khóa**:
$$\text{Composite Key} = \left( \text{srcIp},\ \text{dstIp (hoặc device.hostname)},\ \text{ruleId} \right)$$

### 6.2. Cửa sổ trượt thời gian cố định
- Thời gian cửa sổ trượt: **Cố định 15 phút** (`window = 15m`).
- **Logic xử lý:** Khi một cảnh báo mới tới:
  1. Kiểm tra xem trong 15 phút qua đã có bản ghi cùng `(srcIp, device.hostname, ruleId)` chưa.
  2. Nếu đã có: Không tạo dòng cảnh báo mới trên giao diện; chỉ tăng `aggregation.count += 1` và cập nhật `aggregation.lastSeen`.
  3. Nếu quá 15 phút không xuất hiện lại hoặc chưa từng có: Tạo bản ghi mới với `count = 1`.

---

## 7. VÒNG ĐỜI XỬ LÝ SỰ CỐ & PHÂN LOẠI ĐÓNG ÁN (TRIAGE LIFECYCLE & DISPOSITION)

Mô hình máy trạng thái xử lý cảnh báo chuẩn hàng đợi NEM (tham chiếu hướng dẫn phản ứng sự cố NIST SP 800-61 Rev 3):

```text
[ New ] ──────> [ Acknowledged ] ──────> [ Investigating ] ──────> [ Resolved ]
 (Mới sinh)    (Trực ban tiếp nhận)      (Đang phân tích log)     (Bắt buộc chọn Disposition)
```

### 7.1. Bắt Buộc Chọn Kết Quả Đóng Án (Disposition Selection)
Khi analyst (tối thiểu quyền `tier2`) bấm nút **Resolve**, giao diện yêu cầu chọn 1 trong 4 lý do:

1. **True Positive - Malicious (TP):** Tấn công mạng thực tế (đã xác thực). Chuyển sang quy trình lập biên bản sự cố và chặn luồng.
2. **False Positive - Tuning Needed (FP):** Cảnh báo giả do ngưỡng rule quá nhạy. Đánh dấu để đội kỹ thuật chỉnh sửa rule.
3. **Benign Positive - Expected (BP):** Hành vi bất thường nhưng hợp lệ (ví dụ: cán bộ kỹ thuật đang scan mạng hoặc sao lưu theo lịch).
4. **Duplicate / Suppressed:** Sự cố trùng lặp với một luồng cảnh báo đang được giải quyết.

---

## 8. ĐẶC TẢ PHẢN ỨNG MẠNG MÔ PHỎNG (NETWORK CONTAINMENT [SIMULATED])

Tại ngăn chi tiết cảnh báo (Alert Drawer), hệ thống trang bị **3 nút phản ứng an ninh mạng chuyên dụng**, gắn nhãn rõ ràng **`[Simulated]`**:

```html
<div class="drawer-containment-actions">
  <button type="button" hx-post="/api/alerts/{{ alert.eventId }}/action/quarantine-port"
          class="nem-btn nem-btn-outline nem-btn-sm" data-min-role="tier2">
    [Simulated] Quarantine Port (VLAN 999)
  </button>
  <button type="button" hx-post="/api/alerts/{{ alert.eventId }}/action/bgp-rtbh"
          class="nem-btn nem-btn-outline nem-btn-sm" data-min-role="tier2">
    [Simulated] BGP RTBH (Null0)
  </button>
  <button type="button" hx-post="/api/alerts/{{ alert.eventId }}/action/push-acl-drop"
          class="nem-btn nem-btn-outline nem-btn-sm" data-min-role="tier2">
    [Simulated] Push ACL Drop
  </button>
</div>
```

### 8.1. Cơ chế Xử Lý Backend & Phản Hồi Giao Diện
Khi kỹ sư bấm nút phản ứng mạng mô phỏng:
1. **Backend FastAPI (`app/main.py`):**
   - Tự động ghi nhận một bản ghi vào danh sách `AUDIT_LOGS`.
   - Trả về response có gắn kèm trigger thông báo Toast Notification (`HX-Trigger: {"showToast": "..."}`).
2. **Giao diện Toast:** Hiển thị thông điệp xác nhận rõ ràng ngữ cảnh thiết bị (ví dụ thông báo đã đẩy ACL deny hoặc cô lập cổng sang VLAN 999 ở chế độ mô phỏng), chứng minh các hàm hook sẵn sàng kết nối `Netmiko` / `NAPALM` / `RESTCONF` tới thiết bị mạng thật.

---

## 9. NHẬT KÝ KIỂM TOÁN THAO TÁC & PHÂN QUYỀN (AUDIT LOG & RBAC)

### 9.1. Danh Sách Lưu Vết Thao Tác (Audit Log)
Mảng `AUDIT_LOGS` trong `app/main.py` ghi nhận chi tiết: `timestamp`, `username`, `role`, `action`, `targetEventId`, `details` cho mọi hành động: `Acknowledge`, `Mark Investigating`, `Resolve (với Disposition)`, `Execute Network Containment`.

### 9.2. Phân Quyền Vai Trò Thao Tác (RBAC)
Tuân thủ 3 vai trò trong hệ thống:
- **Tier-1 Responder (`tier1`):** Xem cảnh báo, xem Syslog thô, bấm nút `Acknowledge`.
- **Tier-2 Analyst (`tier2`):** Chuyển trạng thái `Investigating`, thực hiện đóng án `Resolve` (chọn Disposition), kích hoạt hành động mạng `[Simulated] Containment`, xuất file CSV.
- **SecOps Admin (`admin`):** Toàn quyền vận hành, bao gồm chạy kịch bản thử nghiệm tấn công (Attack Scenarios) và quản trị hệ thống.
