# Kiến trúc & Chỉ số Vận hành Thực tế — Network Event Management (VNPT N4.2)

Tài liệu tóm tắt một trang phục vụ đánh giá kỹ thuật và chuyển giao vận hành trên hạ tầng nội bộ doanh nghiệp (Ubuntu Server + Docker Compose + Reverse Proxy TLS 1-Origin).

---

## 1. Kiến trúc Hợp nhất 1-Origin (`https://nem.vnpt-lab.local`)

Toàn bộ giao diện điều hành NEM, API tác chiến `/api/v1/*` và bảng quan sát Grafana được gom về một tên miền HTTPS nội bộ duy nhất (`mkcert` + Caddy hoặc Nginx), mở khóa cookies `Secure`, WebAuthn Passkey (FIDO2) và cài đặt PWA qua mạng LAN:

```text
  Laptop / Mobile Operator (LAN)
            |
            |  HTTPS :443  (https://nem.vnpt-lab.local, TLS mkcert)
            v
     Caddy / Nginx Reverse Proxy (1-Origin)
       ├── /*          -> redesign UI (:8080, FastAPI + HTMX + PWA + Passkey)
       ├── /api/v1/*   -> NetworkSec API (:8000, Dual-Auth Bearer + Session/CSRF)
       └── /grafana/*  -> Grafana (:3000, Loki & PostgreSQL KPI Dashboards)
                                ^
                                |  UPSTREAM_API_URL (loopback :8000/api/v1)
  GNS3 Lab (R1, R2, FW1-pfSense, SW1) ---> rsyslog (:5514) -> processor -> Loki + PostgreSQL -> Telegram Bot
```

| Thành phần | Vai trò chính | Cơ chế đồng bộ & dự phòng |
| :--- | :--- | :--- |
| `redesign` (`:8080`) | Giao diện Network Event Management (Overview, Alerts, Devices, Scenarios, Telegram, `/console`) | Khi bật `UPSTREAM_API_URL`, lấy trực tiếp sự cố/thiết bị thật từ PostgreSQL/Loki qua `/api/v1`; tự động fallback cục bộ nếu mất kết nối |
| `NetworkSec` (`:8000` + `processor`) | Thu thập Syslog RFC 5424/RouterOS/pfSense, tương quan OSPF dual-CHR & rule YAML | Lưu raw spool bất biến (`syslog-raw`), ghi Loki trước PostgreSQL, dedup theo `event_id` |
| `Telegram ChatOps` | Cảnh báo tức thời & ACK/Mute hai chiều Web <-> Telegram | Chống lặp ping-pong (`source='operator'` vs `'telegram'`), allowlist `ALLOWED_CHAT_IDS`, redact token |

---

## 2. Chỉ số Kỹ thuật & Ngân sách Tài nguyên

| Nhóm tiêu chí | Giá trị thiết kế / đo kiểm | Ghi chú kiểm chứng |
| :--- | :--- | :--- |
| **Độc lập hạ tầng (Air-gapped Ready)** | **0%** CDN ngoài, **0%** Cloud LLM | Self-hosted `Inter`, `JetBrains Mono`, FontAwesome, HTMX 2.0, Chart.js 4.x; kiểm tra tự động bằng CI guardrail |
| **Footprint giao diện `redesign`** | **~30–45 MB RAM**, cold start **< 0.8s** | Kiến trúc Hypermedia + Vanilla JS không dùng Node runtime/bundle nặng; dọn `chart.destroy()` sau mỗi HTMX swap |
| **Ngân sách stack `NetworkSec`** | **~1.54 GiB** core (tối đa **~1.66 GiB** gồm Bot) | Hard `mem_limit` Compose: PostgreSQL 384m, Loki 384m, Grafana 256m, rsyslog 128m, dashboard 128m, processor 256m, bot 128m |
| **Độ trễ phát hiện SLA (`Delta`)** | **1.4s – 2.8s** (trung bình ~1.9s) | Vượt chuẩn cam kết viễn thông `<= 5.0s` trên bộ kịch bản MITRE ATT&CK |
| **Múi giờ & Lưu trữ thời gian** | Lưu **UTC ISO-8601**, hiển thị **`GMT+7`** | Cấm `datetime.utcnow()`; chỉ presentation layer chuyển sang `Asia/Ho_Chi_Minh` |
| **Bảo mật & Kiểm toán** | Dual-Auth, RBAC 3 cấp, Passkey, CSP, CSV Guard | Bearer JWT chỉ giữ trên RAM (`credentials: 'omit'`), đối soát CSRF bằng `hmac.compare_digest`, bọc `'` chống CSV Formula Injection |

---

## 3. Quy trình Chuyển sang Ubuntu & Chạy Demo Hậu trường

1. **Tạo chứng chỉ TLS nội bộ (1 lần trên Ubuntu):**
   ```bash
   ./infra/caddy/setup_mkcert_ubuntu.sh <UBUNTU_LAN_IP>
   ```
   Sao chép `rootCA.crt` sang laptop thuyết trình và điện thoại, cài vào Trusted Root CA và trỏ `<UBUNTU_LAN_IP> nem.vnpt-lab.local` trong file `hosts`.
2. **Khởi chạy Stack 1-Origin & Cầu nối Dữ liệu Thật:**
   - Phía `NetworkSec`: sao chép `infra/caddy/ubuntu-1origin.env.example` thành `.env`, điền mật khẩu/secret, chạy:
     ```bash
     docker compose -f compose.yaml -f compose.1origin.yaml --env-file .env up -d --build --wait
     sudo caddy run --config infra/caddy/Caddyfile
     ```
   - Phía `redesign`: cấu hình `.env` theo khối `Ubuntu 1-Origin HTTPS profile` trong `.env.example` (`AUTH_COOKIE_SECURE=true`, `WEBAUTHN_RP_ID=nem.vnpt-lab.local`, `WEBAUTHN_ORIGINS=https://nem.vnpt-lab.local`, `UPSTREAM_API_URL=http://127.0.0.1:8000/api/v1`, `UPSTREAM_API_TOKEN=<cùng API_BEARER_TOKEN>`), rồi chạy:
     ```bash
     uvicorn app.main:app --host 127.0.0.1 --port 8080 --proxy-headers --forwarded-allow-ips=127.0.0.1
     ```
3. **Vận hành Hậu trường "1-Click" (trong `NetworkSec`):**
   - Trước giờ trình diễn 15 phút: `./scripts/preflight_check.sh` (tùy chọn `--strict-gns3`; kiểm tra xanh/đỏ 7 chốt: migration `006` & `010`, Loki `/ready`, Grafana `/api/health`, cổng `5514` TCP/UDP + processor, 8 IP GNS3, Telegram `getMe`, RAM/Swap + cổng 1-Origin HTTPS).
   - Tạo sự cố thật theo nhịp kịch bản từ máy hỗ trợ (`--mode syslog` mặc định hoặc `--mode lab` SSH/TCP trực tiếp lên GNS3):
     - `./scripts/trigger_incident.sh ospf-down`
     - `./scripts/trigger_incident.sh ospf-up`
     - `./scripts/trigger_incident.sh unauthorized-scan`
