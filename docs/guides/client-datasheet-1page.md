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
| `redesign` (`:8080`) | Giao diện Network Event Management (`Overview`, `Alerts`, `Devices`, `Scenarios`, `Telegram`, `/console`) | Khi bật `UPSTREAM_API_URL`, đọc trực tiếp sự cố/thiết bị thật từ PostgreSQL/Loki qua `/api/v1`; tự động fallback cục bộ nếu mất kết nối |
| `NetworkSec` (`:8000` + `processor`) | Thu thập Syslog RFC 5424/RouterOS/pfSense, tương quan OSPF dual-CHR & rule YAML | Lưu raw spool bất biến (`syslog-raw`), ghi Loki trước PostgreSQL, dedup theo `event_id` |
| `Telegram ChatOps` | Cảnh báo tức thời & ACK/Mute hai chiều Web `<->` Telegram | Chống lặp ping-pong (`source='operator'` vs `'telegram'`), allowlist `ALLOWED_CHAT_IDS`, redact token |

---

## 2. Chỉ số Thực tế & Cam kết Vận hành (Air-gapped · Footprint · SLA · Kiểm toán)

| Nhóm tiêu chí | Giá trị đo kiểm / giới hạn thiết kế | Nguồn kiểm chứng & phạm vi |
| :--- | :--- | :--- |
| **Air-gapped / On-Premise Ready** | **0%** CDN ngoài, **0%** Cloud LLM; bộ frontend self-hosted (`Inter`, `JetBrains Mono`, FontAwesome, HTMX 2.0, Chart.js 4.x) chỉ **1.70 MiB** (`1,741.3 KiB`) | Tự động chặn CDN qua `tests/test_architecture_guardrails.py`; parser & correlation engine chạy nội bộ |
| **Footprint giao diện `redesign`** | **~27–33 MB RAM** đo thực tế (ngân sách **30–45 MB**), cold import đo kiểm **~0.74s** (`< 0.8s`) | Hypermedia + Vanilla JS không dùng Node runtime; dọn `chart.destroy()`, DOM feed cố định, 1 scheduler có Visibility Guard |
| **Footprint stack `NetworkSec`** | Worker tương quan đo cục bộ **34.16–40.56 MiB Peak RSS** (`docs/performance.md`); trần `mem_limit` Compose: **1,408 MiB** (`~1.38 GiB`) cho lõi + Bot (`postgres 384m`, `loki 384m`, `processor 256m`, `rsyslog 128m`, `dashboard 128m`, `bot 128m`), tổng **1,920 MiB** (`~1.88 GiB`) gồm `grafana 512m` | Thực tế chạy gọn trong ngân sách **~1.6 GB RAM** trên VM Ubuntu 2 vCPU / 5.3 GiB (`docs/demo-phase8.md`) |
| **Cam kết SLA phát hiện (`<= 5.0s`)** | Đo benchmark cục bộ: **p95 = 1.11s** (`1,110.51 ms`) tại `100 eps` (`0%` loss, `0%` parse fail, gom `100 -> 1` alert) và **p95 = 4.64s** (`<= 5.0s`) tại `500 eps`; kịch bản `/scenarios` **1.4s – 2.8s** | Số đo benchmark Windows trong `docs/performance.md` & fixture MITRE ATT&CK; xác thực lại trực tiếp trên Ubuntu/GNS3 khi triển khai |
| **Kiểm toán & Bảo mật** | Lưu **UTC ISO-8601**, hiển thị **`GMT+7`** (`Asia/Ho_Chi_Minh`); bảng `application_audit` ghi `actor_id`, `action`, `previous_status -> status`, `request_id` | Dual-Auth (Bearer JWT trên RAM `credentials: 'omit'` + Session/CSRF `hmac.compare_digest`), RBAC 3 cấp, Passkey, `DEMO_MODE` fail-closed, dynamic CSP, chống XSS & bọc `'` CSV Formula Injection |
| **Cổng chất lượng tự động (CI/QA)** | `redesign`: Ruff `0` lỗi, Pytest coverage `app/` **85%** (`>= 80%`), Node **24/24**, Playwright **24-TC** (`1440/1024/390`, Light/Dark, EN/VI, `/console`, `index.html`); `NetworkSec`: Ruff `0` lỗi (`171` file) & test live UDP | Xác thực tự động trên repo trước chuyển giao |

---

## 3. Quy trình Chuyển sang Ubuntu & Chạy Demo Hậu trường

1. **Tạo chứng chỉ TLS nội bộ (1 lần trên Ubuntu):**
   `./infra/caddy/setup_mkcert_ubuntu.sh <UBUNTU_LAN_IP>`, cài `rootCA.crt` vào Trusted Root CA trên laptop/điện thoại và trỏ `<UBUNTU_LAN_IP> nem.vnpt-lab.local`.
2. **Khởi chạy Stack 1-Origin & Cầu nối Dữ liệu Thật:**
   - Phía `NetworkSec`: tạo `.env` từ `infra/caddy/ubuntu-1origin.env.example`, chạy `docker compose -f compose.yaml -f compose.1origin.yaml --env-file .env up -d --build --wait` và `sudo caddy run --config infra/caddy/Caddyfile`.
   - Phía `redesign`: cấu hình `.env` theo khối `Ubuntu 1-Origin HTTPS profile` (`AUTH_COOKIE_SECURE=true`, `WEBAUTHN_RP_ID=nem.vnpt-lab.local`, `WEBAUTHN_ORIGINS=https://nem.vnpt-lab.local`, `UPSTREAM_API_URL=http://127.0.0.1:8000/api/v1`, `UPSTREAM_API_TOKEN=<API_BEARER_TOKEN>`) rồi chạy `uvicorn app.main:app --host 127.0.0.1 --port 8080 --proxy-headers --forwarded-allow-ips=127.0.0.1`.
3. **Vận hành Hậu trường "1-Click" (trong `NetworkSec`):**
   - Trước giờ trình diễn 15 phút: `./scripts/preflight_check.sh` (tùy chọn `--strict-gns3`; kiểm tra xanh/đỏ 7 chốt: migration `006` & `010`, Loki `/ready`, Grafana `/api/health`, cổng `5514` TCP/UDP + processor, 8 IP GNS3, Telegram `getMe`, RAM/Swap + cổng 1-Origin HTTPS).
   - Tạo sự cố thật từ máy hỗ trợ (`--mode syslog` mặc định hoặc `--mode lab` SSH/TCP trực tiếp lên GNS3):
     `./scripts/trigger_incident.sh ospf-down` · `./scripts/trigger_incident.sh ospf-up` · `./scripts/trigger_incident.sh unauthorized-scan`.
