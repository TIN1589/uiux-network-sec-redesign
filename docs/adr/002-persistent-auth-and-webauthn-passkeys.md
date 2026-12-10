# ADR-002: Xác thực Bền vững SQLite & Passkey (WebAuthn)

- **Trạng thái:** Đã chốt
- **Tham chiếu:** `app/auth_store.py`, `app/main.py`, `scripts/manage_auth.py`, `static/js/passkey-manager.js`, `static/js/webauthn-client.js`, `.env.example`

## Bối cảnh

Bản trình diễn ban đầu sử dụng phiên demo trong bộ nhớ, không đáp ứng yêu cầu bảo mật khi vận hành thật hoặc nghiệm thu N4.2: cần lưu tài khoản/session bền vững, phân biệt rõ môi trường phát triển (`DEMO_MODE=true`) với production (`DEMO_MODE=false` fail-closed), hỗ trợ CSRF/RBAC và xác thực không mật khẩu bằng Passkey (WebAuthn).

## Quyết định

1. **Lưu trữ SQLite bền vững (`app/auth_store.py`, mặc định `data/auth.sqlite3`):**
   - Mật khẩu băm bằng `PBKDF2-HMAC-SHA256` với salt riêng và số vòng cấu hình qua `AUTH_PBKDF2_ITERATIONS` (mặc định `600000`).
   - Session ID trong cookie chỉ lưu dạng băm `SHA-256` trong database; hỗ trợ timeout idle (`1800s`), timeout tuyệt đối (`28800s`) và thu hồi session phía server.
   - Bảng WebAuthn lưu credential metadata, public key, sign counter và challenge dùng một lần có TTL (`300s`).
2. **Fail-Closed trên Production:**
   - `DEMO_MODE` mặc định tắt (`false`) và bị từ chối hoàn toàn khi `ENV=production`.
   - Production từ chối khởi động nếu thiếu `AUTH_SECRET_KEY`, và luôn bật cờ `Secure` cho auth cookie.
3. **Vòng đời Tài khoản qua CLI (`scripts/manage_auth.py`):**
   - Tạo user (`create <user> --role <admin|tier2|tier1>` với nhập mật khẩu ẩn), `list`, `reset-password`, `set-role`, `revoke-sessions`, `disable`.
   - Đổi mật khẩu hoặc khóa tài khoản thu hồi toàn bộ session, Passkey và challenge hiện tại; đổi role thu hồi toàn bộ session.
4. **Passkey (WebAuthn) Discoverable Login:**
   - Hỗ trợ đăng ký thiết bị (yêu cầu session, CSRF và xác thực lại mật khẩu), đăng nhập discoverable không cần nhập username, và quản lý/thu hồi thiết bị trong menu tài khoản.
   - Bắt buộc kiểm tra `user_verification`, `sign_counter` (chống clone authenticator), `WEBAUTHN_RP_ID` và `WEBAUTHN_ORIGINS`.

## Hệ quả

- Chạy local Passkey phải dùng `http://localhost:8000` khớp `WEBAUTHN_RP_ID=localhost`; production bắt buộc cấu hình hostname thật và origin HTTPS.
- File SQLite `data/auth.sqlite3*` luôn bị `.gitignore` loại trừ; các test tự động phải sử dụng DB cô lập qua `tmp_path` (`--basetemp=.pytest_basetemp` trên Windows) để không làm bẩn database vận hành.
