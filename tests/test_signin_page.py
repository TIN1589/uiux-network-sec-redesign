"""Kiểm thử tính năng xác thực và an toàn trang đăng nhập Network Event Management.

Tuân thủ nghiêm ngặt chuẩn kiểm thử N4.2:
- Xác thực không rò rỉ dữ liệu tài khoản khi đăng nhập thất bại.
- Kiểm tra cơ chế DEMO_MODE an toàn, từ chối khởi động trong production.
- Kiểm tra Progressive Enhancement khi client không sử dụng JavaScript.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def _public_csrf_token(client: TestClient) -> str:
    """Lấy token CSRF công khai dùng cho biểu mẫu đăng nhập."""
    response = client.get("/api/auth/csrf-token")
    assert response.status_code == 200
    return response.json()["csrf_token"]


@pytest.fixture
def client():
    """Tạo client kiểm thử FastAPI chuẩn."""
    from app import app
    return TestClient(app)


def test_signin_page_renders_successfully(client):
    """Mục tiêu: Đảm bảo trang đăng nhập hiển thị đầy đủ thông tin nhận diện Network Event Management.

    Kịch bản:
        1. Gửi request GET tới /login.
        2. Kiểm tra mã trạng thái HTTP 200.
        3. Xác thực sự hiện diện của các tiêu đề nhận diện, status pill và token CSS.
    """
    res = client.get("/login")
    assert res.status_code == 200
    assert "Sign in" in res.text
    assert "Network Event Management" in res.text
    assert "Network Event Management" in res.text
    assert "All systems operational" in res.text
    assert "content-security-policy" in res.headers
    assert "nonce-" in res.headers["content-security-policy"]


def test_invalid_credential_non_htmx_returns_full_page_422(client):
    """Mục tiêu: Progressive Enhancement - Client tắt JS nhận lại cả trang kèm lỗi.

    Kịch bản:
        1. Gửi POST tới /login không kèm header HX-Request với mật khẩu sai.
        2. Kiểm tra mã trạng thái HTTP 422.
        3. Kiểm tra thông báo lỗi đồng nhất 'Incorrect username or password.' và form vẫn hiển thị.
    """
    res = client.post(
        "/login",
        data={
            "username": "admin",
            "password": "wrong-password-123",
            "csrf_token": _public_csrf_token(client),
        },
        follow_redirects=False,
    )
    assert res.status_code == 422
    assert "Incorrect username or password." in res.text
    assert "<form" in res.text
    assert "Sign in" in res.text


def test_invalid_credential_htmx_returns_fragment_422(client):
    """Mục tiêu: HTMX - Phản hồi lỗi trả về đúng partial fragment auth/_feedback.html.

    Kịch bản:
        1. Gửi POST tới /login kèm header HX-Request: true với mật khẩu sai.
        2. Kiểm tra mã trạng thái HTTP 422.
        3. Xác thực chỉ trả về fragment thẻ alert, không bọc trong master layout.
    """
    res = client.post(
        "/login",
        data={
            "username": "admin",
            "password": "wrong-password-123",
            "csrf_token": _public_csrf_token(client),
        },
        headers={"HX-Request": "true"},
    )
    assert res.status_code == 422
    assert "Incorrect username or password." in res.text
    assert "<!DOCTYPE html>" not in res.text
    assert "auth-alert" in res.text


def test_signin_rejects_missing_csrf(client):
    """Mục tiêu: Mọi POST đăng nhập thiếu CSRF đều bị từ chối."""
    res = client.post(
        "/login",
        data={"username": "admin", "password": "vnpt-nem-2026"},
        follow_redirects=False,
    )
    assert res.status_code == 403


def test_demo_mode_disabled_does_not_leak_demo_credentials():
    """Mục tiêu: Khi DEMO_MODE tắt, không bao giờ xuất hiện chuỗi Demo accounts hoặc password.

    Kịch bản:
        1. Giả lập môi trường DEMO_MODE=false.
        2. Render trang /login.
        3. Khẳng định 100% không chứa 'Demo accounts' và mật khẩu demo mẫu.
    """
    from fastapi.templating import Jinja2Templates
    from app.i18n import register_jinja_i18n

    templates = Jinja2Templates(directory="templates")
    register_jinja_i18n(templates.env)
    demo_accounts_html = templates.get_template("auth/_demo_accounts.html").render(
        demo_mode=False,
        demo_password="vnpt-nem-2026",
    )
    dashboard_modal_html = templates.get_template("components/signin_modal.html").render(
        demo_mode=False,
        demo_password="vnpt-nem-2026",
    )
    for html in (demo_accounts_html, dashboard_modal_html):
        assert "Demo accounts" not in html
        assert 'class="signin-demo-box"' not in html
        assert "vnpt-nem-2026" not in html


def test_demo_credentials_cannot_create_session_when_demo_mode_is_disabled(
    client,
    monkeypatch,
):
    """Both login handlers must fail closed when demo mode is disabled."""
    import app.main as main_module

    monkeypatch.setattr(main_module, "DEMO_MODE", False)
    api_response = client.post(
        "/api/auth/login",
        data={
            "username": "admin",
            "password": "vnpt-nem-2026",
            "csrf_token": _public_csrf_token(client),
        },
    )
    form_response = client.post(
        "/login",
        data={
            "username": "admin",
            "password": "vnpt-nem-2026",
            "csrf_token": _public_csrf_token(client),
        },
        follow_redirects=False,
    )

    assert api_response.status_code == 401
    assert form_response.status_code == 422
    assert "session_id" not in client.cookies


def test_persistent_non_demo_account_can_login_when_demo_mode_is_disabled(
    client,
    monkeypatch,
):
    """Production-style users authenticate from the database without demo mode."""
    import app.main as main_module

    username = "persistent.operator"
    password = "persistent-operator-2026"
    if not main_module._AUTH_STORE.get_user(username):
        main_module._AUTH_STORE.create_user(username, password, "tier2")
    monkeypatch.setattr(main_module, "DEMO_MODE", False)

    response = client.post(
        "/login",
        data={
            "username": username,
            "password": password,
            "csrf_token": _public_csrf_token(client),
        },
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert response.headers["location"] == "/"
    assert "session_id" in response.cookies


def test_production_fails_to_start_if_demo_mode_enabled():
    """Mục tiêu: Ngăn chặn tuyệt đối việc bật DEMO_MODE trên môi trường production.

    Kịch bản:
        1. Thiết lập biến môi trường DEMO_MODE=true và ENV=production.
        2. Kiểm tra ngoại lệ RuntimeError được ném ra để chặn khởi động.
    """
    env = os.environ.copy()
    env["DEMO_MODE"] = "true"
    env["ENV"] = "production"
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "DEMO_MODE cannot be enabled in production" in (result.stdout + result.stderr)


def test_production_fails_to_start_without_managed_auth_secret():
    """Production may not silently generate a new CSRF signing secret."""
    env = os.environ.copy()
    env["DEMO_MODE"] = "false"
    env["ENV"] = "production"
    env.pop("AUTH_SECRET_KEY", None)
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "AUTH_SECRET_KEY must contain at least 32 characters" in (
        result.stdout + result.stderr
    )


def test_production_starts_with_managed_secret_and_persistent_database(tmp_path):
    """A complete production auth configuration passes startup validation."""
    env = os.environ.copy()
    env["DEMO_MODE"] = "false"
    env["ENV"] = "production"
    env["AUTH_SECRET_KEY"] = "production-test-secret-that-is-long-enough-2026"
    env["AUTH_DB_PATH"] = str(tmp_path / "production-auth.sqlite3")
    env["WEBAUTHN_RP_ID"] = "nem.example.com"
    env["WEBAUTHN_ORIGINS"] = "https://nem.example.com"
    result = subprocess.run(
        [sys.executable, "-c", "import app.main"],
        cwd=Path(__file__).resolve().parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "production-auth.sqlite3").is_file()


def test_signin_page_bilingual_vi_and_en_defaults(client):
    """Ensure /login translates labels and macro strings for vi while keeping en defaults."""
    res_en = client.get("/login")
    assert res_en.status_code == 200
    for expected_en in (
        "Sign in",
        "Password",
        "Show password",
        "Caps Lock is on",
        "Keep me signed in (8h shift)",
        "Forgot credentials?",
        "Demo accounts",
        "All systems operational",
    ):
        assert expected_en in res_en.text
    assert "Đăng nhập" not in res_en.text

    client.cookies.set("nem_lang", "vi")
    res_vi = client.get("/login")
    assert res_vi.status_code == 200
    assert '<html lang="vi"' in res_vi.text
    for expected_vi in (
        "Đăng nhập",
        "Tên đăng nhập",
        "Mật khẩu",
        "Hiện mật khẩu",
        "Đang bật Caps Lock",
        "Duy trì đăng nhập (ca trực 8 giờ)",
        "Quên thông tin đăng nhập?",
        "Tài khoản demo",
        "Mọi hệ thống hoạt động bình thường",
    ):
        assert expected_vi in res_vi.text


def test_invalid_credential_vi_anti_enumeration(client):
    """Failed login in vi must return identical generic Vietnamese feedback for any unknown or wrong credentials."""
    client.cookies.set("nem_lang", "vi")
    token = _public_csrf_token(client)

    htmx_wrong_pwd = client.post(
        "/login",
        data={"username": "admin", "password": "wrong-password-123", "csrf_token": token},
        headers={"HX-Request": "true"},
    )
    htmx_unknown_user = client.post(
        "/login",
        data={
            "username": "no.such.user.xyz",
            "password": "wrong-password-123",
            "csrf_token": token,
        },
        headers={"HX-Request": "true"},
    )
    assert htmx_wrong_pwd.status_code == 422
    assert htmx_unknown_user.status_code == 422
    assert "Tên đăng nhập hoặc mật khẩu không đúng." in htmx_wrong_pwd.text
    assert htmx_wrong_pwd.text == htmx_unknown_user.text
    assert "no.such.user.xyz" not in htmx_unknown_user.text
    assert "Incorrect username or password." not in htmx_wrong_pwd.text

    page_unknown = client.post(
        "/login",
        data={
            "username": "no.such.user.xyz",
            "password": "wrong-password-123",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert page_unknown.status_code == 422
    assert "Tên đăng nhập hoặc mật khẩu không đúng." in page_unknown.text
    assert "Đăng nhập" in page_unknown.text


def test_dashboard_signin_modal_and_pwa_prompt_bilingual(client):
    """Authenticated dashboard shell translates signin_modal and pwa_prompt under nem_lang=vi."""
    csrf = _public_csrf_token(client)
    login_res = client.post(
        "/api/auth/login",
        data={"username": "admin", "password": "vnpt-nem-2026", "csrf_token": csrf},
    )
    assert login_res.status_code == 200

    res_en = client.get("/")
    assert res_en.status_code == 200
    assert "Quick Demo Fill" in res_en.text
    assert "Install Network Event Management on iPhone" in res_en.text
    assert "Got it" in res_en.text

    client.cookies.set("nem_lang", "vi")
    res_vi = client.get("/")
    assert res_vi.status_code == 200
    assert "Điền nhanh Demo" in res_vi.text
    assert "Cài đặt Network Event Management trên iPhone" in res_vi.text
    assert "Đã hiểu" in res_vi.text
    assert "Để sau" in res_vi.text
