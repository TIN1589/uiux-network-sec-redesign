"""
Convenience launcher for Network Event Management
Stack: FastAPI + Jinja2 + HTMX + Chart.js + Modern Vanilla CSS3 + Vanilla ES6+
"""

import os
import socket

import uvicorn


def get_lan_ip() -> str:
    """Retrieve the primary local IPv4 address for local network access."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


if __name__ == "__main__":
    lan_ip = get_lan_ip()
    host = os.getenv("HOST", "0.0.0.0").strip() or "0.0.0.0"
    port = int(os.getenv("PORT", "8000"))
    env = os.getenv("ENV", "development").strip().lower()
    reload_enabled = env != "production"
    forwarded_allow_ips = os.getenv("FORWARDED_ALLOW_IPS", "127.0.0.1").strip() or "127.0.0.1"
    print("=" * 70)
    print("  NETWORK EVENT MANAGEMENT (v2.4)")
    print("  Stack: Jinja2 + HTMX + Chart.js + Modern Vanilla CSS3 + Vanilla ES6+")
    print(f"  Bind Target:           http://{host}:{port}/")
    print(f"  Localhost (PC):        http://127.0.0.1:{port}/login")
    print(f"  Mobile / LAN (Wi-Fi):  http://{lan_ip}:{port}/login")
    if os.getenv("DEMO_MODE", "false").lower() in ("1", "true", "yes"):
        print("  Authentication:        Demo accounts enabled (non-production only)")
    else:
        print("  Authentication:        Persistent accounts (DEMO_MODE is off)")
        print("  Account management:    .venv\\Scripts\\python.exe scripts/manage_auth.py --help")
    print("=" * 70)
    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        reload=reload_enabled,
        proxy_headers=True,
        forwarded_allow_ips=forwarded_allow_ips,
    )

