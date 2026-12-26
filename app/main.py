"""Admin web UI, API and WebSocket entry point."""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets

from aiohttp import WSMsgType, web

import bark
import config
import schools
import totp
from browser import RemoteBrowser
from net import net
from proxy import ProxyServer
from vpn import VPNManager
from wg import wireguard

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
log = logging.getLogger("main")

WEB_PORT = int(os.environ.get("WEB_PORT", 8000))
HTTP_PROXY_PORT = int(os.environ.get("HTTP_PROXY_PORT", 8080))
SOCKS_PROXY_PORT = int(os.environ.get("SOCKS_PROXY_PORT", 1080))
STATIC = os.path.join(os.path.dirname(__file__), "static")
COOKIE = "c2p_session"


def _versioned(html):
    """Add a content hash to the static URLs, so browsers and CDNs don't serve old files after an update."""
    for name in ("app.js", "style.css"):
        with open(os.path.join(STATIC, name), "rb") as f:
            html = html.replace(f"/static/{name}", f"/static/{name}?v={hashlib.sha256(f.read()).hexdigest()[:8]}")
    return html


ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
if not ADMIN_PASSWORD:
    ADMIN_PASSWORD = secrets.token_urlsafe(12)
    log.warning("ADMIN_PASSWORD is not set. Generated a one-off admin password: %s", ADMIN_PASSWORD)

clients = set()


async def broadcast(msg):
    data = json.dumps(msg)
    for ws in list(clients):
        try:
            await ws.send_str(data)
        except Exception:
            clients.discard(ws)


browser = RemoteBrowser(os.path.join(config.DATA_DIR, "browser-profile"), broadcast)
vpn = VPNManager(broadcast, browser)


# ---------------- admin login ----------------
def _session_token():
    """Derived from the password and a per-install key: survives restarts, and changing the password logs everyone out."""
    key_path = os.path.join(config.DATA_DIR, ".secret")
    if not os.path.exists(key_path):
        os.makedirs(config.DATA_DIR, exist_ok=True)
        with open(key_path, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(key_path, 0o600)
    with open(key_path) as f:
        key = f.read().strip()
    return hmac.new(key.encode(), ADMIN_PASSWORD.encode(), hashlib.sha256).hexdigest()


SESSION_TOKEN = _session_token()


@web.middleware
async def auth_mw(request, handler):
    if request.path == "/login" or request.path.startswith("/static/"):
        return await handler(request)
    if hmac.compare_digest(request.cookies.get(COOKIE, ""), SESSION_TOKEN):
        return await handler(request)
    if request.path.startswith("/api") or request.path == "/ws":
        raise web.HTTPUnauthorized()
    raise web.HTTPFound("/login")


LOGIN_HTML = _versioned("""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>cisco2proxy sign in</title>
<link rel="stylesheet" href="/static/style.css"><body class="login-page">
<form method="post" class="login-card"><h1>cisco2proxy</h1>{err}
<label>Admin password<input type="password" name="password" autofocus autocomplete="current-password"></label>
<button class="btn primary" type="submit">Sign in</button></form></body></html>""")


async def login_page(request):
    if request.method == "POST":
        form = await request.post()
        if hmac.compare_digest(str(form.get("password", "")).encode(), ADMIN_PASSWORD.encode()):
            resp = web.HTTPFound("/")
            resp.set_cookie(COOKIE, SESSION_TOKEN, httponly=True, samesite="Strict", max_age=30 * 86400)
            raise resp
        await asyncio.sleep(1)
        return web.Response(text=LOGIN_HTML.format(err='<p class="error">Wrong password.</p>'),
                            content_type="text/html")
    return web.Response(text=LOGIN_HTML.format(err=""), content_type="text/html")


async def logout(request):
    resp = web.HTTPFound("/login")
    resp.del_cookie(COOKIE)
    raise resp


# ---------------- API ----------------
async def index(request):
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
        return web.Response(text=_versioned(f.read()), content_type="text/html", headers={"Cache-Control": "no-cache"})


async def get_config(request):
    return web.json_response({"config": config.public(), "schools": schools.public()})


async def post_config(request):
    try:
        config.update(await request.json())
    except (ValueError, TypeError) as e:
        return web.json_response({"error": str(e)}, status=400)
    cfg = config.get()
    await net.set_fallback(cfg["fallback_direct"])
    await wireguard.apply()
    await broadcast(vpn.status())
    msg = "Saved" + (". Takes effect on the next reconnect." if vpn.desired else ".")
    return web.json_response({"ok": True, "message": msg, "config": config.public()})


async def get_status(request):
    return web.json_response(vpn.status())


async def post_connect(request):
    try:
        await vpn.start()
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"ok": True})


async def post_disconnect(request):
    await vpn.stop()
    return web.json_response({"ok": True})


def _secret_or_saved(value, field):
    return config.get()[field] if (not value or value == config.MASK) else value


async def post_totp(request):
    body = await request.json() if request.can_read_body else {}
    secret = _secret_or_saved(body.get("secret", ""), "totp_secret")
    if not secret:
        return web.json_response({"error": "No TOTP secret set"}, status=400)
    try:
        code, remaining, period = totp.now(secret)
    except Exception:
        return web.json_response({"error": "Not a valid secret (expected base32 or an otpauth:// URI)"}, status=400)
    return web.json_response({"code": code, "remaining": remaining, "period": period})


async def post_bark_test(request):
    body = await request.json() if request.can_read_body else {}
    url = _secret_or_saved(body.get("bark_url", ""), "bark_url")
    if not url:
        return web.json_response({"error": "No Bark URL set"}, status=400)
    try:
        await bark.push(url, "cisco2proxy test", "If you can read this, Bark is set up correctly.")
    except Exception as e:
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"ok": True})


async def get_wg(request):
    return web.json_response(await wireguard.status())


async def post_wg_peer(request):
    body = await request.json() if request.can_read_body else {}
    try:
        peer_id = await wireguard.add_peer(str(body.get("name", "")))
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"ok": True, "id": peer_id})


async def delete_wg_peer(request):
    await wireguard.delete_peer(request.match_info["id"])
    return web.json_response({"ok": True})


async def get_wg_peer_config(request):
    try:
        return web.json_response(await wireguard.client_config(request.match_info["id"], request.url.host))
    except KeyError:
        raise web.HTTPNotFound()


async def ws_handler(request):
    ws = web.WebSocketResponse(heartbeat=30, max_msg_size=4 * 1024 * 1024)
    await ws.prepare(request)
    clients.add(ws)
    await ws.send_json(vpn.status())
    await ws.send_json({"type": "logs", "items": list(vpn.logs)})
    if browser.logging_in:
        await ws.send_json({"type": "browser", "active": True, "url": browser.page.url if browser.page else ""})
        if browser.last_frame:
            await ws.send_json({"type": "frame", "data": browser.last_frame})
    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    await browser.handle_input(json.loads(msg.data))
                except (ValueError, KeyError, TypeError):
                    pass
    finally:
        clients.discard(ws)
    return ws


async def on_startup(app):
    config.load()
    cfg = config.get()
    net.fallback_direct = cfg["fallback_direct"]
    await net.init()
    await wireguard.apply()
    await ProxyServer(config.get, lambda: vpn.state == "connected").start(HTTP_PROXY_PORT, SOCKS_PROXY_PORT)
    if cfg["auto_connect"] and cfg["server"]:
        try:
            await vpn.start()
        except ValueError as e:
            log.warning("auto connect skipped: %s", e)


async def on_cleanup(app):
    await vpn.stop()
    await wireguard.stop()


def make_app():
    app = web.Application(middlewares=[auth_mw])
    app.router.add_get("/", index)
    app.router.add_route("*", "/login", login_page)
    app.router.add_post("/logout", logout)
    app.router.add_static("/static", STATIC)
    app.router.add_get("/api/config", get_config)
    app.router.add_post("/api/config", post_config)
    app.router.add_get("/api/status", get_status)
    app.router.add_post("/api/connect", post_connect)
    app.router.add_post("/api/disconnect", post_disconnect)
    app.router.add_post("/api/totp", post_totp)
    app.router.add_post("/api/bark/test", post_bark_test)
    app.router.add_get("/api/wg", get_wg)
    app.router.add_post("/api/wg/peers", post_wg_peer)
    app.router.add_delete("/api/wg/peers/{id}", delete_wg_peer)
    app.router.add_get("/api/wg/peers/{id}/config", get_wg_peer_config)
    app.router.add_get("/ws", ws_handler)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    web.run_app(make_app(), port=WEB_PORT, access_log=None)
