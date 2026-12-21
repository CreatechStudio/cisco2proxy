"""Fake AnyConnect SAML (sso-v2) server with a home-made "IdP" login page, for testing the web-login flow.

It only does the authentication part: it hands out a session cookie but has no tunnel, so openconnect fails
right after login. That is expected. Login: any username, password "pw".

    docker run --rm --network c2p-test --name c2p-fake-sso -v $PWD/test:/test cisco2proxy python /test/fake_sso.py
"""
import xml.etree.ElementTree as ET

from aiohttp import web

TOKEN = "saml-token-123"
BASE = "http://c2p-fake-sso:9000"

LOGIN_PAGE = """<!doctype html><title>Example University sign in</title>
<body style="font-family:sans-serif;max-width:360px;margin:80px auto">
<h2>Example University</h2><p>Sign in with your campus ID</p>
<form method="post"><p><input name="user" placeholder="Campus ID" style="width:100%;padding:8px"></p>
<p><input name="pw" type="password" placeholder="Password" style="width:100%;padding:8px"></p>
<p><button style="padding:8px 20px">Sign in</button></p>{err}</form></body>"""


async def vpn(request):
    root = ET.fromstring(await request.read())
    if root.get("type") == "init":
        return web.Response(content_type="text/xml", text=f"""<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>FAKE</tunnel-group></opaque>
<auth id="main"><title>Login</title><message>Complete the login in the browser.</message>
<sso-v2-login>{BASE}/idp/login</sso-v2-login><sso-v2-login-final>{BASE}/final</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
<sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>
<form><input type="sso" name="sso-token"></input></form></auth></config-auth>""")
    token = root.findtext("auth/sso-token")
    assert root.find("opaque") is not None, "opaque missing"
    if token != TOKEN:
        return web.Response(content_type="text/xml", text='<config-auth client="vpn" type="auth-request">'
                            '<auth id="main"><error>bad token</error></auth></config-auth>')
    return web.Response(content_type="text/xml", text='<?xml version="1.0"?><config-auth client="vpn" '
                        'type="complete"><auth id="success"/><session-token>fake-session-cookie</session-token>'
                        '</config-auth>')


async def idp_login(request):
    if request.method == "POST":
        form = await request.post()
        if form.get("pw") == "pw":
            resp = web.HTTPFound("/final")
            resp.set_cookie("acSamlv2Token", TOKEN)
            raise resp
        return web.Response(content_type="text/html", text=LOGIN_PAGE.format(err="<p style='color:red'>Wrong password</p>"))
    return web.Response(content_type="text/html", text=LOGIN_PAGE.format(err=""))


async def final(request):
    return web.Response(content_type="text/html", text="<p>Login complete, you can close this window.</p>")


app = web.Application()
app.router.add_post("/", vpn)
app.router.add_route("*", "/idp/login", idp_login)
app.router.add_get("/final", final)
web.run_app(app, port=9000)
