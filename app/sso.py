"""AnyConnect SAML (sso-v2) login. The resulting webvpn cookie is passed to openconnect --cookie-on-stdin.

Flow:
1. POST a config-auth "init" that advertises single-sign-on-v2
2. The server answers with the sso-v2-login URL and the name of the token cookie
3. The remote browser opens the login URL and the user completes any IdP login in the web UI
4. Once the token cookie shows up in the browser, POST an "auth-reply" to trade it for a session token
"""
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlparse
from xml.sax.saxutils import escape

import aiohttp

AC_VERSION = "4.7.00136"
USER_AGENT = f"AnyConnect Linux_64 {AC_VERSION}"
HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "*/*",
    "Accept-Encoding": "identity",
    "X-Transcend-Version": "1",
    "X-Aggregate-Auth": "1",
    "X-Support-HTTP-Auth": "true",
    "Content-Type": "application/x-www-form-urlencoded",
}


class SSOError(Exception):
    pass


def normalize_url(server):
    server = server.strip()
    if "://" not in server:
        server = "https://" + server
    return server


def _init_xml(url, group):
    group_select = f"<group-select>{escape(group)}</group-select>" if group else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<config-auth client="vpn" type="init" aggregate-auth-version="2">'
        f'<version who="vpn">{AC_VERSION}</version>'
        '<device-id>linux-64</device-id>'
        f'{group_select}<group-access>{escape(url)}</group-access>'
        '<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>'
        '</config-auth>'
    )


def _reply_xml(opaque, token):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<config-auth client="vpn" type="auth-reply" aggregate-auth-version="2">'
        f'<version who="vpn">{AC_VERSION}</version>'
        '<device-id>linux-64</device-id>'
        '<session-token/><session-id/>'
        f'{opaque}'
        f'<auth><sso-token>{escape(token)}</sso-token></auth>'
        '</config-auth>'
    )


def _parse(text):
    try:
        return ET.fromstring(text.strip().encode())
    except ET.ParseError:
        raise SSOError(f"server did not answer with AnyConnect XML: {text[:200]!r}")


def _message(root):
    msgs = [e.text.strip() for e in root.iter() if e.tag in ("message", "error") and e.text and e.text.strip()]
    return "; ".join(msgs)


async def authenticate(server, group, run_browser_login, log):
    """Return (server URL to connect to, session cookie).
    run_browser_login(login_url, final_url, cookie_names, error_cookie_name) -> token"""
    url = normalize_url(server)
    async with aiohttp.ClientSession(headers=HEADERS, timeout=aiohttp.ClientTimeout(total=30)) as s:
        await log(f"SSO: asking {url} how to log in")
        # Servers often redirect to a load-balanced host. Re-send the POST there (aiohttp would turn it into a GET).
        for _ in range(5):
            async with s.post(url, data=_init_xml(url, group), allow_redirects=False) as r:
                if r.status in (301, 302, 303, 307, 308) and "Location" in r.headers:
                    url = urljoin(url, r.headers["Location"])
                    await log(f"SSO: redirected to {url}")
                    continue
                final_url = str(r.url)
                root = _parse(await r.text())
                break
        else:
            raise SSOError("too many redirects")

        auth = root.find("auth")
        login_url = auth.findtext("sso-v2-login") if auth is not None else None
        if not login_url:
            groups = [o.text for o in root.iter("option") if o.text]
            hint = f" Available groups: {', '.join(groups)}." if groups else ""
            raise SSOError(f"server does not offer web login (SSO) here.{hint} {_message(root)}".strip())
        final = auth.findtext("sso-v2-login-final") or ""
        names = [auth.findtext("sso-v2-token-cookie-name") or "acSamlv2Token"]
        err_name = auth.findtext("sso-v2-error-cookie-name") or "acSamlv2Error"

        opaque_el = root.find("opaque")
        opaque = ET.tostring(opaque_el, encoding="unicode") if opaque_el is not None else ""

        token = await run_browser_login(login_url, final, names, err_name)

        await log("SSO: got the login token, exchanging it for a session cookie")
        async with s.post(final_url, data=_reply_xml(opaque, token), allow_redirects=False) as r:
            root = _parse(await r.text())
        cookie = root.findtext("session-token")
        if root.get("type") != "complete" or not cookie:
            raise SSOError(f"server rejected the login token: {_message(root) or root.get('type')}")
        p = urlparse(final_url)
        return f"{p.scheme}://{p.netloc}{p.path}", cookie
