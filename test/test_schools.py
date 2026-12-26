"""Runs the school autofill in the real Chromium against fake copies of the U of T and Duo pages.

    docker run --rm --network none -v $PWD/test:/test cisco2proxy python /test/test_schools.py
"""
import asyncio
import os
import sys
import tempfile
from urllib.parse import parse_qs

os.environ["DATA_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, "/app")
import config
import schools
from browser import BrowserLoginError, RemoteBrowser
from schools import LoginRejected, UToronto

schools.CODE_TIMEOUT = 2
IDP = "https://idpz.utorauth.utoronto.ca/idp"
DUO = "https://api-1234.duosecurity.com/frame/prompt"

IDP_PAGE = """<form method="post"><input name="j_username"><input name="j_password" type="password">
<button type="submit" name="_eventId_proceed">log in</button></form>"""
DUO_PAGE = """<div id="a"><h1>Check for a Duo Push</h1><a href="#" onclick="show('b')">Other options</a></div>
<div id="b" hidden><a href="#">Duo Push</a><a href="#" onclick="show('c')">Bypass code</a></div>
<div id="c" hidden><h1>Enter your bypass code</h1><input type="text"><button onclick="verify()">Verify</button></div>
<div id="d" hidden><h1>Is this your device?</h1><button onclick="location='/done'">Yes, this is my device</button></div>
<script>
function show(id) { for (const e of document.querySelectorAll('div')) e.hidden = e.id !== id }
async function verify() {
  const r = await fetch('/verify', {method: 'POST', body: document.querySelector('input').value});
  if ((await r.text()) === 'ok') show('d');
}
</script>"""


async def run(password="pw", codes="", start=IDP, timeout=6, autofill=True):
    config.load()
    config.update({"bypass_codes": codes})
    seen = {"passwords": [], "codes": [], "manual": [], "logs": []}

    async def noop(*_):
        pass

    async def log(msg):
        seen["logs"].append(msg)

    async def manual(push):
        seen["manual"].append(push)

    async def handle(route):
        req = route.request
        html = lambda body, **kw: route.fulfill(content_type="text/html", body=body, **kw)
        if req.url.startswith(IDP) and req.method == "POST":
            form = parse_qs(req.post_data)
            seen["passwords"].append((form["j_username"][0], form["j_password"][0]))
            await asyncio.sleep(1.5)  # a slow answer must not look like a refusal
            if form["j_password"][0] == "pw":
                return await html(f"<script>location='{DUO}'</script>")
            return await html(IDP_PAGE)
        if req.url.endswith("/verify"):
            seen["codes"].append(req.post_data)
            return await html("ok" if req.post_data == "111111111" else "no")
        if req.url.endswith("/done"):
            return await html("done", headers={"Set-Cookie": "acSamlv2Token=tok; Path=/"})
        await html(DUO_PAGE if req.url.startswith(DUO) else IDP_PAGE)

    browser = RemoteBrowser(tempfile.mkdtemp(), noop)
    await browser._ensure()
    await browser.ctx.route("**/*", handle)
    try:
        seen["result"] = await browser.login(start, "", ["acSamlv2Token"], "acSamlv2Error", timeout, manual,
                                             UToronto("utorid", password, log) if autofill else None)
    except (LoginRejected, BrowserLoginError) as e:
        seen["result"] = type(e)
    seen["left"] = config.bypass_codes()
    return seen


async def main():
    r = await run(codes="111 111 111\n222222222", timeout=20)
    assert r["result"] == "tok" and r["passwords"] == [("utorid", "pw")], r
    assert r["codes"] == ["111111111"] and r["left"] == ["222222222"] and not r["manual"], r
    assert not any("111111111" in m or "pw" in m for m in r["logs"]), r
    print("ok  password + bypass code")

    r = await run()
    assert r["result"] is BrowserLoginError and r["manual"] == [True] and not r["codes"], r
    print("ok  no codes: waits for the push, notifies once")

    r = await run(password="wrong", codes="111111111", timeout=20)
    assert r["result"] is LoginRejected and len(r["passwords"]) == 1 and r["left"] == ["111111111"], r
    print("ok  wrong password: sent once, no code used")

    r = await run(codes="999999999\n111111111", timeout=20)
    assert r["result"] is LoginRejected and r["codes"] == ["999999999"] and r["left"] == ["111111111"], r
    print("ok  refused code: stops, second code kept")

    for url in ("https://idpz.utorauth.utoronto.ca.evil.test/idp", "https://evil-duosecurity.com/frame/prompt",
                "http://idpz.utorauth.utoronto.ca/idp"):
        r = await run(codes="111111111", start=url, timeout=3)
        assert r["result"] is BrowserLoginError and not r["passwords"] and not r["codes"], r
    print("ok  nothing is typed on other sites")

    r = await run(codes="111111111", start=DUO, timeout=3, autofill=False)
    assert r["result"] is BrowserLoginError and r["left"] == ["111111111"], r
    print("ok  servers without a school login are left alone, on Duo too")

    for server in ("general.vpn.utoronto.ca", "https://General.VPN.utoronto.ca/group", "utoronto.ca"):
        assert schools.for_server(server) is UToronto, server
    for server in ("vpn.example.edu", "evilutoronto.ca", "utoronto.ca.evil.test", "https://evil.test/utoronto.ca", ""):
        assert schools.for_server(server) is None, server
    print("ok  the server address picks the school")

    config.update({"bypass_codes": "1\n2"})
    config.update({"bypass_codes": config.MASK})
    assert config.bypass_codes() == ["1", "2"]
    config.update({"bypass_codes": config.MASK + "\n3"})
    assert config.bypass_codes() == ["1", "2", "3"] and config.public()["bypass_codes"] == config.MASK
    print("ok  codes are masked, and new ones are added below the mask")


asyncio.run(main())
