"""Remote Chromium inside the container. Its screen is streamed to the web UI with a CDP screencast,
and clicks and keystrokes from the web UI are sent back to it.

It uses a persistent profile (/data/browser-profile), so IdP "remember me" cookies survive restarts.
The browser only runs during a login and is closed right after, to free its memory. Session cookies
(which Chromium does not write to the profile) are kept in memory and put back at the next launch, so if
the IdP session is still valid when the VPN reconnects, the login finishes by itself with no one at the
keyboard.
"""
import asyncio
import logging
import os
import time

from playwright.async_api import Error as PlaywrightError, async_playwright

log = logging.getLogger("browser")

VIEWPORT = {"width": 1280, "height": 800}
CHROME_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/136.0.0.0 Safari/537.36")
SPECIAL_KEYS = {
    "Enter", "Backspace", "Tab", "Escape", "Delete", "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown",
    "Home", "End", "PageUp", "PageDown",
}


class BrowserLoginError(Exception):
    pass


class RemoteBrowser:
    def __init__(self, profile_dir, broadcast):
        self.profile_dir = profile_dir
        self.broadcast = broadcast  # async fn(dict)
        self._pw = None
        self.ctx = None
        self.page = None
        self._cdp = None
        self.last_frame = None
        self.logging_in = False
        self._lock = asyncio.Lock()
        self._session_cookies = []  # cookies with no expiry, carried over from the last browser run

    # ---------- lifecycle ----------
    async def _ensure(self):
        if self.ctx:
            return
        os.makedirs(self.profile_dir, exist_ok=True)
        for f in ("SingletonLock", "SingletonCookie", "SingletonSocket"):  # stale locks left by an unclean container stop
            try:
                os.remove(os.path.join(self.profile_dir, f))
            except FileNotFoundError:
                pass
        if not self._pw:
            self._pw = await async_playwright().start()
        self.ctx = await self._pw.chromium.launch_persistent_context(
            self.profile_dir, headless=True, viewport=VIEWPORT, user_agent=CHROME_UA,
            locale="en-US", args=["--disable-blink-features=AutomationControlled", "--disable-dev-shm-usage"],
        )
        self.ctx.on("page", lambda p: asyncio.ensure_future(self._attach(p)))
        self.ctx.on("close", lambda _: self._on_ctx_closed())
        if self._session_cookies:
            try:
                await self.ctx.add_cookies(self._session_cookies)
            except Exception as e:
                log.warning("could not restore session cookies: %r", e)
        page = self.ctx.pages[0] if self.ctx.pages else await self.ctx.new_page()
        await self._attach(page)

    async def close(self):
        ctx, pw = self.ctx, self._pw
        self.ctx = self._pw = self.page = self._cdp = None
        self.last_frame = None
        if ctx:
            try:
                self._session_cookies = [c for c in await ctx.cookies() if c.get("expires", -1) == -1]
            except Exception as e:
                log.warning("could not save session cookies: %r", e)
        try:
            if ctx:
                await ctx.close()
            if pw:
                await pw.stop()
        except Exception as e:  # e.g. the browser already crashed
            log.warning("error closing browser: %r", e)
        await self.broadcast({"type": "browser", "active": False})

    def _on_ctx_closed(self):
        if self.ctx is not None:  # crashed; reset so the next login starts a new one
            log.warning("browser exited unexpectedly")
            self.ctx = self.page = self._cdp = None

    async def _attach(self, page):
        """Stream this tab (popups take over the stream, and it falls back when they close)."""
        if page is self.page:
            return
        if self._cdp:
            try:
                await self._cdp.detach()
            except Exception:
                pass
        self.page = page
        page.on("close", lambda p: asyncio.ensure_future(self._on_close(p)))
        page.on("framenavigated", lambda f: asyncio.ensure_future(self._on_nav(f)))
        cdp = await self.ctx.new_cdp_session(page)
        self._cdp = cdp

        def on_frame(params):
            asyncio.ensure_future(self._frame(cdp, params))

        cdp.on("Page.screencastFrame", on_frame)
        await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 70, "everyNthFrame": 1,
                                                "maxWidth": VIEWPORT["width"], "maxHeight": VIEWPORT["height"]})

    async def _on_close(self, page):
        if self.ctx and page is self.page:
            rest = [p for p in self.ctx.pages if not p.is_closed()]
            if rest:
                await self._attach(rest[-1])

    async def _on_nav(self, frame):
        if self.page and frame == self.page.main_frame:
            await self.broadcast({"type": "browser", "active": self.logging_in, "url": frame.url})

    async def _frame(self, cdp, params):
        try:
            await cdp.send("Page.screencastFrameAck", {"sessionId": params["sessionId"]})
        except Exception:
            return
        if cdp is not self._cdp:
            return
        self.last_frame = params["data"]
        if self.logging_in:
            await self.broadcast({"type": "frame", "data": self.last_frame})

    # ---------- login ----------
    async def login(self, login_url, final_url, cookie_names, err_name, timeout, on_manual_needed, autofill):
        """Open the SSO login page and wait for the server to set the token cookie. Returns the token.
        autofill, if any, is a schools.SchoolLogin; its step(page) is called on every round."""
        async with self._lock:
            await self._ensure()
            for n in cookie_names + [err_name]:  # drop the previous login's token so a stale value is never used
                await self.ctx.clear_cookies(name=n)
            self.logging_in = True
            try:
                await self.broadcast({"type": "browser", "active": True, "url": login_url})
                try:
                    await self.page.goto(login_url, wait_until="domcontentloaded", timeout=30000)
                except Exception as e:
                    raise BrowserLoginError(f"could not open the login page: {e}")
                start = time.monotonic()
                notified = False
                while True:
                    for c in await self.ctx.cookies():
                        if c["name"] in cookie_names and c["value"]:
                            return c["value"]
                        if c["name"] == err_name and c["value"]:
                            raise BrowserLoginError(f"server reported an SSO login error: {c['value']}")
                    if autofill:
                        try:
                            await autofill.step(self.page)
                        except PlaywrightError as e:  # e.g. the page navigated away meanwhile; look again next round
                            log.debug("autofill: %r", e)
                    elapsed = time.monotonic() - start
                    if elapsed > timeout:
                        raise BrowserLoginError(f"web login was not completed within {timeout} seconds")
                    # no progress by itself for 20 s, or Duo waits for the phone: a person has to act
                    idle = time.monotonic() - max(start, autofill.last_action if autofill else 0)
                    push = bool(autofill and autofill.needs_push)
                    if not notified and (push or idle > 20):
                        notified = True
                        await on_manual_needed(push)
                    await asyncio.sleep(0.5)
            finally:
                self.logging_in = False
                await self.close()  # nothing needs the browser until the next login

    # ---------- input from the web UI ----------
    async def handle_input(self, msg):
        page = self.page
        if not page or not self.logging_in:
            return
        t = msg.get("type")
        vw, vh = VIEWPORT["width"], VIEWPORT["height"]
        try:
            if t == "click":
                await page.mouse.click(msg["x"] * vw, msg["y"] * vh)
            elif t == "wheel":
                await page.mouse.move(msg["x"] * vw, msg["y"] * vh)
                await page.mouse.wheel(0, float(msg.get("dy", 0)))
            elif t == "key":
                key = msg["key"]
                mods = [m for m, on in (("Control", msg.get("ctrl") or msg.get("meta")), ("Alt", msg.get("alt")),
                                        ("Shift", msg.get("shift") and len(key) > 1)) if on]
                if len(key) == 1 and not mods:
                    await page.keyboard.type(key)
                elif key in SPECIAL_KEYS or (len(key) == 1 and mods):
                    await page.keyboard.press("+".join(mods + [key]))
            elif t == "text":
                await page.keyboard.insert_text(msg["text"])
            elif t == "reload":
                await page.reload()
            elif t == "back":
                await page.go_back()
        except Exception as e:
            log.debug("input forwarding failed: %r", e)
