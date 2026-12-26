"""Schools whose web login is filled in automatically: username and password, then Duo.

A school's login is used when the server address is in its domain. The password is only ever typed into the
school's own sign-in page (idp_host), and bypass codes only into Duo's pages. Any other page is left for a person.

Duo step: with bypass codes stored, one is used up (each works once) and this browser is marked as trusted,
so Duo should not ask again for a while. Without codes, Duo's push goes to the phone and has to be approved there.

To add a school: subclass SchoolLogin, fill in its attributes and add it to SCHOOLS. The admin page picks it
up from there. If its sign-in page needs more than a form with two fields, override _sign_in().
"""
import re
import time
from urllib.parse import urlsplit

import config
from sso import normalize_url

DUO_DOMAIN = ".duosecurity.com"
CODE_TIMEOUT = 20  # seconds Duo gets to accept a code
CLICK_TIMEOUT = 3000  # ms


class LoginRejected(Exception):
    """The password or code was refused. Trying again could lock the account or waste codes."""


class SchoolLogin:
    """One login. step() is called repeatedly and does whatever the current page needs next."""

    name = ""      # shown in the address list on the admin page
    server = ""    # VPN address
    domain = ""    # servers in this domain use this login
    idp_host = ""  # the sign-in page, the only place the password is typed into
    username_field = password_field = submit_button = ""  # CSS selectors on that page

    def __init__(self, username, password, log):
        self.username, self.password, self.log = username, password, log
        self.last_action = time.monotonic()
        self.needs_push = False
        self._password_sent = False
        self._code_sent_at = None

    async def step(self, page):
        url = urlsplit(page.url)
        host = url.hostname or ""
        if url.scheme != "https":
            return
        if host == self.idp_host:
            await self._sign_in(page)
        elif host.endswith(DUO_DOMAIN):
            await self._duo(page)

    async def _sign_in(self, page):
        password = page.locator(self.password_field)
        if not (self.username and self.password) or not await password.is_visible():
            return
        # The page we already submitted stays up until the answer arrives. A new one means it was refused.
        if await page.evaluate("window.c2pSubmitted === true"):
            return
        if self._password_sent:
            raise LoginRejected(f"{self.name} did not accept the username or password. Not retrying, so the account does not get locked")
        await page.locator(self.username_field).fill(self.username, timeout=CLICK_TIMEOUT)
        await password.fill(self.password, timeout=CLICK_TIMEOUT)
        await page.evaluate("window.c2pSubmitted = true")
        self._password_sent = True
        self.last_action = time.monotonic()
        await self.log(f"{self.name}: filled in the username and password")
        await page.locator(self.submit_button).click(timeout=CLICK_TIMEOUT, no_wait_after=True)

    async def _duo(self, page):
        trust = page.get_by_role("button", name="Yes, this is my device")
        if await trust.is_visible():
            self.last_action = time.monotonic()
            return await trust.click(timeout=CLICK_TIMEOUT, no_wait_after=True)

        entry = page.get_by_role("textbox").first
        on_bypass_page = await entry.is_visible() and await page.get_by_text(re.compile("bypass code", re.I)).count()
        if self._code_sent_at:
            if on_bypass_page and time.monotonic() - self._code_sent_at > CODE_TIMEOUT:
                raise LoginRejected("Duo did not accept the bypass code. Not trying another one by itself; "
                                    "check the codes, then connect again")
            return
        if not config.bypass_codes():
            self.needs_push = True
            return
        if on_bypass_page:
            verify = page.get_by_role("button", name="Verify")
            if not await verify.is_visible():
                return
            code, left = config.take_bypass_code()  # removed from the settings first, so it is never sent twice
            self._code_sent_at = self.last_action = time.monotonic()
            await self.log(f"Duo: using a bypass code, {left} left")
            await entry.fill(code, timeout=CLICK_TIMEOUT)
            return await verify.click(timeout=CLICK_TIMEOUT, no_wait_after=True)
        for name in (re.compile("bypass code", re.I), re.compile("other options", re.I)):
            for role in ("link", "button"):
                target = page.get_by_role(role, name=name).first
                if await target.is_visible():
                    return await target.click(timeout=CLICK_TIMEOUT, no_wait_after=True)


class UToronto(SchoolLogin):
    name = "University of Toronto"
    server = "general.vpn.utoronto.ca"
    domain = "utoronto.ca"
    idp_host = "idpz.utorauth.utoronto.ca"
    username_field = "input[name=j_username]"
    password_field = "input[name=j_password]"
    submit_button = "button[name=_eventId_proceed]"


SCHOOLS = [UToronto]


def for_server(server):
    """The school login for this server address, or None."""
    host = urlsplit(normalize_url(server)).hostname or ""
    return next((s for s in SCHOOLS if host == s.domain or host.endswith("." + s.domain)), None)


def public():
    """The list for the admin page."""
    return [{"name": s.name, "server": s.server, "domain": s.domain} for s in SCHOOLS]
