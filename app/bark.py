"""Bark push notifications. bark_url is the address the Bark app shows, e.g. https://api.day.app/yourkey"""
from urllib.parse import quote

import aiohttp


async def push(bark_url, title, body):
    if not bark_url:
        return False
    url = f"{bark_url.rstrip('/')}/{quote(title, safe='')}/{quote(body, safe='')}"
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
        async with s.get(url, params={"group": "cisco2proxy", "level": "timeSensitive"}) as r:
            if r.status != 200:
                raise RuntimeError(f"Bark returned HTTP {r.status}: {(await r.text())[:200]}")
    return True
