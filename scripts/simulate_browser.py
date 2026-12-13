#!/usr/bin/env python
"""通过 NUTEX 代理模拟"操作员在浏览器里正常操作目标站点"。

注意：urllib 在 Windows 上会自动绕过 localhost 的代理设置，
所以这里直接用 http.client 发标准 forward-proxy 请求（绝对 URI），
这才是浏览器配了代理后真正发出的报文格式。
"""
import http.client
import random
import sys
import time
from urllib.parse import urlparse

PROXY = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:8899"
BASE = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:18080"

ph, _, pp = PROXY.partition(":")
PROXY_HOST, PROXY_PORT = ph, int(pp or 8899)


def post(url: str, body: str, cookie: str = "") -> bool:
    conn = http.client.HTTPConnection(PROXY_HOST, PROXY_PORT, timeout=6)
    try:
        h = {
            "Host": urlparse(url).netloc,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        if cookie:
            h["Cookie"] = cookie
        conn.request("POST", url, body=body, headers=h)
        r = conn.getresponse()
        r.read()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def get(url: str, cookie: str = "") -> bool:
    conn = http.client.HTTPConnection(PROXY_HOST, PROXY_PORT, timeout=6)
    try:
        h = {
            "Host": urlparse(url).netloc,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
            "Accept": "*/*",
        }
        if cookie:
            h["Cookie"] = cookie
        conn.request("GET", url, headers=h)
        r = conn.getresponse()
        r.read()
        return True
    except Exception:
        return False
    finally:
        conn.close()


# 两个账号：资源 1-3 属于 A，4-6 属于 B
ROLES = {"A": "sid=AAAA1111", "B": "sid=BBBB2222"}

urls = []
for i in range(120):
    urls.append(f"{BASE}/user/{random.randint(1000, 99999)}/invoice/{random.randint(1, 9)}{i:04x}")
for i in range(20):
    urls.append(f"{BASE}/product?id={random.randint(1, 50)}")
for i in range(10):
    urls.append(f"{BASE}/search?q=widget{i}")
for i in range(6):
    urls.append(f"{BASE}/random?ts={int(time.time() * 1000)}{i}")
urls += [
    f"{BASE}/api/v1/user/list?uid=1",
    f"{BASE}/redirect?next=/home",
    f"{BASE}/static/app.js",
    f"{BASE}/static/logo.png",
]

ok = 0
total = 0
for u in urls:
    total += 1
    if get(u):
        ok += 1

# 两个角色各访问一次自己的发票 + 一次对方的（越权探测素材）
for role, cookie in ROLES.items():
    ids = [1, 2, 3] if role == "A" else [4, 5, 6]
    for n in ids:
        total += 1
        if get(f"{BASE}/api/invoice?id={n}", cookie):
            ok += 1

# 业务流：下单 → 查状态（pay 会被策略拦，不发）
for role, cookie in ROLES.items():
    total += 1
    if post(f"{BASE}/order/create", "item=1&price=100&qty=1", cookie):
        ok += 1
    total += 1
    if get(f"{BASE}/order/status?order_id=1001", cookie):
        ok += 1

print(f"模拟浏览器操作完成：{ok}/{total} 条请求经代理发出（含 {len(ROLES)} 个身份与业务流）")
