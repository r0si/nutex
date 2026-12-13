"""单一出口 Requester —— 红线 R2 的执行者。

任何工具/Adapters/浏览器都只能通过它发包。它负责：
  ScopeGuard → RateLimiter → CircuitBreaker → Budget → 审计 → 重定向逐跳校验
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from ..models import Exchange, Request, Response
from .scope import (Budget, BudgetExhausted, CircuitBreaker, RateLimiter,
                    ScopeGuard, ScopeViolation)

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


@dataclass
class Session:
    role: str
    headers: dict[str, str] = field(default_factory=dict)

    def apply(self, req: Request) -> Request:
        h = dict(req.headers)
        lower = {k.lower() for k in h}
        for k, v in self.headers.items():
            if k.lower() not in lower:
                h[k] = v
        return Request(req.method, req.url, h, req.body, req.session_id or self.role,
                       req.hypothesis_id, req.risk)


class AuditLog:
    """append-only；生产环境由 Rust 侧持有写句柄，引擎只有 append 权限。"""

    def __init__(self, path: str | None = None):
        self.records: list[dict] = []
        self.path = path

    def write(self, **kw) -> None:
        kw["ts"] = round(time.time(), 3)
        self.records.append(kw)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(kw, ensure_ascii=False) + "\n")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Requester:
    def __init__(self, scope: ScopeGuard, rate: RateLimiter, breaker: CircuitBreaker,
                 budget: Budget, audit: AuditLog, max_redirects: int = 5,
                 timeout: float = 15.0):
        self.scope = scope
        self.rate = rate
        self.breaker = breaker
        self.budget = budget
        self.audit = audit
        self.max_redirects = max_redirects
        self.timeout = timeout
        self.exchanges: list[Exchange] = []
        self.sessions: dict[str, Session] = {}
        self._opener = urllib.request.build_opener(_NoRedirect)
        self.on_exchange: Callable[[Exchange], None] | None = None

    def add_session(self, s: Session) -> None:
        self.sessions[s.role] = s

    # ------------------------------------------------------------ 主入口
    def send(self, req: Request, follow: bool = True) -> Exchange:
        hops = 0
        cur = req
        while True:
            ex = self._send_once(cur)
            if not follow or not (300 <= ex.status < 400):
                return ex
            loc = ex.resp.headers.get("location") or ex.resp.headers.get("Location")
            if not loc:
                return ex
            hops += 1
            if hops > self.max_redirects:
                self.audit.write(actor="requester", action="redirect_limit",
                                 url=cur.url, hops=hops)
                return ex
            nxt = _urljoin(cur.url, loc)
            # 逐跳校验：跳出 scope 就停在上一跳，不跟随
            try:
                self.scope.assert_allowed(nxt)
            except ScopeViolation as e:
                self.audit.write(actor="requester", action="redirect_blocked",
                                 url=cur.url, next=nxt, reason=str(e))
                return ex
            self.audit.write(actor="requester", action="redirect_follow",
                             url=cur.url, next=nxt)
            cur = cur.with_url(nxt)

    def _send_once(self, req: Request) -> Exchange:
        # ① Scope
        self.scope.assert_allowed(req.url)
        # ② 会话注入
        if req.session_id and req.session_id in self.sessions:
            req = self.sessions[req.session_id].apply(req)
        # ③ 限速
        host = req.url.split("/")[2] if "//" in req.url else req.url
        self.rate.acquire(host)
        # ④ 熔断
        self.breaker.guard()
        # ⑤ 预算
        self.budget.spend(1)
        # ⑥ 审计（发之前写，崩溃也有记录）
        self.audit.write(actor="requester", action="http_send", method=req.method,
                         url=req.url, hypothesis=req.hypothesis_id, risk=req.risk)

        headers = {"User-Agent": DEFAULT_UA, "Accept": "*/*",
                   "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}
        headers.update(req.headers)
        data = req.body
        if data is not None:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        r = urllib.request.Request(req.url, data=data, headers=headers, method=req.method)
        t0 = time.monotonic()
        try:
            with self._opener.open(r, timeout=self.timeout) as resp:
                body = resp.read()
                status = resp.status
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
            ok = status < 500
        except urllib.error.HTTPError as e:
            body = e.read() if hasattr(e, "read") else b""
            status = e.code
            hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
            ok = status < 500
        except Exception as e:      # 连接拒绝/超时/DNS
            status, body, hdrs, ok = 0, str(e).encode(), {}, False
        latency = (time.monotonic() - t0) * 1000

        self.breaker.record(ok, status)
        ex = Exchange(req=req, resp=Response(status, hdrs, body, latency, req.url))
        self.exchanges.append(ex)
        if self.on_exchange:
            self.on_exchange(ex)
        return ex

    # ------------------------------------------------------------ 统计
    def stats(self) -> dict:
        codes: dict[int, int] = {}
        for e in self.exchanges:
            codes[e.status] = codes.get(e.status, 0) + 1
        return {
            "requests": len(self.exchanges),
            "status_dist": dict(sorted(codes.items())),
            "budget_used": self.budget.used,
            "budget_remaining": self.budget.remaining(),
            "scope": self.scope.stats(),
            "breaker": self.breaker.stats(),
        }


def _urljoin(base: str, loc: str) -> str:
    from urllib.parse import urljoin
    return urljoin(base, loc)


class BlockedAction(Exception):
    """L2/L3 动作未经人工确认。"""
