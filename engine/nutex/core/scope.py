"""ScopeGuard + RateLimiter + CircuitBreaker —— 数据平面的护栏（红线 R2 的执法者）。

所有出站请求必须经过这里。三条防线：
  1. 静态白名单（host / 端口 / 协议）
  2. 动态解析校验（防 DNS rebinding：解析后的 IP 也要在白名单/不在内网段）
  3. 逐跳重定向校验（防 302 跳出范围）—— 见 requester.py
"""
from __future__ import annotations

import ipaddress
import socket
import time
import threading
from dataclasses import dataclass, field
from urllib.parse import urlparse


class ScopeViolation(Exception):
    pass


class BudgetExhausted(Exception):
    pass


@dataclass
class ScopeManifest:
    target: str
    scope_hosts: list[str] = field(default_factory=list)
    exclude_hosts: list[str] = field(default_factory=list)
    allowed_ports: set[int] = field(default_factory=lambda: {80, 443, 8080, 8443})
    allowed_schemes: set[str] = field(default_factory=lambda: {"http", "https"})
    max_rps: float = 8.0
    allow_private_ips: bool = False     # 目标本身是内网靶场时才置 True

    @staticmethod
    def from_dict(d: dict) -> "ScopeManifest":
        return ScopeManifest(
            target=d["target"],
            scope_hosts=d.get("scope_hosts", []),
            exclude_hosts=d.get("exclude_hosts", []),
            allowed_ports=set(d.get("allowed_ports", [80, 443])),
            allowed_schemes=set(d.get("allowed_schemes", ["http", "https"])),
            max_rps=float(d.get("max_rps", 8)),
            allow_private_ips=bool(d.get("allow_private_ips", False)),
        )


def _host_match(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        p = p.lower().rstrip(".")
        if p == host:
            return True
        if p.startswith("*.") and (host == p[2:] or host.endswith(p[1:])):
            return True
    return False


class ScopeGuard:
    def __init__(self, manifest: ScopeManifest, resolver=None):
        self.m = manifest
        self._resolver = resolver or socket.getaddrinfo
        self._recent_ok: dict[str, float] = {}
        self.checks = 0
        self.denials: list[dict] = []

    # ---------- 主入口 ----------
    def assert_allowed(self, url: str) -> None:
        self.checks += 1
        reason = self._why_denied(url)
        if reason:
            rec = {"url": url, "reason": reason}
            self.denials.append(rec)
            raise ScopeViolation(f"{reason}: {url}")

    # ---------- 判定 ----------
    def _why_denied(self, url: str) -> str | None:
        try:
            u = urlparse(url)
        except ValueError:
            return "malformed_url"
        if u.scheme not in self.m.allowed_schemes:
            return "scheme_not_allowed"
        host = (u.hostname or "").lower()
        if not host:
            return "no_host"
        if not _host_match(host, self.m.scope_hosts):
            return "host_out_of_scope"
        if _host_match(host, self.m.exclude_hosts):
            return "host_excluded"
        port = u.port or (443 if u.scheme == "https" else 80)
        if port not in self.m.allowed_ports:
            return "port_not_allowed"
        ip_reason = self._check_resolved_ip(host)
        if ip_reason:
            return ip_reason
        return None

    def _check_resolved_ip(self, host: str) -> str | None:
        """防 DNS rebinding / 防被诱导打内网。"""
        try:
            infos = self._resolver(host, None)
        except socket.gaierror:
            return "dns_resolution_failed"
        except Exception:
            return "dns_resolution_error"
        for info in infos:
            raw = info[4][0]
            try:
                ip = ipaddress.ip_address(raw.split("%")[0])
            except ValueError:
                continue
            if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
                if not self.m.allow_private_ips:
                    return "resolves_to_private_ip"
        return None

    def stats(self) -> dict:
        return {"checks": self.checks, "denials": len(self.denials),
                "recent": self.denials[-5:]}


class RateLimiter:
    """按 host 的令牌桶 + 自适应降速（熔断器可以调低它的 rps）。"""

    def __init__(self, rps: float):
        self.rps = rps
        self._tokens: dict[str, float] = {}
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()
        self.sent = 0

    def acquire(self, host: str) -> float:
        """返回需要等待的秒数并已经 sleep（同步实现，够用且简单）。"""
        while True:
            with self._lock:
                now = time.monotonic()
                last = self._last.get(host, now)
                # 令牌桶简化为匀速补充
                tokens = self._tokens.get(host, 1.0) + (now - last) * self.rps
                tokens = min(tokens, max(1.0, self.rps))
                self._last[host] = now
                if tokens >= 1.0:
                    self._tokens[host] = tokens - 1.0
                    self.sent += 1
                    return 0.0
                self._tokens[host] = tokens
                wait = (1.0 - tokens) / self.rps
            time.sleep(max(wait, 0.001))

    def throttle(self, factor: float) -> None:
        self.rps = max(0.5, self.rps * factor)


class CircuitBreaker:
    """目标被打挂的自我保护：5xx 率 / 超时率 / 连续拒绝。"""

    def __init__(self, window: int = 100, err_ratio: float = 0.2, max_consec_err: int = 10):
        self.window = window
        self.err_ratio_threshold = err_ratio
        self.max_consec_err = max_consec_err
        self._results: list[bool] = []
        self._consec_err = 0
        self.tripped = False
        self.trip_reason = ""

    def guard(self) -> None:
        if self.tripped:
            raise BudgetExhausted(f"circuit open: {self.trip_reason}")

    def record(self, ok: bool, status: int = 0) -> None:
        self._results.append(ok)
        if len(self._results) > self.window:
            self._results.pop(0)
        self._consec_err = 0 if ok else self._consec_err + 1
        if self._consec_err >= self.max_consec_err:
            self.tripped, self.trip_reason = True, f"{self._consec_err} consecutive errors"
        if self._results and sum(1 for r in self._results if not r) / len(self._results) > self.err_ratio_threshold:
            self.tripped, self.trip_reason = True, f"error ratio > {self.err_ratio_threshold}"

    def reset(self) -> None:
        self.tripped, self.trip_reason = False, ""
        self._results.clear()
        self._consec_err = 0

    def stats(self) -> dict:
        n = len(self._results)
        return {"samples": n, "error_ratio": round(sum(1 for r in self._results if not r) / n, 3) if n else 0.0,
                "tripped": self.tripped, "reason": self.trip_reason}


class Budget:
    """总预算：请求数 / 时间 / 单假设。超了就必须停，这是产品承诺。"""

    def __init__(self, max_requests: int = 20000, max_seconds: float = 3600.0,
                 per_hypothesis_max: int = 20):
        self.max_requests = max_requests
        self.max_seconds = max_seconds
        self.per_hypothesis_max = per_hypothesis_max
        self.used = 0
        self.t0 = time.monotonic()

    def spend(self, n: int = 1) -> None:
        self.used += n
        if self.used > self.max_requests:
            raise BudgetExhausted(f"request budget exhausted ({self.max_requests})")
        if time.monotonic() - self.t0 > self.max_seconds:
            raise BudgetExhausted("time budget exhausted")

    def remaining(self) -> int:
        return max(0, self.max_requests - self.used)

    def check_hypothesis(self, n: int) -> None:
        if n > self.per_hypothesis_max:
            raise BudgetExhausted(
                f"hypothesis asks {n} requests > cap {self.per_hypothesis_max} (prompt-injection guard)")
