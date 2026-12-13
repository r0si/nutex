#!/usr/bin/env python
"""NUTEX 端到端自测：起一个本地假目标，跑完整链路。

验证四件事：
  1. 折叠引擎能把 240 条流量压成个位数簇，且保留可利用性
  2. 假设要过 JSON Schema 硬校验（cluster_id 必须真实存在）
  3. 三重验证器能确认真洞（SQLi / 反射XSS / 开放重定向）
  4. 三重验证器能打掉噪音（响应抖动的簇，靠反证对照）
"""
from __future__ import annotations

import html
import io
import json
import random
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, __file__.rsplit("tests", 1)[0] + "engine")

from nutex.core.requester import AuditLog, Requester, Session
from nutex.core.scope import Budget, CircuitBreaker, RateLimiter, ScopeGuard, ScopeManifest
from nutex.hypothesis.executor import HypothesisExecutor
from nutex.hypothesis.planner import (SchemaError, plan_rule_based, validate_hypothesis)
from nutex.models import Exchange, Hypothesis, Request, TestPlan
from nutex.surface.folding import fold
from nutex.verify.triple import TripleValidator

C = {"g": "\033[92m", "r": "\033[91m", "y": "\033[93m", "b": "\033[96m",
     "d": "\033[90m", "0": "\033[0m", "B": "\033[1m"}


def hr(t=""):
    print(f"\n{C['b']}{'─' * 78}{C['0']}")
    if t:
        print(f"{C['B']}{C['b']}▌ {t}{C['0']}")


# ══════════════════════════════════════════════ 假目标（故意带洞的靶场）
FILLER = "<div class='row'><span>item</span><p>lorem ipsum dolor sit amet " * 40


def vitals(n: int) -> str:
    return FILLER * n


class Target(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code: int, body: str, headers: dict | None = None):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path

        # ── 静态资源（应被折叠层丢弃）
        if p.startswith("/static/"):
            return self._send(200, "static content " * 50)

        # ── SQLi 靶点：布尔盲注 + 报错注入
        if p == "/product":
            pid = (q.get("id") or [""])[0]
            s = pid.rstrip()
            if "'" in s:
                return self._send(200, "<h1>Error</h1><pre>You have an error in your SQL "
                                       "syntax near '" + s + "' at line 1</pre>")
            if "AND 1=2" in s.upper():
                return self._send(200, "<h1>Products</h1><p>No products found.</p>")
            try:
                n = int(s or "0")
            except ValueError:
                n = 0
            if n <= 0:
                return self._send(200, "<h1>Products</h1><p>No products found.</p>")
            return self._send(200, f"<h1>Products</h1>" + vitals(3) + f"<div>id={n}</div>")

        # ── 反射 XSS 靶点
        if p == "/search":
            kw = (q.get("q") or [""])[0]
            if "<svg onload=" in kw:
                body = f"<h1>Search</h1><div class=\"res\">{kw}</div>" + vitals(1)
            else:
                body = f"<h1>Search</h1><div class=\"res\">{html.escape(kw)}</div>" + vitals(1)
            return self._send(200, body)

        # ── 开放重定向靶点
        if p == "/redirect":
            nxt = (q.get("next") or ["/home"])[0]
            if nxt.startswith("//") or nxt.startswith("http"):
                return self._send(302, "", {"Location": nxt})
            return self._send(302, "", {"Location": "/home"})

        # ── 噪音源：反射参数 + 每次响应长度随机（模拟广告位/时间戳/推荐位抖动）
        if p == "/random":
            v = (q.get("ts") or [""])[0]
            return self._send(200, f"<h1>feed</h1><span>{v}</span>" + vitals(random.randint(1, 8)))

        # ── 隐藏接口（JS 里扒出来的，UI 从不调用）
        if p == "/api/v1/user/list":
            return self._send(200, json.dumps({"code": 0, "data": [{"uid": 1, "mail": "a@x.com"}]}))

        # ── 大量动态 id 资源（测折叠压缩率）
        if p.startswith("/user/") and "/invoice/" in p:
            return self._send(200, f"<h1>Invoice</h1> " + vitals(2) + p)

        return self._send(404, "<h1>404</h1>")


def serve(port: int = 0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Target)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


# ══════════════════════════════════════════════ 造流量
def make_traffic(base: str, n_dyn: int = 200) -> list[Exchange]:
    from urllib.request import (build_opener, HTTPRedirectHandler, Request as UReq)
    from nutex.models import Response

    class NoRedir(HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    op = build_opener(NoRedir)
    out: list[Exchange] = []

    def g(url: str, via="crawl"):
        try:
            with op.open(UReq(url, headers={"User-Agent": "nutex-recon"}), timeout=5) as r:
                body, st, hd = r.read(), r.status, dict(r.headers)
        except urllib.error.HTTPError as e:
            body, st, hd = e.read(), e.code, dict(e.headers or {})
        except Exception as e:
            body, st, hd = str(e).encode(), 0, {}
        out.append(Exchange(Request("GET", url), Response(st, hd, body, 1.0, url), via=via))

    for i in range(n_dyn):
        g(f"{base}/user/{random.randint(1000, 99999)}/invoice/{random.randint(1, 9)}{i:04x}")
    for i in range(20):
        g(f"{base}/product?id={random.randint(1, 50)}")
    for i in range(10):
        g(f"{base}/search?q=widget{i}")
    for i in range(6):
        g(f"{base}/random?ts={int(time.time())}{i}", via="crawl")
    g(f"{base}/api/v1/user/list?uid=1", via="js")          # 隐藏接口，JS 提取
    g(f"{base}/redirect?next=/home", via="flow")
    for f in ("app.js", "logo.png", "style.css", "font.woff2", "main.js"):
        g(f"{base}/static/{f}")
    return out


# ══════════════════════════════════════════════ 主流程
def main():
    print(f"{C['B']}NUTEX · 单目标黑盒 AI 渗透引擎 · 端到端自测{C['0']}")
    srv, port = serve()
    base = f"http://127.0.0.1:{port}"
    print(f"{C['d']}假目标已启动: {base}{C['0']}")

    # ---------- 1. Scope 硬门
    hr("① ScopeGuard：授权范围硬门")
    manifest = ScopeManifest(
        target=base,
        scope_hosts=["127.0.0.1"],
        allowed_ports={port},
        max_rps=400,
        allow_private_ips=True,
    )
    guard = ScopeGuard(manifest)
    for probe in [f"{base}/product?id=1", "http://127.0.0.1:1/x",
                  "ftp://127.0.0.1/x", f"http://evil.com/?r={base}"]:
        try:
            guard.assert_allowed(probe)
            print(f"  {C['g']}ALLOW{C['0']}  {probe}")
        except Exception as e:
            print(f"  {C['r']}DENY {C['0']}  {probe}  {C['d']}({e}){C['0']}")

    # ---------- 2. 攻击面折叠
    hr("② 攻击面折叠：raw → 卡片")
    t0 = time.time()
    traffic = make_traffic(base)
    clusters, stats = fold(traffic, top_k=80, drop_static=True)
    dt = time.time() - t0
    print(f"  原始流量 {stats['raw_exchanges']} 条 / 去重URL {stats['raw_unique_urls']}")
    print(f"  → 模板 {stats['templates']} 个 → 簇 {stats['clusters']} 个 → "
          f"送入模型 {C['g']}{stats['selected']}{C['0']} 张卡片")
    print(f"  压缩比 {C['B']}{stats['compression']}×{C['0']}   折叠耗时 {dt * 1000:.0f}ms")
    print(f"\n  {'簇ID':<12}{'分数':>6}  {'请求':>5}  {'状态码':<16}模板")
    for c in clusters[:12]:
        codes = ",".join(map(str, c.status_codes))
        print(f"  {c.id:<12}{c.score:>6.1f}  {c.size:>5}  {codes:<16}{c.url_template[:52]}")
    dropped = stats["clusters"] - stats["selected"]
    print(f"  {C['d']}（{dropped} 个簇被降权/丢弃；静态资源已在归一化阶段剔除）{C['0']}")

    # ---------- 3. 组装数据平面
    rq = Requester(guard, RateLimiter(manifest.max_rps),
                   CircuitBreaker(window=50, err_ratio=0.5),
                   Budget(max_requests=2000, max_seconds=600),
                   AuditLog())
    rq.add_session(Session("anon", {"Accept": "*/*"}))
    exe = HypothesisExecutor(rq)
    validator = TripleValidator()

    # ---------- 4. 假设生成 + Schema 硬校验
    hr("③ 假设生成：规则 Planner 产出草案 + Schema 硬校验")
    known = {c.id for c in clusters}
    raws = plan_rule_based(clusters)
    hyps: list[Hypothesis] = []
    rejected = 0
    for r in raws:
        try:
            hyps.append(validate_hypothesis(r, known))
        except SchemaError as e:
            rejected += 1
            print(f"  {C['r']}REJECT{C['0']} {e}")
    print(f"  草案 {len(raws)} 条 → 通过校验 {len(hyps)} 条，拒绝 {rejected} 条")

    # 故意塞进三条"模型幻觉"，验证校验器能挡住
    print(f"\n  {C['y']}对抗测试：模型幻觉与越权槽位{C['0']}")
    bad_cases = [
        {"cluster_id": "c_deadbeef", "vuln_class": "sqli", "slot": {"param": "id"},
         "claim": "x", "rationale": "x", "test_plan": {"action": "differential_probe",
         "profile": "sqli_boolean_v1"}, "expected_evidence": "x", "confidence": 0.9},
        {"cluster_id": list(known)[0], "vuln_class": "sqli",
         "slot": {"param": "id", "url": "http://evil.com/x"},
         "claim": "x", "rationale": "x", "test_plan": {"action": "differential_probe",
         "profile": "sqli_boolean_v1"}, "expected_evidence": "x", "confidence": 0.9},
        {"cluster_id": list(known)[0], "vuln_class": "sqli", "slot": {"param": "id"},
         "claim": "x", "rationale": "x", "test_plan": {"action": "differential_probe",
         "profile": "sqli_boolean_v1"}, "expected_evidence": "x", "confidence": 0.9,
         "cost_estimate": {"requests": 5000}},
    ]
    blocked = 0
    for i, bc in enumerate(bad_cases, 1):
        try:
            validate_hypothesis(bc, known)
            print(f"  {C['r']}✗ 第{i}条幻觉竟然通过了！{C['0']}")
        except SchemaError as e:
            blocked += 1
            print(f"  {C['g']}✓ 已拦截{C['0']} {e}")

    # ---------- 5. 内循环执行 + 三重验证
    hr("④ 三重验证：因果差分 / 反证对照 / 可复现")
    by_id = {c.id: c for c in clusters}
    results = []

    # 额外插入一条针对噪音簇的假设，用来验证反证对照真的能杀掉误报
    rnd = next((c for c in clusters if "/random" in c.url_template), None)
    if rnd:
        noise_h = Hypothesis.new(
            rnd.id, "xss", {"param": "ts", "method": "GET"},
            "random 簇的 ts 参数疑似反射型 XSS",
            "该簇响应长度方差极大，可能存在反射点", 
            TestPlan("differential_probe", "xss_reflect_v1", 3, False, "L1"),
            "payload 以可执行上下文反射", 0.30)
        hyps.append(noise_h)

    for h in hyps:
        c = by_id.get(h.cluster_id)
        if c is None:
            continue
        if not any(f"{h.slot['param']}=" in m.req.url for m in c.members):
            continue
        try:
            bundle = exe.run(h, c)
        except Exception as e:
            print(f"  {C['r']}EXEC-ERR{C['0']} {h.vuln_class}/{h.slot['param']}: {e}")
            continue
        v = validator.judge(h, bundle)
        results.append((h, c, v, bundle))
        icon = {"PASS": f"{C['g']}✔ PASS        {C['0']}",
                "FAIL": f"{C['d']}·  FAIL        {C['0']}",
                "INCONCLUSIVE": f"{C['y']}?  INCONCLUSIVE{C['0']}"}[v.kind]
        print(f"  {icon} {h.vuln_class:<14} {h.slot['param']:<6} @ {c.url_template[:40]}")
        print(f"         {C['d']}{v}{C['0']}")
        s = bundle.summary()
        dl = (s["diff_signal"] or {}).get("len_delta_ratio")
        dl_s = f"{dl:+.0%}" if dl is not None else "n/a"
        print(f"         {C['d']}baseline={s['baseline']['size']}B  signal={s['signal']['size']}B  "
              f"benign={'-' if not s['benign'] else str(s['benign']['size']) + 'B'}  "
              f"Δ={dl_s}{C['0']}")

    # ---------- 6. 汇总
    hr("⑤ 结果汇总")
    passed = [(h, c, v) for h, c, v, _ in results if v.kind == "PASS"]
    failed = [r for r in results if r[2].kind == "FAIL"]
    incon = [r for r in results if r[2].kind == "INCONCLUSIVE"]
    print(f"  假设被执行 {len(results)} 条：{C['g']}PASS {len(passed)}{C['0']} / "
          f"FAIL {len(failed)} / INCONCLUSIVE {len(incon)}")
    print(f"\n  {C['B']}确认漏洞{C['0']}")
    for h, c, v in passed:
        print(f"    {C['g']}[{h.vuln_class.upper()}]{C['0']} {h.claim}")
        print(f"      {C['d']}证据: {v.reason}{C['0']}")
        print(f"      {C['d']}簇 {c.id} · {c.size} 条请求 · score {c.score:.1f}{C['0']}")

    print(f"\n  {C['B']}数据平面统计{C['0']}")
    for k, v in rq.stats().items():
        print(f"    {k}: {v}")

    print(f"\n  {C['B']}审计日志（前 6 条 append-only）{C['0']}")
    for rec in rq.audit.records[:6]:
        print(f"    {json.dumps(rec, ensure_ascii=False)}")

    # ---------- 7. 断言
    hr("⑥ 自检断言")
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok = ok and cond
        print(f"  {'✔' if cond else '✘'} {name} {C['d']}{detail}{C['0']}")

    check("折叠把 240+ 条流量压到 <20 个簇", stats["clusters"] < 20, f"实际 {stats['clusters']}")
    check("静态资源被丢弃", not any("/static/" in c.url_template for c in clusters))
    check("SQLi 被确认", any(h.vuln_class == "sqli" for h, _, _ in passed))
    check("反射XSS 被确认", any(h.vuln_class == "xss" for h, c, _ in passed if "search" in c.url_template))
    check("开放重定向 被确认", any(h.vuln_class == "open_redirect" for h, _, _ in passed))
    noise_cluster = "/random"
    check("噪音簇未产出 finding（反证对照/可复现性任一拦截）",
          not any(noise_cluster in c.url_template for _, c, _ in passed)
          and any(noise_cluster in c.url_template for _, c, _, _ in failed),
          "高抖动的簇不应产出 finding")
    check("三条幻觉/越权假设全部被 Schema 拦截", blocked == 3, f"实际 {blocked}/3")
    check("审计日志完整记录（含假设血统）",
          len(rq.audit.records) >= rq.budget.used and
          any(r.get("hypothesis") for r in rq.audit.records))

    srv.shutdown()
    print(f"\n{C['g'] if ok else C['r']}{'=' * 78}")
    print(f"{'全部自检通过 —— 链路可用' if ok else '存在失败断言'}")
    print(f"{'=' * 78}{C['0']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
