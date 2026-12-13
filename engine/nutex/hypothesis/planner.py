"""Payload 画像库 + 假设→请求的执行器。

这里是红线 R1 的落地点：**LLM 只填槽位，URL 由这里拼装。**
模型无法指定 host、无法指定路径、无法写任意 HTTP —— 它只能说
"在 cluster c_124 的 id 参数上，用 sqli_boolean_v1 画像试一下"。
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse

from ..models import Cluster, Exchange, Hypothesis, Request


@dataclass(frozen=True)
class PayloadProfile:
    key: str
    vuln_class: str
    # 三个角色：baseline=正常值, signal=攻击值, benign=语义等价但字面无害（反证对照）
    baseline: str
    signal: str
    benign: str
    oob: bool = False
    note: str = ""


PROFILES: dict[str, PayloadProfile] = {
    "sqli_boolean_v1": PayloadProfile(
        "sqli_boolean_v1", "sqli",
        baseline="{v}",
        signal="{v} AND 1=2",
        benign="{v} ",
        note="经典布尔差分配对；benign 用尾随空白排除'任何变化都导致响应变化'的噪声"),
    "sqli_error_v1": PayloadProfile(
        "sqli_error_v1", "sqli",
        baseline="{v}",
        signal="{v}'",
        benign="{v} ",
        note="单引号触发报错；报错签名由因果模型判定"),
    "xss_reflect_v1": PayloadProfile(
        "xss_reflect_v1", "xss",
        baseline="nutexcanary",
        signal='"><svg onload=alert(1)>',
        benign='"><svgx onloadx=alert(1)>',
        note="benign 是形状相同但正则不匹配的诱饵，用来证明上下文而非字符串反射"),
    "ssti_v1": PayloadProfile(
        "ssti_v1", "ssti",
        baseline="1",
        signal="{{7*7}}",
        benign="{{7*x7}}",
        note="求值出 49 才算；纯回显 49 字符串不算"),
    "ssrf_v1": PayloadProfile(
        "ssrf_v1", "ssrf",
        baseline="https://example.com/",
        signal="http://{canary}.oob.local/",
        benign="https://example.com/",
        oob=True,
        note="唯一强证据是带外回连"),
    "open_redirect_v1": PayloadProfile(
        "open_redirect_v1", "open_redirect",
        baseline="/home",
        signal="//nutex-canary.example.org/",
        benign="/home/next",
        note="benign 必须是同域跳转，才能证明控制的是目标而不是固定跳转"),
    "path_traversal_v1": PayloadProfile(
        "path_traversal_v1", "path_traversal",
        baseline="logo.png",
        signal="../../../../etc/passwd",
        benign="....//....//logo.png",
        note="benign 用过滤绕过形态做对照，证明差异来自路径穿越而非路径不存在"),
}


def profiles_for(vuln_class: str) -> list[PayloadProfile]:
    return [p for p in PROFILES.values() if p.vuln_class == vuln_class]


# ---------------------------------------------------------------- 拼装

def fill_template(ex: Exchange, param: str, value: str) -> Request:
    """在一条真实样本上，只替换指定参数的值。不新增路径、不改变 host。"""
    u = urlparse(ex.req.url)
    q = parse_qsl(u.query, keep_blank_values=True)
    if any(k == param for k, _ in q):
        q = [(k, value if k == param else v) for k, v in q]
        new_query = urlencode(q)
        url = urlunparse((u.scheme, u.netloc, u.path, u.params, new_query, u.fragment))
        return ex.req.with_url(url)

    # POST form
    if ex.req.body:
        try:
            form = parse_qsl(ex.req.body.decode(), keep_blank_values=True)
        except Exception:
            form = []
        if any(k == param for k, _ in form):
            form = [(k, value if k == param else v) for k, v in form]
            return Request(ex.req.method, ex.req.url, dict(ex.req.headers),
                           urlencode(form).encode(), ex.req.session_id,
                           ex.req.hypothesis_id, ex.req.risk)

    # 路径参数：只允许替换已存在的动态段，不允许拼接
    segs = u.path.split("/")
    for i, s in enumerate(segs):
        if s and not s.isalpha():
            segs[i] = value
            url = urlunparse((u.scheme, u.netloc, "/".join(segs), u.params, u.query, u.fragment))
            return ex.req.with_url(url)

    raise ValueError(f"param {param} 不在样本请求中，拒绝自行构造 URL")


def render(profile: PayloadProfile, original_value: str, canary: str = "abc123") -> dict[str, str]:
    return {
        "baseline": profile.baseline.replace("{v}", original_value).replace("{canary}", canary),
        "signal": profile.signal.replace("{v}", original_value).replace("{canary}", canary),
        "benign": profile.benign.replace("{v}", original_value).replace("{canary}", canary),
    }


def original_value(ex: Exchange, param: str) -> str:
    u = urlparse(ex.req.url)
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        if k == param:
            return v
    if ex.req.body:
        try:
            for k, v in parse_qsl(ex.req.body.decode(), keep_blank_values=True):
                if k == param:
                    return v
        except Exception:
            pass
    return "1"


# ---------------------------------------------------------------- 假设的 JSON Schema 校验
# LLM 输出必须过这一关，绝不"宽容解析"

VULN_CLASSES = {"sqli", "nosqli", "xss", "ssti", "ssrf", "xxe", "idor", "auth_bypass",
                "path_traversal", "open_redirect", "cmd_injection", "deserialization",
                "file_upload", "logic_flaw", "info_leak", "csrf", "jwt", "cors"}
ACTIONS = {"differential_probe", "subtree_probe", "cross_session", "flow_invariant",
           "header_probe", "oob_probe"}


class SchemaError(Exception):
    pass


def validate_hypothesis(raw: dict, known_cluster_ids: set[str],
                        per_hyp_cap: int = 20) -> Hypothesis:
    """任何字段不合规 → 抛 SchemaError，上层重试或丢弃。不做补全、不做猜测。"""
    def need(k, t):
        if k not in raw:
            raise SchemaError(f"missing field: {k}")
        if not isinstance(raw[k], t):
            raise SchemaError(f"field {k} type {type(raw[k]).__name__} != {t.__name__}")
        return raw[k]

    if need("cluster_id", str) not in known_cluster_ids:
        raise SchemaError(f"cluster_id {raw['cluster_id']} 不在候选集内（模型不得凭空造簇）")

    vc = need("vuln_class", str)
    if vc not in VULN_CLASSES:
        raise SchemaError(f"vuln_class {vc} 不在枚举内")

    slot = need("slot", dict)
    if not isinstance(slot.get("param"), str):
        raise SchemaError("slot.param 必须是字符串")
    if set(slot) - {"param", "method", "value_hint"}:
        raise SchemaError(f"slot 含非法键: {set(slot)}")

    plan = need("test_plan", dict)
    if plan.get("action") not in ACTIONS:
        raise SchemaError(f"action {plan.get('action')} 不在枚举内")
    if plan.get("profile") not in PROFILES:
        raise SchemaError(f"profile {plan.get('profile')} 不在画像库内")
    if plan["profile"] not in {p.key for p in profiles_for(vc)}:
        raise SchemaError(f"profile {plan['profile']} 与 vuln_class {vc} 不匹配")

    variant = int(plan.get("variant_count", 3))
    if not (1 <= variant <= 5):
        raise SchemaError("variant_count 必须在 1..5")

    cost = raw.get("cost_estimate", {"requests": variant * 2})
    if int(cost.get("requests", 0)) > per_hyp_cap:
        raise SchemaError(f"cost {cost['requests']} 超过单假设上限 {per_hyp_cap}（防注入放大）")

    conf = need("confidence", (int, float))
    if not (0.0 <= float(conf) <= 1.0):
        raise SchemaError("confidence 必须在 0..1")

    from ..models import TestPlan
    return Hypothesis(
        hypothesis_id=raw.get("hypothesis_id") or Hypothesis.new(
            "", vc, {}, "", "", TestPlan("", ""), "", 0).hypothesis_id,
        cluster_id=raw["cluster_id"],
        vuln_class=vc,  # type: ignore[arg-type]
        slot=slot,
        claim=need("claim", str),
        rationale=need("rationale", str),
        test_plan=TestPlan(
            action=plan["action"],
            profile=plan["profile"],
            variant_count=variant,
            oob=bool(plan.get("oob", PROFILES[plan["profile"]].oob)),
            risk=plan.get("risk", "L1"),
        ),
        expected_evidence=need("expected_evidence", str),
        confidence=float(conf),
        cost_estimate={"requests": int(cost.get("requests", variant * 2))},
    )


# ---------------------------------------------------------------- 规则版 Planner（LLM 的替身）
# 作用：① S0 阶段无 AI 也能出货 ② 作为 LLM 的 few-shot 锚 ③ LLM 挂了时的降级路径

PARAM_TO_VULNS = {
    "id": ["sqli", "idor"], "uid": ["sqli", "idor"], "userid": ["sqli", "idor"],
    "pid": ["sqli", "idor"], "order": ["sqli"], "orderid": ["sqli"],
    "url": ["ssrf", "open_redirect"], "next": ["open_redirect"], "redirect": ["open_redirect"],
    "redirect_uri": ["open_redirect"], "callback": ["ssrf"], "target": ["ssrf"],
    "file": ["path_traversal"], "filename": ["path_traversal"], "path": ["path_traversal"],
    "dir": ["path_traversal"], "template": ["ssti"], "tpl": ["ssti"],
    "q": ["xss"], "s": ["xss"], "search": ["xss"], "keyword": ["xss"], "kw": ["xss"],
    "name": ["xss"], "role": ["idor"], "roleid": ["idor"], "uid_": ["idor"],
}


def plan_rule_based(clusters: list[Cluster], max_hyps: int = 60) -> list[dict]:
    """不做任何判断，只根据参数名先验产出**待校验的假设草案**。"""
    out: list[dict] = []
    for c in clusters:
        for p in c.params:
            for vc in PARAM_TO_VULNS.get(p.lower(), []):
                profs = profiles_for(vc)
                if not profs:
                    continue
                prof = profs[0]
                out.append({
                    "cluster_id": c.id,
                    "vuln_class": vc,
                    "slot": {"param": p, "method": c.method},
                    "claim": f"{c.method} {c.url_template} 的 {p} 参数疑似存在 {vc}",
                    "rationale": (f"参数名 {p} 命中 {vc} 先验表；"
                                  f"该簇 {c.size} 条请求，状态码 {c.status_codes}，"
                                  f"长度方差 {c.len_variance_ratio:.2f}"),
                    "test_plan": {"action": "differential_probe", "profile": prof.key,
                                  "variant_count": 3, "oob": prof.oob},
                    "expected_evidence": f"{vc} 的因果差分成立且良性对照不触发",
                    "confidence": 0.45,
                    "cost_estimate": {"requests": 6},
                })
            if len(out) >= max_hyps:
                return out
    return out
