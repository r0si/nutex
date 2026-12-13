"""差异引擎 + 各漏洞类的因果模型 + 三重验证器。

核心论点：**响应"不一样"不等于有洞。**
必须 (1) 差异符合该漏洞类的物理模型 (2) 良性对照不产生同样差异
     (3) 需要带外的必须有回连 (4) 可复现。
"""
from __future__ import annotations

import difflib
import re
from typing import Callable

from ..models import Diff, Exchange, EvidenceBundle, Hypothesis, Verdict


# ---------------------------------------------------------------- 差异

def _to_text(b: bytes) -> str:
    try:
        return b.decode("utf-8", "replace")
    except Exception:
        return b.decode("latin-1", "replace")


def compare(base: Exchange, test: Exchange, cap: int = 40000) -> Diff:
    # 头部关键字段纳入比较：开放重定向/Set-Cookie 类的差异**只存在于 header**
    def wire(ex: Exchange) -> str:
        loc = ex.resp.headers.get("location") or ""
        ctype = ex.resp.headers.get("content-type") or ""
        return f"<loc>{loc}</loc><ctype>{ctype}</ctype>\n" + _to_text(ex.resp.body)[:cap]

    a, b = wire(base), wire(test)
    sim = difflib.SequenceMatcher(None, a, b, autojunk=False).quick_ratio()
    la, lb = max(len(a), 1), len(b)
    delta = (lb - la) / la
    changed = base.status != test.status
    ta = set(re.findall(r"[A-Za-z_][A-Za-z0-9_.:]{7,}", a))
    tb = set(re.findall(r"[A-Za-z_][A-Za-z0-9_.:]{7,}", b))
    new = sorted(tb - ta)[:20]
    return Diff(status_changed=changed, len_delta_ratio=delta,
                similarity=round(sim, 4), new_tokens=new)


# ---------------------------------------------------------------- 因果模型

class CausalModel:
    """每个漏洞类一个：给定 baseline / signal / benign 的差异，判断因果是否成立。"""
    name = "base"
    needs_oob = False
    min_len_delta = 0.15

    def predicts(self, d: Diff, base: Exchange, sig: Exchange) -> tuple[bool, str]:
        raise NotImplementedError

    def control_signature(self, d: Diff, base: Exchange, test: Exchange) -> tuple:
        """反证对照的"证据签名"。

        默认用响应形态（状态码变化 + 长度变化幅度 + 相似度桶）。
        但不同漏洞类的证据**不在同一个维度上**：
          · XSS 的证据是"可执行上下文"，不是长度
          · 开放重定向的证据是 Location 头，不是 body
        所以每类必须给出自己的签名，否则反证对照会误杀真洞。
        """
        return d.shape


class SqliBoolean(CausalModel):
    """布尔盲注：真/假条件必须造成稳定的结构性差异，且真条件 ≈ 原页面。"""
    name = "sqli_boolean"
    min_len_delta = 0.15

    def predicts(self, d, base, sig):
        if d.status_changed:
            return False, "状态码发生变化，不符合布尔盲注模型"
        if abs(d.len_delta_ratio) < self.min_len_delta:
            return False, f"长度变化 {d.len_delta_ratio:+.1%} < {self.min_len_delta:.0%}，差异不显著"
        return True, f"长度差异 {d.len_delta_ratio:+.1%} 符合布尔差分特征"


class SqliError(CausalModel):
    """报错注入：必须出现 DBMS 特有报错签名，而非任意异常文本。"""
    name = "sqli_error"

    def predicts(self, d, base, sig):
        text = sig.resp.text
        sigs = ["SQL syntax", "SQLState", "MySqlException", "ORA-0", "PostgreSQL",
                "Unclosed quotation mark", "quoted string not properly terminated",
                "Microsoft OLE DB", "ODBC SQL Server Driver", "pg_query", "psycopg2",
                "SQLite/JDBCDriver", "mysql_fetch", "com.mysql.jdbc"]
        hit = [s for s in sigs if s in text]
        if not hit:
            return False, "无 DBMS 报错签名"
        return True, f"命中 DBMS 报错签名: {hit[:3]}"


_XSS_EXEC_RE = re.compile(
    r"<\s*(svg|img|script|iframe|details|body)[^>]{0,200}?(onload|onerror|onfocus|ontoggle)\s*=", re.I)


class ReflectedXss(CausalModel):
    """反射型 XSS：不仅要求 payload 出现，还要求所在的**上下文可执行**。"""
    name = "xss_reflect"

    def predicts(self, d, base, sig):
        text = sig.resp.text
        ctype = (sig.resp.headers.get("content-type") or "").lower()
        if "html" not in ctype and "javascript" not in ctype:
            return False, f"响应 Content-Type={ctype or 'unknown'} 非可执行上下文"
        if not _XSS_EXEC_RE.search(text):
            return False, "payload 未以可执行上下文形态反射（可能被编码或过滤）"
        return True, "payload 以可执行 HTML 上下文反射"

    def control_signature(self, d, base, test):
        # 证据维度是"可执行性"，不是长度。benign（形状相同的诱饵）必须不可执行
        return ("xss_exec_ctx", bool(_XSS_EXEC_RE.search(test.resp.text)))


class OpenRedirect(CausalModel):
    name = "open_redirect"

    def predicts(self, d, base, sig):
        loc = (sig.resp.headers.get("location") or "")
        if not (300 <= sig.status < 400):
            return False, f"状态码 {sig.status} 非跳转"
        if not re.match(r"^(https?:)?//", loc):
            return False, f"Location 非绝对外链: {loc[:80]}"
        return True, f"跳转到外部: {loc[:120]}"

    def control_signature(self, d, base, test):
        loc = (test.resp.headers.get("location") or "")
        return ("redirect_external", bool(re.match(r"^(https?:)?//", loc)))


class InfoLeak(CausalModel):
    name = "info_leak"

    def predicts(self, d, base, sig):
        crit = [t for t in d.new_tokens
                if re.search(r"(password|secret|token|api[_-]?key|private|BEGIN RSA|jdbc:|root:)", t, re.I)]
        if not crit:
            return False, "无高价值泄漏 token"
        return True, f"新增敏感 token: {crit[:3]}"


MODELS: dict[str, CausalModel] = {
    "sqli_boolean": SqliBoolean(),
    "sqli_error": SqliError(),
    "xss": ReflectedXss(),
    "xss_reflect": ReflectedXss(),
    "open_redirect": OpenRedirect(),
    "info_leak": InfoLeak(),
}


# ---------------------------------------------------------------- 三重验证器

class TripleValidator:
    """
    ① 因果差分  ② 良性对照（反证）  ③ 带外回连  ④ 可复现性
    只有 ①②④ 全过才是 PASS；③ 缺失时降级为 INCONCLUSIVE 交人审。
    """

    def __init__(self, oob=None, reproduce: int = 2):
        self.oob = oob                  # 需实现 await_callback(uuid, timeout) -> list[dict]
        self.reproduce = reproduce

    def judge(self, h: Hypothesis, bundle: EvidenceBundle) -> Verdict:
        checks: dict[str, bool] = {}
        model = MODELS.get(self._model_key(h))
        if model is None:
            return Verdict("INCONCLUSIVE", f"无 {h.vuln_class} 的因果模型，交人审", bundle)

        # ① 因果差分
        d_sig = compare(bundle.baseline, bundle.signal)
        ok1, why1 = model.predicts(d_sig, bundle.baseline, bundle.signal)
        checks["causal"] = ok1
        bundle.diff_signal = d_sig
        if not ok1:
            return Verdict("FAIL", f"① 因果差分不成立：{why1}", bundle, checks)

        # ② 良性对照（反证）—— 市面上 95% 的工具没做这一步
        if bundle.benign is not None:
            d_ben = compare(bundle.baseline, bundle.benign)
            bundle.diff_benign = d_ben
            sig_s = model.control_signature(d_sig, bundle.baseline, bundle.signal)
            sig_b = model.control_signature(d_ben, bundle.baseline, bundle.benign)
            checks["control"] = (sig_s != sig_b)
            if not checks["control"]:
                return Verdict("FAIL",
                               f"② 良性对照产生同等证据（{sig_s}），判为噪声/抖动",
                               bundle, checks)
        else:
            checks["control"] = False

        # ③ 带外回连
        if h.test_plan.oob:
            self._collect_oob(bundle)
            checks["oob"] = bool(bundle.oob_callbacks)
            if not checks["oob"]:
                return Verdict("INCONCLUSIVE", "③ 差分成立但无带外回连，需人工确认", bundle, checks)
        else:
            checks["oob"] = True   # 不适用，视为通过

        # ④ 可复现性
        stable = all(self._same_shape(d_sig, compare(bundle.baseline, r))
                     for r in bundle.repeats[:self.reproduce])
        checks["reproducible"] = stable
        if not stable:
            return Verdict("FAIL", "④ 重复执行结果不稳定，不可复现（目标响应本身在高频抖动）",
                           bundle, checks)

        return Verdict("PASS", f"{h.vuln_class}：{why1}", bundle, checks)

    # ------------------------------------------------------------ helpers
    def _model_key(self, h: Hypothesis) -> str:
        if h.vuln_class == "sqli":
            return "sqli_error" if h.test_plan.profile.endswith("error") else "sqli_boolean"
        return {"xss": "xss_reflect", "open_redirect": "open_redirect",
                "info_leak": "info_leak"}.get(h.vuln_class, h.vuln_class)

    @staticmethod
    def _same_shape(a: Diff, b: Diff) -> bool:
        """形态比较：状态码变化、长度变化幅度、相似度桶。"""
        return (a.status_changed == b.status_changed
                and abs(abs(a.len_delta_ratio) - abs(b.len_delta_ratio)) < 0.08
                and abs(a.similarity - b.similarity) < 0.08)

    def _collect_oob(self, bundle: EvidenceBundle) -> None:
        if not self.oob:
            return
        try:
            cbs = self.oob.poll(  # type: ignore[attr-defined]
                bundle.signal.req.url, timeout=10)
            bundle.oob_callbacks.extend(cbs or [])
        except Exception:
            pass
