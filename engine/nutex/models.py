"""NUTEX 引擎核心数据模型（无第三方依赖，可直接跑）。"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Literal

VulnClass = Literal[
    "sqli", "nosqli", "xss", "ssti", "ssrf", "xxe", "idor", "auth_bypass",
    "path_traversal", "open_redirect", "cmd_injection", "deserialization",
    "file_upload", "logic_flaw", "info_leak", "csrf", "jwt", "cors",
]

RiskLevel = Literal["L0", "L1", "L2", "L3"]

VerdictKind = Literal["PASS", "FAIL", "INCONCLUSIVE"]


@dataclass
class Request:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None
    session_id: str | None = None
    hypothesis_id: str | None = None
    risk: RiskLevel = "L0"

    def with_url(self, url: str) -> "Request":
        return Request(self.method, url, dict(self.headers), self.body,
                       self.session_id, self.hypothesis_id, self.risk)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: bytes
    latency_ms: float
    url: str = ""

    @property
    def text(self) -> str:
        for enc in ("utf-8", "gbk", "latin-1"):
            try:
                return self.body.decode(enc)
            except UnicodeDecodeError:
                continue
        return self.body.decode("utf-8", "replace")

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.body).hexdigest()[:16]


@dataclass
class Exchange:
    """一次完整的请求-响应，系统的最小事实单元。"""
    req: Request
    resp: Response
    via: str = "requester"          # requester|proxy|playwright
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    @property
    def status(self) -> int:
        return self.resp.status

    @property
    def size(self) -> int:
        return len(self.resp.body)


@dataclass
class Cluster:
    """攻击面簇：同一模板 + 同一参数签名的一类请求。"""
    id: str
    method: str
    url_template: str
    params: list[str]
    members: list[Exchange] = field(default_factory=list)
    score: float = 0.0
    score_breakdown: dict[str, float] = field(default_factory=dict)
    status: str = "new"          # new|testing|done|excluded
    source_hints: set[str] = field(default_factory=set)

    @property
    def size(self) -> int:
        return len(self.members)

    @property
    def status_codes(self) -> list[int]:
        return sorted({m.status for m in self.members})

    @property
    def len_range(self) -> tuple[int, int]:
        sizes = [m.size for m in self.members]
        return (min(sizes), max(sizes)) if sizes else (0, 0)

    @property
    def len_variance_ratio(self) -> float:
        lo, hi = self.len_range
        return 0.0 if hi == 0 else (hi - lo) / hi

    def sample(self, n: int = 3) -> list[Exchange]:
        if self.size <= n:
            return list(self.members)
        step = max(1, self.size // n)
        return self.members[::step][:n]

    def card(self) -> dict[str, Any]:
        """喂给 LLM 的最小信息卡（不含原始 body）。"""
        return {
            "cluster_id": self.id,
            "method": self.method,
            "url_template": self.url_template,
            "params": self.params,
            "requests": self.size,
            "status_codes": self.status_codes,
            "len_range": self.len_range,
            "len_variance": round(self.len_variance_ratio, 3),
            "sources": sorted(self.source_hints),
            "score": round(self.score, 2),
            "score_breakdown": {k: round(v, 2) for k, v in self.score_breakdown.items()},
        }


@dataclass
class TestPlan:
    action: str                       # differential_probe | subtree_probe | cross_session | flow_invariant
    profile: str                      # payload 画像库 key
    variant_count: int = 3
    oob: bool = False
    risk: RiskLevel = "L1"


@dataclass
class Hypothesis:
    """LLM 的唯一合法输出。注意：没有 method/url 字段 —— 它无权指定发包目标。"""
    hypothesis_id: str
    cluster_id: str
    vuln_class: VulnClass
    slot: dict[str, str]
    claim: str
    rationale: str
    test_plan: TestPlan
    expected_evidence: str
    confidence: float
    cost_estimate: dict[str, int] = field(default_factory=dict)

    @staticmethod
    def new(cluster_id: str, vuln_class: str, slot: dict, claim: str,
            rationale: str, plan: TestPlan, expected: str, conf: float,
            cost: dict | None = None) -> "Hypothesis":
        return Hypothesis(
            hypothesis_id="h_" + uuid.uuid4().hex[:8],
            cluster_id=cluster_id,
            vuln_class=vuln_class,  # type: ignore[arg-type]
            slot=slot,
            claim=claim,
            rationale=rationale,
            test_plan=plan,
            expected_evidence=expected,
            confidence=conf,
            cost_estimate=cost or {"requests": plan.variant_count * 2},
        )

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, indent=2)


@dataclass
class Diff:
    """两个响应的结构性差异。"""
    status_changed: bool
    len_delta_ratio: float        # 相对 baseline 的长度变化比例（带符号）
    similarity: float             # 0..1 正文相似度
    new_tokens: list[str] = field(default_factory=list)   # 只在测试响应中出现的关键 token

    @property
    def shape(self) -> tuple:
        """差异"形态"签名 —— 反证对照就是比这个。"""
        return (
            self.status_changed,
            round(abs(self.len_delta_ratio), 1),      # 量化到 0.1 桶，避免精度噪声
            round(self.similarity, 1),
        )

    def is_significant(self, min_ratio: float = 0.15, min_sim_drop: float = 0.05) -> bool:
        return abs(self.len_delta_ratio) >= min_ratio or (1 - self.similarity) >= min_sim_drop


@dataclass
class EvidenceBundle:
    baseline: Exchange
    signal: Exchange
    benign: Exchange | None
    repeats: list[Exchange] = field(default_factory=list)
    oob_callbacks: list[dict] = field(default_factory=list)
    diff_signal: Diff | None = None
    diff_benign: Diff | None = None

    def summary(self) -> dict:
        return {
            "baseline": {"url": self.baseline.req.url, "status": self.baseline.status,
                         "size": self.baseline.size},
            "signal": {"url": self.signal.req.url, "status": self.signal.status,
                       "size": self.signal.size},
            "benign": None if not self.benign else
                      {"url": self.benign.req.url, "status": self.benign.status,
                       "size": self.benign.size},
            "reproduced": len(self.repeats),
            "oob_callbacks": len(self.oob_callbacks),
            "diff_signal": None if not self.diff_signal else asdict(self.diff_signal),
            "diff_benign": None if not self.diff_benign else asdict(self.diff_benign),
        }


@dataclass
class Verdict:
    kind: VerdictKind
    reason: str
    bundle: EvidenceBundle | None = None
    checks: dict[str, bool] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.kind == "PASS"

    def __str__(self) -> str:
        flags = " ".join(f"{k}={'✓' if v else '✗'}" for k, v in self.checks.items())
        return f"[{self.kind}] {self.reason}" + (f"  ({flags})" if flags else "")
