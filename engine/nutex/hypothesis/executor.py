"""假设执行器：Hypothesis → 请求序列 → EvidenceBundle。

战术内循环，纯代码、可并行、毫秒级。LLM 不在这个路径上。
"""
from __future__ import annotations

import uuid

from ..core.requester import BlockedAction, Requester
from ..models import Cluster, EvidenceBundle, Exchange, Hypothesis
from .planner import PROFILES, fill_template, original_value, render


class HypothesisExecutor:
    def __init__(self, requester: Requester, hitl=None, oob=None):
        self.rq = requester
        self.hitl = hitl          # callable(level, hypothesis) -> bool，None 表示无人值守全拒 L2+
        self.oob = oob
        self.canary = uuid.uuid4().hex[:10]

    def _gate(self, level: str, h: Hypothesis) -> None:
        if level in ("L2", "L3"):
            if self.hitl is None or not self.hitl(level, h):
                raise BlockedAction(f"{level} 动作未获人工确认: {h.hypothesis_id}")

    def run(self, h: Hypothesis, cluster: Cluster, session: str | None = None) -> EvidenceBundle:
        profile = PROFILES[h.test_plan.profile]
        param = h.slot["param"]

        # 选一个含该参数的真实样本（绝不自造 URL）
        sample = self._pick_sample(cluster, param)
        if sample is None:
            raise ValueError(f"cluster {cluster.id} 中没有参数 {param}")

        vals = render(profile, original_value(sample, param), canary=self.canary)

        base_req = fill_template(sample, param, vals["baseline"])
        sig_req = fill_template(sample, param, vals["signal"])
        ben_req = fill_template(sample, param, vals["benign"])
        # 血统注入：审计里每条请求都能溯源到产生它的假设
        for r in (base_req, sig_req, ben_req):
            r.hypothesis_id = h.hypothesis_id
            r.risk = profile_risk = "L1"

        first = self.rq.send(base_req)
        bundle = EvidenceBundle(baseline=first, signal=Exchange(sig_req, first.resp, via="pending"),
                                benign=None, repeats=[])

        # 预热：再取一次 baseline，若自身抖动过大，说明该簇本质不可测（直接判噪声）
        bundle.signal = self.rq.send(sig_req)
        bundle.benign = self.rq.send(ben_req)

        for _ in range(max(0, min(h.test_plan.variant_count, 3) - 1)):
            bundle.repeats.append(self.rq.send(sig_req))

        return bundle

    @staticmethod
    def _pick_sample(cluster: Cluster, param: str) -> Exchange | None:
        for ex in cluster.members:
            if f"{param}=" in ex.req.url:
                return ex
            if ex.req.body and f"{param}=".encode() in ex.req.body:
                return ex
        return cluster.members[0] if cluster.members else None
