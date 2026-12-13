"""攻击面折叠：归一化 → 聚类 → 打分 → 精选。

纯确定性代码，零 token，可单测。这是整个系统的第一等公民：
10 万条流量进来，200 张卡片出去，且不丢可利用信号。
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from urllib.parse import urlparse, parse_qsl, urlencode

from ..models import Cluster, Exchange

# ---------------------------------------------------------------- 归一化

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,}$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")

STATIC_EXT = {".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
              ".woff2", ".ttf", ".map", ".webp", ".avif", ".mp4", ".pdf"}

# 版本号段要保留（/api/v1/user 不应该变成 /api/{id}/user）
_VERSION_RE = re.compile(r"^v\d+$")


def classify_value(v: str) -> str:
    if v == "":
        return "empty"
    if _UUID_RE.match(v):
        return "uuid"
    if _JWT_RE.match(v):
        return "jwt"
    if _EMAIL_RE.match(v):
        return "email"
    if _HEX_RE.match(v):
        return "hex"
    if v.isdigit():
        return "num"
    # 字母数字混合的资源标识符（1000a / ord_88f2 / inv2024x）→ 动态段
    if len(v) <= 32 and re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
        return "id"
    if re.match(r"^-?\d+\.\d+$", v):
        return "float"
    if re.match(r"^\d{4}-\d{2}-\d{2}", v):
        return "date"
    if "/" in v or "\\" in v:
        return "path"
    if v.startswith(("http://", "https://", "//")):
        return "url"
    if _B64_RE.match(v):
        return "b64"
    if " " in v:
        return "text"
    return "str"


def normalize_path(path: str) -> str:
    segs = [s for s in path.split("/") if s != ""]
    out = []
    for s in segs:
        if _VERSION_RE.match(s):
            out.append(s)
            continue
        t = classify_value(s)
        if t in {"num", "uuid", "hex", "jwt", "email", "b64", "float", "id"} or len(s) > 32:
            out.append("{" + t + "}")
        else:
            out.append(s)
    return "/" + "/".join(out)


def normalize_url(url: str) -> tuple[str, list[str]]:
    """返回 (模板URL, 参数名列表)。模板里 query 值被类型化，路径动态段被折叠。"""
    u = urlparse(url)
    tmpl_path = normalize_path(u.path)
    params = []
    if u.query:
        pairs = parse_qsl(u.query, keep_blank_values=True)
        q = []
        for k, v in pairs:
            params.append(k)
            q.append((k, "{" + classify_value(v) + "}"))
        tmpl = f"{u.scheme}://{u.netloc}{tmpl_path}?{urlencode(q)}"
    else:
        tmpl = f"{u.scheme}://{u.netloc}{tmpl_path}"
    return tmpl, params


def is_static(url: str) -> bool:
    p = urlparse(url).path.lower()
    return any(p.endswith(e) for e in STATIC_EXT)


# ---------------------------------------------------------------- 打分

SENSITIVE_PARAM_HINTS = {
    # 高价值参数名 → 权重
    "id": 3, "uid": 3, "userid": 3, "user_id": 3, "pid": 2, "order": 2, "orderid": 3,
    "url": 4, "uri": 4, "next": 3, "redirect": 4, "redirect_uri": 4, "return": 2,
    "callback": 4, "cb": 2, "target": 3, "dest": 3, "desturl": 4, "continue": 2,
    "file": 4, "filename": 4, "path": 4, "dir": 3, "folder": 3, "template": 3, "tpl": 3,
    "cmd": 5, "exec": 5, "command": 5, "shell": 5, "ping": 4, "host": 3, "ip": 3,
    "q": 2, "s": 2, "query": 2, "search": 2, "keyword": 2, "kw": 2,
    "amount": 3, "price": 3, "money": 3, "total": 2, "qty": 2, "quantity": 2,
    "role": 4, "roleid": 4, "perm": 4, "admin": 3, "is_admin": 4, "level": 2,
    "token": 2, "key": 2, "apikey": 3, "api_key": 3, "secret": 3, "debug": 3,
    "lang": 2, "locale": 1, "page": 1, "size": 1, "type": 1, "action": 3, "method": 3,
    "name": 1, "email": 2, "phone": 2, "passwd": 3, "password": 3, "pwd": 3,
    "xml": 3, "json": 2, "data": 2, "payload": 3, "input": 2, "view": 2, "p": 1,
}

ERROR_SIGNATURES = [
    "SQL syntax", "SQLState", "mysql_fetch", "MySqlException", "ORA-0", "PostgreSQL",
    "SQLite/JDBCDriver", "Unclosed quotation mark", "quoted string not properly terminated",
    "java.lang.NullPointerException", "at java.", "at org.springframework",
    "System.NullReferenceException", "Traceback (most recent call last)",
    "Django Version", "ThinkPHP", "Laravel", "Whoops", "Symfony\\Component",
    "Warning: include(", "Notice: Undefined", "Fatal error:", "stack trace:",
    "PHPSESSID=", "Microsoft OLE DB Provider", "ODBC SQL Server Driver",
    "org.apache.", "com.mysql.jdbc", "pg_query", "psycopg2",
]

INTERESTING_STATUS = {200, 201, 400, 401, 403, 405, 500, 501}


def score_cluster(c: Cluster) -> tuple[float, dict[str, float]]:
    b: dict[str, float] = {}

    # w1: 有参数才有机可乘
    b["params"] = min(len(c.params), 4) * 1.5 if c.params else 0.0

    # w2: 敏感参数名
    b["sensitive_param"] = min(
        sum(SENSITIVE_PARAM_HINTS.get(p.lower(), 0) for p in c.params), 10
    )

    # w3: 状态码多样性（403/500 说明存在权限边界或崩溃点）
    codes = c.status_codes
    interesting = [s for s in codes if s in INTERESTING_STATUS]
    b["status_diversity"] = min(len(interesting), 3) * 1.2
    if 403 in codes or 401 in codes:
        b["status_diversity"] += 1.5

    # w4: 响应体含框架/DB 报错特征（"已经在漏了"的直接信号）
    hits = 0
    for ex in c.members[:8]:
        t = ex.resp.text[:20000]
        hits += sum(1 for sig in ERROR_SIGNATURES if sig in t)
    b["error_leak"] = min(hits, 6) * 2.0

    # w5: 响应长度方差大 → 参数真的改变行为
    b["behavioral"] = min(c.len_variance_ratio * 10, 5.0)

    # w6: 来源加权（JS 静态提取出来的隐藏接口先验概率最高）
    src_w = {"js": 3.0, "oob": 2.0, "flow": 2.5, "proxy": 1.0, "crawl": 0.5, "brute": 2.0}
    b["source"] = max((src_w.get(s, 0.0) for s in c.source_hints), default=0.0)

    # w7: 请求量太小 → 可能是死链/404，降权
    if c.size == 1:
        b["source"] -= 0.5

    # w8: 全是 404/静态资源 → 直接打到地板
    if all(s in (404, 410) for s in codes):
        b["dead"] = -6.0
    if any(m.req.url.lower().split("?")[0].endswith(tuple(STATIC_EXT)) for m in c.members[:3]):
        b["static"] = -4.0

    total = max(0.0, sum(b.values()))
    return total, b


# ---------------------------------------------------------------- 聚类

def _cluster_id(method: str, template: str, params: list[str]) -> str:
    h = hashlib.sha1(f"{method}|{template}|{','.join(sorted(params))}".encode()).hexdigest()
    return "c_" + h[:8]


def cluster_exchanges(exchanges: list[Exchange],
                      drop_static: bool = True) -> list[Cluster]:
    buckets: dict[str, Cluster] = {}
    for ex in exchanges:
        if drop_static and is_static(ex.req.url):
            continue
        tmpl, params = normalize_url(ex.req.url)
        cid = _cluster_id(ex.req.method.upper(), tmpl, params)
        c = buckets.get(cid)
        if c is None:
            c = Cluster(id=cid, method=ex.req.method.upper(), url_template=tmpl,
                        params=params, source_hints=set())
            buckets[cid] = c
        c.members.append(ex)
        c.source_hints.add(ex.via)

    clusters = list(buckets.values())
    for c in clusters:
        c.score, c.score_breakdown = score_cluster(c)
    clusters.sort(key=lambda x: x.score, reverse=True)
    return clusters


def fold(exchanges: list[Exchange], top_k: int = 80, min_score: float = 0.0,
         drop_static: bool = True) -> tuple[list[Cluster], dict]:
    """完整折叠流程，返回 (给模型看的簇列表, 统计信息)。"""
    all_clusters = cluster_exchanges(exchanges, drop_static=drop_static)
    selected = [c for c in all_clusters if c.score >= min_score][:top_k]
    stats = {
        "raw_exchanges": len(exchanges),
        "raw_unique_urls": len({e.req.url for e in exchanges}),
        "templates": len({c.url_template for c in all_clusters}),
        "clusters": len(all_clusters),
        "selected": len(selected),
        "compression": round(len(exchanges) / max(len(selected), 1), 1),
        "token_saving": round(1 - len(selected) / max(len(all_clusters), 1), 3),
    }
    return selected, stats
