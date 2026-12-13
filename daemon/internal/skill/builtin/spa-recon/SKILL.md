---
name: spa-recon
description: 单页应用（React/Vue/Svelte）的接口发现方法：chunk 跟随、模板字面量提取、基址还原。当首页 HTML 很小且没有任何链接时使用。
license: MIT
allowed-tools: send_request get_response list_endpoints remember
---

# SPA 接口发现

## 症状

```
GET /login → 200, 3940 字节
HTML 里没有 <a href>，只有一个 <div id="root">
爬虫队列立刻耗尽，只拿到 1 个请求集合
```

这不是"目标没东西测"，是**接口全在 JS 里**。

## 步骤

### 1. 抓入口 bundle

```
GET / → 找所有 <script src="...">
```

现代打包器（Vite/Rollup/webpack）会把代码拆成几十个 chunk，
入口只有几十 KB，真正的接口表在别的 chunk 里。

### 2. 跟随 import

入口里会有：

```js
import{a as b}from"./chunk-xyz.js";
import("./LoginPage-AbC123.js")
```

**逐个下载这些 chunk**，再看它们又 import 了什么。
通常 2–3 层就到底了，总数几十个。

### 3. 提取接口路径

接口表长这样：

```js
var z={
  agents:{list:(e="")=>e?`/api/agents?${e}`:`/api/agents`,
          timeline:(e,t="")=>`/api/agents/${e}/timeline${t?`?${t}`:""}`},
  listeners:{list:`/api/listeners`,one:e=>`/api/listeners/${e}`}
}
```

特征：**模板字面量**（反引号），不是普通字符串。
只匹配单双引号会一个都拿不到——这是最常踩的坑。

把 `${...}` 换成 `1` 就是可直接请求的路径。

### 4. 还原基址

看 `constants-*.js` 或搜索：

```
baseURL / BASE_URL / API_BASE / apiBase
```

有些前端把 base 拼在运行时（`${location.origin}/api`），
这种情况下路径就是相对的。

### 4.5 读内联运行配置（最容易漏的一步）

后端域名经常**不在任何链接里**，只写在首页 HTML 的内联脚本：

```html
<script>window.__NUXT__={};window.__NUXT__.config={public:{
  SITE_URL:"https://store.example.com",
  strapi:{url:"https://str.example.com",prefix:"/api",admin:"/admin"}
}}</script>
<!-- Next.js: <script id="__NEXT_DATA__">{"runtimeConfig":{...}}</script> -->
<!-- 通用: window.__ENV__ / window.__INITIAL_STATE__ / import.meta.env 产物 -->
```

判据：**只要目标有「服务端抓取」类参数（图片代理、URL 预览、webhook 测试、附件下载），
这些 host 就是白名单候选，必须挨个试。**

三步：

1. 抓首页 HTML 全文（不是首页 200 的字节数，是 body）；
2. 搜 `__NUXT__` / `__NEXT_DATA__` / `__INITIAL_STATE__` / `runtimeConfig` /
   `apiBase` / `api_base` / `VITE_`，把命中的那段脚本里的 `https://host` 全取出来，
   只留**与目标同注册域**的（`store.a.com` → 收 `a.com` 的其它子域）；
3. 对参数名命中 `url/path/src/image/callback/redirect/target` 的端点，用这些 host
   换路径做三组对照：

```
baseline: ?url=https://<自家对象存储>/<真实存在的图片>
signal:   ?url=https://<后端 host>/admin/init        ← 200 且含后台特征 = 受限 SSRF
benign:   ?url=https://<随便一个非白名单域>/x.png     ← 应 400/403，证明是白名单
```

**注意**：`?path=` / `?src=` / `?image=` 这类参数同样要试，
它们只是把 host 藏进了服务端默认值里。

**不要把 `400 图片地址不合法` 当终点**：它只能证明「这个 host 不在白名单」，
不能证明「这个参数不抓取」。换 host 继续试，直到找出哪些 host 会 200。

### 5. 验证路径真实性

**必做**：拿一个肯定不存在的路径比一下。

```
GET /api/__not_exist__  → 200, 3940B  ← 和 /api/agents 一样
说明这是 SPA 回落，不是真接口
```

真接口通常返回 401/403 或 JSON，回落返回 HTML 且字节数固定。

## 判断有没有收获

| 观察 | 含义 |
|---|---|
| 所有 /api/* 都返回同样字节的 HTML | 全部是回落，接口在别的前缀 |
| /api/* 返回 401 + 短 JSON | 真接口，需要认证 |
| /api/* 返回 400 + 错误信息 | 真接口，参数不对 |
| 某些路径返回不同长度 | 找到了真接口 |

## 常见前缀

```
/api/  /v1/  /api/v1/  /graphql  /rpc  /admin/api/
/_next/data/   (Next.js)
/wp-json/      (WordPress)
```

如果 `/api/` 全回落，试试把已知 chunk 里的路径前缀统计一遍——
出现最多的那个就是真前缀。
