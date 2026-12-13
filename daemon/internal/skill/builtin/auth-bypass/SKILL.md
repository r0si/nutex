---
name: auth-bypass
description: 目标接口返回 401/403 时的排查手法：默认凭据、认证头变形、路径/方法绕过、前端路由回落识别。当所有 API 都要求登录且没有账号时使用。
license: MIT
allowed-tools: send_request get_response list_endpoints set_session login
---

# 认证绕过排查

当受保护接口返回 401/403，先判断是**真的没权限**还是**没带对凭据**。

## 0. 先跑一遍未授权扫描

```
scan_unauth()
```

它会先请求几个肯定不存在的路径建立基线，再逐端点比对。
与基线高度相似 = 路由回落，跳过；明显不同且 200 = 可疑。

这一步用不了几次请求，但能立刻回答"未登录能看到什么"。
有身份之后也值得再跑一次 —— 对比响应差异能确认哪些接口真的受保护。

## 0.5 有身份后：测权限边界

登录成功后跑一次：

```
map_access(role=<身份名>)
```

它把每个端点的「匿名响应」和「登录响应」并排比较：

| 匿名 → 登录 | 含义 |
|---|---|
| 401 → 200 | 认证边界，正常。这些是登录后才能测的面 |
| 200 → 200 内容一致 | 公开资源，**或者未授权访问**（看含不含用户数据） |
| 200 → 403 | 登录后反而被拒，权限模型异常 |
| 401 → 401 | 身份不够，需要更高权限 |

重点看第二行：登录前后都能读、内容还一致，说明这个接口根本不管身份。

## 1. 先确认是不是 SPA 回落

很多 SPA 对任意路径都返回 200 + 首页 HTML。判断方法：

- 对比一个**肯定不存在**的路径（如 `/api/__definitely_not_exist__`）
- 如果它和真接口返回同样的字节数、同样的 HTML，说明是前端路由回落，不是真接口

**看到 200 不要高兴太早**，先比对不存在路径的响应。

## 2. 找真实的接口清单

接口通常不在 HTML 里，而在 JS bundle：

```
/assets/index-*.js      入口
/assets/api-*.js        接口表（重点）
/assets/constants-*.js  基址与常量
```

接口表常写成模板字面量：`\`/api/agents/${e}/timeline\``。
把 `${...}` 换成 `1` 就是可用路径。

## 3. 默认凭据

按顺序试，注意**提交形态**（form 还是 JSON）：

| 场景 | 常见组合 |
|---|---|
| 演示/演示模式 | `admin/admin`、`demo/demo` |
| 设备/面板 | `admin/password`、`admin/admin123`、`root/root` |
| 刚部署 | `admin/changeme`、`admin/123456` |

提交形态错了会返回「字段缺失」而不是「凭据错误」——
看到 `{"error":"Username and password required"}` 说明字段名或编码不对，不是密码不对。

## 4. 认证头变形

```
Authorization: Bearer <token>
Authorization: <token>          去掉 Bearer
X-Auth-Token: <token>
Cookie: session=<token>
```

有些实现只校验其中一个，换个头就过了。

## 5. 路径与方法绕过

```
/api/users      →  /api/users/      (尾斜杠)
/api/users      →  //api/users      (双斜杠)
/api/users      →  /api/users/..;/ (路径穿越)
/api/users      →  /API/users       (大小写)
/api/users      →  /api/users%00    (空字节)
GET /api/x      →  POST /api/x      (方法差异，有些只拦 GET)
```

nginx 与应用服务器的路径规范化不一致时，这些能绕过路由级 deny。

## 6. 判断结论

| 观察 | 结论 |
|---|---|
| 带不存在路径也 200 同样内容 | SPA 回落，这个"接口"不存在 |
| 401 + `{"error":"unauthorized"}` | 认证层生效，需要凭据 |
| 403 + nginx 页面 | 网关层拦截（可能是 WAF 规则） |
| 200 + 真实数据 | 未授权访问，**这是漏洞** |
