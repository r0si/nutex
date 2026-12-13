---
name: logic-flaw
description: 业务逻辑漏洞验证：重复提交是否产生重复资源、金额/数量改非法值是否被接受。当接口是创建/下单类且参数含价格数量时使用。
license: MIT
allowed-tools: test_logic send_request get_response remember
---

# 业务逻辑漏洞

扫描器打不了这类：判据不在响应格式里，而在**业务规则**上。

## 两类最常见的

### 1. 重复提交（不幂等）

```
test_logic(url="/order/create", kind="idempotency", body="item=1&qty=1")
```

判据：同一请求发两次，响应里的资源 ID 变了 → 产生了两个订单。

```
第一次 {"order_id":1002}
第二次 {"order_id":1003}   ← 重复建单
```

真实影响：用户连点两下就是两单、重复扣款、重复发货。

如果第二次返回 409/400，说明有防重机制，正常。

### 2. 参数篡改

```
test_logic(url="/cart/amount", kind="tamper", body="price=100", param="price")
```

判据：金额改成负数，服务端**接受并回显**。

```
原值 100 → 改成 -100
响应 {"amount":-100}      ← 缺少服务端校验
```

工具会自动做三件套：baseline（100）/ signal（-100）/ benign（200）。
benign 用来证明"不是因为改了就成功，而是负数真的被接受"。

## 值得测的参数

| 参数名含 | 类型 | 非法值 |
|---|---|---|
| price / amount / total / fee | 金额 | 负数、0 |
| qty / quantity / count | 数量 | 负数、0 |

## 必须排除的干扰

1. **接口本来就幂等**（更新资料、设置开关）→ 不算漏洞
2. **服务端静默纠正**（返回 200 但 amount 还是 100）→ 有校验，不是漏洞
3. **前端校验但后端没校验** → 只有后端接受才算
4. **测试数据污染**：重复提交会真的建单，靶场之外要慎重

## 相关工具

- `test_timing`：时间盲注（如果怀疑参数被拼进 SQL）
- `compare_sessions` / `enum_idor`：越权
- `report_finding`：确认后提交

## 策略限制

写操作（POST/PUT）在默认策略下被禁止（`allow_state_change=false`）。
这是对的 —— 需要显式放开才能测：

```json
{"allow_state_change": true, "max_risk": "L2", "l2_allow_paths": ["/order/", "/cart/"]}
```

`/pay` `/checkout` `/refund` 这类路径在敏感黑名单里，即使放开状态变更也仍被拦。
支付类接口重复调用会真的扣钱，不在靶场里别碰。

## 结论措辞

```
确认：/order/create 不幂等。
证据：同一请求连续两次返回不同订单号（1002 → 1003），
      两次均 200 且字段结构一致。
影响：用户重复提交会产生重复订单。
```
