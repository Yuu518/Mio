# 出站

[配置](index.md) / `outbounds`

普通直连可直接使用 `action: direct`。需要指定源 IP 时，创建具名直连出站，再在[路由规则](route/rule.md#outbound)或 [`final`](route/index.md#final) 中引用。

要优先或仅使用 IPv4、IPv6，请设置 [`route.strategy`](route/index.md#strategy)。该策略对所有出站生效。绑定源地址时，确保它与目标地址族兼容。

## 结构

将示例中的 `192.0.2.10` 替换为本机可用的源地址。只有访问 `via-source.example` 及其子域时才使用该地址。

```yaml
outbounds:
  - name: source-v4
    type: direct
    bind-address: 192.0.2.10

route:
  rules:
    - domain-suffix: [via-source.example]
      outbound: source-v4
  final: direct
```

## 字段

### name

**必填。** 唯一的出站名称，不能使用保留名称 `direct` 或 `reject`。

### type

**必填。** 本地出站仅支持 `direct`。XBoard 下发的代理出站另见[面板自定义出站](panel/outbound.md)。

### bind-address

**必填。** 发起连接时绑定的本机 IPv4 或 IPv6 地址，不含端口。配置检查可以验证地址格式，实际拨号时还要求源地址可用且与目标地址族兼容。
