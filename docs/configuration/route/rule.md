# 路由规则

[配置](../index.md) / [路由](index.md) / `rules`

## 结构

下例拒绝访问 `example.org` 及其子域的 TCP 80 和 443 端口。不同字段必须同时匹配，同一列表内命中任意值即可。

```yaml
route:
  rules:
    - domain-suffix: [example.org]
      network: tcp
      port: [80, 443]
      action: reject
  final: direct
```

## 字段

### inbound

单个入站名称，例如 `local-vless`。本地入站使用 [`name`](../inbound/index.md#name)。面板节点的日志名与内部计量标识不同，不能直接把日志里的 `main-8` 当成本地入站名称。

### protocol

单个入站协议类型，例如 `shadowsocks`、`vless`。匹配客户端接入 Mio 的协议。

### network

单个目标网络，取值 `tcp` 或 `udp`。注意这里写单值，入站的 [`network`](../shared/listen.md#network) 写列表。

### 其他匹配条件

下列字段均为列表。

| 字段 | 匹配内容 | 示例 |
| --- | --- | --- |
| `domain` | 完整域名 | `[www.example.org]` |
| `domain-suffix` | 域名本身及所有子域 | `[example.org]` |
| `domain-keyword` | 域名中包含的字符串 | `[static]` |
| `domain-regex` | Go 正则表达式 | `['^cdn[0-9]+[.]example[.]org$']` |
| `ip-cidr` | 目的地址或解析出的候选 IP | `[192.0.2.0/24]` |
| `source-ip-cidr` | 客户端来源网段 | `[10.0.0.0/8]` |
| `port` | 目标端口，1 到 65535 | `[443, 8443]` |
| `user` | 用户 ID | `[7, 8]` |
| `rule-set` | 已定义的[规则集](rule-set.md)名称 | `[blocked, networks]` |

匹配前将域名转为小写并去掉末尾的点。正则表达式直接作用于处理后的域名。客户端只提供 IP 时没有可供匹配的原始域名。

### action

与 `outbound` **二选一**。`direct` 直连，`reject` 拒绝。没有写任何匹配条件的主配置规则会匹配所有请求，之后的规则不会生效。

### outbound

引用[出站名称](../outbound.md#name)。填写未定义的名称会导致配置检查失败。

## 只允许访问一项服务

将这段 `route` 用于[本地 VLESS 示例](../../../configs/local.yaml)，只允许用户 1001 访问一台 Tailscale 设备的 TCP 443。Mio 所在主机需已有到该地址的网络路径。

```yaml
route:
  rules:
    - inbound: local-vless
      user: [1001]
      network: tcp
      ip-cidr: [100.101.102.103/32]
      port: [443]
      action: direct
  final: reject
```

`final: reject` 也会拒绝未匹配的公网目标和其他入站。若同时运行[独立 DNS 监听](../dns/index.md#listener)，请为没有用户身份的查询单独考虑放行条件。
