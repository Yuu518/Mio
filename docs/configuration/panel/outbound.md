# 面板自定义出站

[配置](../index.md) / [XBoard](index.md) / [权限](permissions.md)

## 结构

以下 YAML 放在面板条目内，允许该面板创建节点专用出站并下发引用它的规则。

```yaml
permissions:
  accept-routes: true
  accept-custom-outbounds: true
```

## 面板数据

下面的 JSON 由面板下发。`custom_outbounds` 定义节点可用的出站。`custom_routes` 使用 `outboundTag` 引用，普通面板规则使用 `action_value` 引用。标签不能覆盖[本地出站](../outbound.md)。

```json
{
  "custom_outbounds": [
    {
      "tag": "upstream",
      "protocol": "socks",
      "settings": {
        "servers": [{"address": "proxy.example.org", "port": 1080}]
      }
    }
  ],
  "custom_routes": [
    {"type": "field", "domain": ["domain:example.org"], "network": "tcp", "outboundTag": "upstream"}
  ]
}
```

| 出站协议 | 支持范围 |
| --- | --- |
| `freedom`、`direct`、`blackhole`、`reject` | 直连、指定 `sendThrough` 或拒绝 |
| `http`、`socks` | HTTP CONNECT、SOCKS5 的 TCP 连接，可选单个 `users` 项中的 `user` 和 `pass` |
| `shadowsocks` | 单个 `servers` 项中的 `method`、`password`，AEAD 和 SS2022，TCP 和原生 UDP。额外开启 TLS 时仅 TCP |
| `trojan` | 单个 `servers` 项中的 `password`，要求 TLS，支持 TCP 和 UDP |
| `vmess`、`vless` | 单个 `vnext` 项和一个 UUID 用户，TCP 和 UDP。VMess 使用 AEAD，VLESS 出站使用基础模式 |

代理出站支持 `tcp` 或 `raw` 传输。启用 TLS 时设置 `streamSettings.security` 为 `tls`，可用 `tlsSettings.serverName` 指定服务器名称。Mio 会校验证书。

代理目标按路由规则匹配。代理上游地址由已授权的面板出站指定，请核对上游的可达范围。代理失败或目标网络不受支持时拒绝该次连接，不回退直连。
