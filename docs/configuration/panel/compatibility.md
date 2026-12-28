# XBoard 接口兼容性

[配置](../index.md) / [XBoard](index.md)

Mio 分别识别面板认证方式、用户凭据格式和流量回执。接入旧面板只需指定正确的 API 版本和节点来源。

## V1 节点示例

```yaml
panels:
  - name: legacy
    api:
      version: 1
      variant: uniproxy
      url: https://panel.example.org
      token-file: secrets/xboard-server
    nodes:
      - id: 12
        protocol: snell
```

## 令牌认证

V2 默认使用 Bearer。首次探测配置、机器成员或握手接口时，仅当 HTTP 422 明确表示缺少 `token`，Mio 才会改用查询参数重试一次。令牌错误、其他校验错误或上报请求不会触发这个重试。

识别成功后，HTTP 和 WebSocket 共用结果。重启或更换令牌后重新识别。使用查询参数超过 30 分钟后，下次探测会优先尝试 Bearer。

> V1 和部分旧版 V2 会在请求 URL 中携带令牌。请从面板和反向代理的访问日志中排除查询串。

## 独立协议凭据

新版 V2 和 V1 UniProxy 在用户列表及 WebSocket 用户事件中提供 `credential_protocol`。除下表的 SS2022 外，使用对应的协议名。用户记录包含 `id`、`revision`、`credential`、`speed_limit` 和 `device_limit`。

| 节点协议 | `credential_protocol` | `credential` 字段 |
| --- | --- | --- |
| VMess、VLESS | `vmess`、`vless` | `uuid` |
| TUIC v5 | `tuic` | `uuid`、`password` |
| SOCKS5、HTTP、Naive、Mieru | `socks`、`http`、`naive`、`mieru` | `username`、`password` |
| Trojan、AnyTLS、Hysteria 2 | `trojan`、`anytls`、`hysteria2` | `password` |
| Snell | `snell` | `psk` |
| 传统 Shadowsocks | `shadowsocks` | `password` |
| SS2022 AES-128、AES-256 | `ss2022_aes128`、`ss2022_aes256` | `key` |

凭据字段区分大小写，不能重复、留空或混入其他协议字段。SS2022 的机器密钥由节点配置的 `server_key` 下发，父子节点共用。客户端按[多用户结构](../inbound/shadowsocks.md#多用户结构)组合机器密钥和用户密钥。

### 凭据版本

`revision` 从 1 开始，按用户和协议独立递增。删除事件必须携带 `id` 和对应版本。缺失版本、版本倒退或增量格式不符会触发全量核对。被撤销的用户需要全量列表重新确认授权，仅提高增量事件版本不能重新授权。

V1 Tidalab 的 Trojan 和传统 Shadowsocks 沿用各自的密码字段，新版还需提供 `revision`。

## 旧版 UUID

旧版 V2 和 V1 UniProxy 使用 `id`、`uuid`，删除事件只需 `id`。旧版 Tidalab 的 Trojan 或传统 Shadowsocks 在密码字段中传递 UUID。

| 协议 | 旧版 UUID 的用途 |
| --- | --- |
| VMess、VLESS | UUID |
| TUIC | 同时用作 UUID 和密码 |
| SOCKS5、HTTP、Naive、Mieru | 同时用作用户名和密码 |
| SS2022 | 取原 UUID 字符串的前 16 或 32 字节，标准 Base64 编码作为用户密钥 |
| 其他支持的协议 | 密码或 PSK |

## 迁移

同一批用户不能混用两种格式。可以先升级 Mio，再升级 XBoard。切换格式时进行全量同步。如果用户凭据和 SS2022 机器密钥保持不变，客户端可以继续使用原订阅。凭据或密钥变化后，受影响的用户需要刷新订阅。

一旦确认新版格式，Mio 会在状态库记录升级状态。即使关闭离线快照，该节点也不会重新接受旧版用户列表。同步失败时现有授权仍受 [`max-stale`](sync.md#max-stale) 限制。

V2 的 `node_config` 格式同时要求 `report_ack` 和 `report_parts`。确认分项回执后不再回退。旧版扁平格式从 `base_config` 读取周期。具体行为见[流量确认](report.md#流量确认)。

## 传输映射

| 面板字段 | Mio 处理方式 |
| --- | --- |
| `tls: 2` 和 `tls_settings` | VLESS 或 Trojan 的 REALITY，需授权[目标主机和端口](permissions.md#reality-targets) |
| `network: ws` | WebSocket 入站精确匹配 `networkSettings.path`，忽略 `host` 和 `headers.Host`。路径不匹配或收到普通 HTTP 请求时返回 `404`。本地入站仍按配置匹配 `host` |
| `network: xhttp` 或 `splithttp` | 从 `networkSettings` 及 `extra` 读取 [XHTTP](../shared/transport.md#xhttp) 参数 |
| `network: mkcp` 或 `kcp` | 从 `networkSettings` 读取 [mKCP](../shared/transport.md#mkcp) 参数 |
| `plugin`、`plugin_opts` | 使用内置 WebSocket 或[已授权插件](permissions.md#plugins) |
| `listen_unix` | 必须符合[套接字目录授权](permissions.md#unix-socket-dir) |
