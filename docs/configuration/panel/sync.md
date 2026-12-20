# 同步与离线快照

[配置](../index.md) / [XBoard](index.md)

`sync` 决定多久更新一次授权、面板失联后还能使用多久。`snapshot` 决定重启时能否恢复上次确认的节点和用户。

## 结构

以下片段放在面板条目内。示例允许最长 6 小时的离线授权。省略拉取周期，让面板调整同步频率。

```yaml
sync:
  mode: auto
  max-stale: 6h
  reconnect:
    initial-delay: 2s
    max-delay: 2m
    jitter-ratio: 0.2
snapshot:
  enabled: true
```

## sync

### mode

| 值 | 行为 |
| --- | --- |
| `poll` | 默认值。定期通过 HTTP 拉取。V1 仅支持此模式 |
| `auto` | 尝试协商 WebSocket 通知，定期通过 HTTP 校准 |
| `notify` | 用 WebSocket 消息触发刷新，用户数据通过 HTTP 拉取 |
| `delta` | 面板支持时直接应用用户增删和变更，不支持时使用通知。遇到无法确认的事件会重新拉取全量数据 |

机器成员变动通过通知刷新。WebSocket 使用独立主机时参阅 [`websocket-host`](permissions.md#websocket-host)。

### pull-interval

省略时初始为 `1m`，随后使用面板策略。设置 `1s` 到 `24h` 的正时长可固定周期。上报频率由 [`report.interval`](report.md#interval) 另外控制。

### max-stale

默认 `0s`，离线授权不设期限。也可指定至少 `1s` 的时长，从最后一次成功同步算起。离线期间无法得知新的用户撤销。需要控制停用延迟时，请设置有限期限。

| 事件 | 已有授权的处理 |
| --- | --- |
| 网络超时、普通 HTTP 故障 | 在有效期内沿用上次确认的授权 |
| 返回有效的空用户列表 | 撤销该节点所有用户 |
| 机器列表移除成员 | 停止对应节点 |
| 指定节点明确停用，或 HTTP 410 携带 `X-Xboard-Node-State: unavailable` | 关闭节点并清除对应离线快照 |
| 离线期限已过 | 停止使用过期授权，等待重新同步 |

### reconnect

WebSocket 断开后逐步延长重连间隔。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `initial-delay` | `2s` | 初始间隔，至少 `1s` |
| `max-delay` | `2m` | 不小于初始间隔，不超过 `1h` |
| `jitter-ratio` | `0` | 范围 0 到 1。`0.2` 表示在基准间隔上下浮动最多 20% |

## snapshot

### enabled

默认 `true`。启动时先从[状态库](../state.md)恢复有效快照，再后台请求面板。首次运行、快照失效或更换面板参数后，需要成功完成在线同步。

设为 `false` 并重启会删除该面板的离线快照。流量账本、证书及已确认的接口升级状态保留。

### encryption-key-file

可选。省略时用面板令牌派生快照密钥。独立密钥文件保存 32 字节随机值的标准 Base64 文本，可用 `openssl rand -base64 32` 生成。启用[托管证书](tls.md#allowed-cert-modes)时必须提供此文件，即使关闭快照也一样。

快照与面板配置和令牌有关。修改令牌或节点配置后，先确认用户已经重新加载，再依赖离线恢复。

<details>
<summary>用户更新和旧快照迁移</summary>

当前快照版本为 5。升级时不兼容的旧认证快照需要在线重新拉取。沿用原状态库即可保留流量账本和证书。

节点按用户 ID 分别加密保存用户记录。一次事务同时提交用户变动、用于防止旧列表覆盖增量的临时记录和节点校验信息。HTTP 全量列表仍需完整比较，单纯调整顺序不会重写所有用户。限速和设备限制变化无需重建协议认证表。

凭据变更时，Hysteria 2、Trojan 和 Naive 支持增量调整认证索引。TUIC 和 Mieru 可能重建监听器，影响同节点的其他连接。被撤销用户的恢复条件见[凭据版本](compatibility.md#凭据版本)。

</details>
