# XBoard

[配置](../index.md) / `panels`

每个面板条目选择一种节点来源。使用机器令牌时由面板决定节点列表，使用服务端令牌时在本地列出节点。

| 来源 | API 版本 | 凭据 | 节点来源字段 |
| --- | --- | --- | --- |
| 机器 | V2 | 机器令牌 | `machine-id` |
| 指定节点 | V2 或 V1 | 服务端令牌 | `nodes` |

## 结构

以下配置使用 V2 机器模式。将机器令牌单独保存到 `secrets/xboard-machine`，替换面板地址和机器编号。

```yaml
panels:
  - name: main
    type: xboard
    api:
      version: 2
      url: https://panel.example.com
      token-file: secrets/xboard-machine
    machine-id: 1
    sync:
      mode: auto
```

## 指定节点

同一面板的节点可以共用 API 地址和服务端令牌。只接入一个节点时保留一个列表项。下例仅为 Trojan 节点指定本地证书。

```yaml
panels:
  - name: main
    type: xboard
    api:
      version: 2
      url: https://panel.example.com
      token-file: secrets/xboard-server
    nodes:
      - id: 1
        protocol: shadowsocks
      - id: 2
        protocol: snell
      - id: 8
        protocol: trojan
        tls:
          cert-file: tls/fullchain.pem
          key-file: tls/privkey.pem
```

## 字段

### name

**必填。** 唯一面板名称。最长 128 字节，不能包含 `/`、`:` 或空字符。与本地入站及指定节点共用名称空间。

### type

**必填。** 固定为 `xboard`。

### enabled

默认 `true`。设为 `false` 可停用整个面板条目。

### api

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `version` | 是 | `1` 或 `2`。V1 只支持指定节点和轮询 |
| `variant` | 否 | 仅 V1 使用，默认 `uniproxy`。`tidalab` 仅适用于 Trojan、Shadowsocks |
| `url` | 是 | 面板根地址，Mio 自动拼接 API 路径。不能带用户信息、查询串或片段。仅回环 IP 允许 HTTP，其余使用 HTTPS |
| `token` | 二选一 | 单行令牌，最长 4096 字节，不能有首尾空白，建议加引号 |
| `token-file` | 二选一 | 单行令牌文件路径，文件最多 4096 字节 |
| `timeout` | 否 | 请求超时，默认 `10s`，可设 `1s` 到 `24h` |

凭据格式和 V2 的认证方式由 Mio [自动识别](compatibility.md)。更改令牌后先完成一次在线同步，再验证离线恢复。

### machine-id

与 `nodes` **二选一**。正整数，仅 V2。机器成员共享控制连接。面板分配的节点还要通过[本地权限检查](permissions.md)。

### nodes

与 `machine-id` **二选一**。非空列表。各节点独立同步用户、保存快照、上报流量。

| 字段 | 说明 |
| --- | --- |
| `id` | 必填。同一面板内唯一的正整数 |
| `protocol` | 必填。与[面板节点协议](compatibility.md#独立协议凭据)一致。Mixed 仅供本地入站使用 |
| `name` | 默认使用面板名和节点编号，例如 `main-8`。调整列表顺序不改变名称 |
| `enabled` | 默认 `true`。设为 `false` 可单独停用该节点 |
| `listen-unix` | 本地指定的 [Unix 套接字](../shared/listen.md#unix-套接字和端口监听)路径，优先于面板下发值 |
| `use-panel-port` | 配置套接字后默认仅监听套接字。设为 `true` 同时监听面板端口。设为 `false` 时必须在本地指定 `listen-unix` |
| `tls` | 整段替换面板的 [`node-tls`](tls.md)，不会逐项合并 |

将多个旧条目合并为一个面板时，用 `nodes[].name` 保留原名称，保持 API 地址、令牌来源、节点选项和状态库路径一致，便于复用原有快照和待上报流量。

### 其他字段

| 字段 | 作用 |
| --- | --- |
| [`permissions`](permissions.md) | 限制协议、端口、路由和外部插件 |
| [`node-tls`](tls.md) | 指定本地证书或授权证书生成 |
| [`sync`](sync.md) | 轮询、通知、增量同步和离线期限 |
| [`snapshot`](sync.md#snapshot) | 保存节点和用户供重启恢复 |
| [`report`](report.md) | 流量、在线用户和节点状态 |
| [`user-policy`](report.md#user-policy) | 共享带宽和设备限制 |

[机器模板](../../../configs/xboard.yaml) · [仅允许 Shadowsocks 和 Snell](../../../deploy/linux/xboard-ss-snell.yaml) · [V1、V2 混合示例](../../../configs/full.yaml)
