# 面板权限

[配置](../index.md) / [XBoard](index.md) / `permissions`

机器模式和指定节点模式都可以省略这一段。默认不限制面板端口，也不额外限制机器可接收的协议。面板提供路由、插件等能力需要另行授权。

## 结构

以下片段放在单个面板条目内。它只允许 Shadowsocks 和 Snell 使用两个指定端口。两项清单分别校验，端口和协议没有一一对应关系。

```yaml
permissions:
  protocols: [shadowsocks, snell]
  ports: [8443, 8444]
```

## 字段

### protocols

允许的面板协议列表。省略或为空时，机器可以接收所有受支持且通过校验的面板协议，包括后续新增的分配。指定节点始终要匹配自身的 `protocol`。

### ports

端口列表，取值 1 到 65535。省略或为空列表时不额外限制端口。该字段只校验面板下发的端口，不能改写监听地址或端口。

### accept-routes

默认 `false`。允许面板下发节点专用路由，包括拒绝、直连、指定 DNS 和按标签分流。[本地规则](../route/index.md#rules)优先。独立 DNS 监听不应用面板规则。

### local-outbounds

默认空列表。允许面板按标签引用的[本地出站](../outbound.md)名称，例如 `[source-v4]`。要应用面板规则还需启用 `accept-routes`。

### accept-custom-outbounds

默认 `false`。允许面板创建[节点专用出站](outbound.md)。仅向受信任的面板开放。要通过面板路由使用这些出站，还需启用 `accept-routes`。

### reality-targets

默认空列表。精确匹配面板 [REALITY](../shared/tls.md#reality) 目标，例如 `["example.org:443"]`。面板没有给出端口时按 443 匹配，本地授权列表始终包含端口。

### plugins

默认空映射。按面板插件名指定本机程序 `path`、授权选项 `options` 和可选启动参数 `args`。面板的 `plugin_opts` 必须与本地授权选项完全相同。执行程序和启动参数由管理员控制。

```yaml
permissions:
  plugins:
    obfs:
      path: /usr/local/bin/obfs-server
      options: obfs=tls
```

内置 [v2ray-plugin WebSocket 模式](../inbound/shadowsocks.md#transport)无需外部可执行文件。

### unix-socket-dir

允许面板下发 `listen_unix` 的目录。下发路径必须是规范的绝对路径，父目录必须与授权目录相同，不包含子目录。管理员直接设置 [`nodes[].listen-unix`](index.md#nodes) 时无需这项授权。

### websocket-host

默认只允许与面板相同的主机和端口。WebSocket 单独部署时，填写额外允许的 WSS 主机，例如 `"ws.example.org:8443"`。端口要与握手返回地址一致，不含协议头或路径。
