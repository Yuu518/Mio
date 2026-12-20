# Mio 文档

Mio 可以直接从 YAML 读取本地用户，也可以从 XBoard 同步节点和用户。两种方式可以同时使用，还可以单独运行 DNS 服务。

[快速开始](getting-started.md) · [Linux 部署](linux.md) · [配置参考](configuration/index.md) · [完整 YAML](../configs/full.yaml)

## 快速开始

| 使用场景 | 从这里开始 |
| --- | --- |
| 用一个端口接收 HTTP 和 SOCKS5 请求 | [在本机运行 Mixed](getting-started.md#本地代理) |
| 使用单密钥连接 SS2022 | [生成密钥并配置 Shadowsocks](configuration/inbound/shadowsocks.md#结构) |
| 从面板同步一台机器或几个节点 | [接入 XBoard](getting-started.md#xboard) |
| 验证 DNS 拒绝规则 | [独立 DNS 服务](getting-started.md#独立-dns) |
| 从旧格式升级 | [迁移配置](configuration/index.md#迁移配置) · [更新与回退](linux.md#更新与回退) |

## 配置

| 分组 | 参考 |
| --- | --- |
| [入站](configuration/inbound/index.md) | [按认证方式和监听协议选择入站](configuration/inbound/index.md#type) |
| 共享字段 | [监听](configuration/shared/listen.md) · [用户与限速](configuration/shared/user.md) · [TLS 与 REALITY](configuration/shared/tls.md) · [传输](configuration/shared/transport.md) · [多路复用](configuration/shared/multiplex.md) |
| [XBoard](configuration/panel/index.md) | [权限](configuration/panel/permissions.md) · [证书](configuration/panel/tls.md) · [同步和离线快照](configuration/panel/sync.md) · [上报和用户策略](configuration/panel/report.md) · [接口兼容性](configuration/panel/compatibility.md) |
| [DNS](configuration/dns/index.md) | [上游](configuration/dns/index.md#servers) · [监听](configuration/dns/index.md#listener) · [缓存](configuration/dns/cache.md) · [持久化](configuration/state.md#store-dns) |
| [路由](configuration/route/index.md) | [规则](configuration/route/rule.md) · [规则集](configuration/route/rule-set.md) · [出站](configuration/outbound.md) |
| 运行设置 | [日志](configuration/log.md) · [状态库](configuration/state.md) · [资源限制](configuration/limits.md) · [超时](configuration/timeouts.md) |

### 入站协议

| 认证方式 | 协议 |
| --- | --- |
| 匿名或用户名和密码 | [Mixed](configuration/inbound/mixed.md) · [SOCKS5](configuration/inbound/socks.md) · [HTTP](configuration/inbound/http.md) |
| 密码或密钥 | [Shadowsocks](configuration/inbound/shadowsocks.md) · [Snell](configuration/inbound/snell.md) · [Trojan](configuration/inbound/trojan.md) · [AnyTLS](configuration/inbound/anytls.md) · [Hysteria 2](configuration/inbound/hysteria2.md) |
| UUID | [VLESS](configuration/inbound/vless.md) · [VMess](configuration/inbound/vmess.md) |
| UUID 和密码 | [TUIC](configuration/inbound/tuic.md) |
| 用户名和密码 | [Naive](configuration/inbound/naive.md) · [Mieru](configuration/inbound/mieru.md) |

## 运维与验证

- [前台运行](linux.md#前台运行) · [Docker](linux.md#使用-docker) · [systemd](linux.md#使用-systemd) · [发行包与 mioctl](linux.md#使用发行包)
- [命令行和工作目录](configuration/index.md#检查) · [配置生效方式](configuration/index.md#生效方式) · [排查连接失败](configuration/log.md#按连接排查)
- [Unix 套接字与 Cloudflare Tunnel](configuration/shared/listen.md#unix-套接字和端口监听) · [面板自定义出口](configuration/panel/outbound.md)
- [XBoard 凭据迁移](configuration/panel/compatibility.md#迁移) · [双机压测工具](../tools/bench/README.md)

[返回项目首页](../README.md)
