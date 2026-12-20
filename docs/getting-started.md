# 快速开始

先按[构建说明](../README.md#构建与快速检查)准备 Mio。下文假设 Linux 上的可执行文件名为 `mio`，已加入 `PATH`。在一个可写的空目录中选择下面一种配置，保存为 `config.yaml`。每个运行实例使用独立目录。

## 本地代理

这个 [Mixed 入站](configuration/inbound/mixed.md) 只监听本机。把示例密码改成自己的密码。为了方便验证，示例只允许访问本机的 TCP 8000 端口。

```yaml
inbounds:
  - name: local
    type: mixed
    listen: 127.0.0.1
    port: 7890
    username: demo
    password: "replace-with-your-password"

route:
  rules:
    - ip-cidr: [127.0.0.1/32]
      port: [8000]
      network: tcp
      action: direct
  final: reject
```

检查配置并启动。检查成功时终端显示 `configuration OK`。

```sh
mio check -D . && mio run -D .
```

另开终端，用 Python 3 在**另一个空目录**提供测试页面，避免把配置文件暴露给 HTTP 客户端。

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

在第三个终端分别通过 HTTP 和 SOCKS5 访问。两次都按提示输入同一密码，都应收到 `200 OK`。`--noproxy ""` 防止 curl 绕过代理直连回环地址。

```sh
curl --noproxy "" -I -x http://127.0.0.1:7890 -U demo http://127.0.0.1:8000/
curl --noproxy "" -I -x socks5h://127.0.0.1:7890 -U demo http://127.0.0.1:8000/
```

测试结束后在两个服务终端分别按 Ctrl+C。要访问其他目标，先调整[路由规则](configuration/route/rule.md)。要增加账号，改用[多用户配置](configuration/shared/user.md#users)。

## XBoard

如果面板已经给机器分配节点，复制[机器模式示例](../configs/xboard.yaml)，替换面板地址、机器编号和机器令牌。只接入指定节点时，改用[节点列表和服务端令牌](configuration/panel/index.md#指定节点)。

```sh
chmod 600 config.yaml
mio check -D . && mio run -D .
```

`check` 不会登录面板。首次运行需要联网同步。看到对应节点加载用户的日志后，用该节点的订阅发起一次请求，核对日志中的节点名、用户 ID 和目标。只看到进程启动成功时，继续检查[面板权限](configuration/panel/permissions.md)和[证书](configuration/panel/tls.md)。

> 面板可以分配新的监听端口。上线前确认允许的协议和端口，并检查[默认路由](configuration/route/index.md#final)是否符合访问范围。

## 独立 DNS

将 [DNS 示例](../configs/dns.yaml) 保存为 `config.yaml`，启动本机 UDP 和 TCP 监听。

```sh
mio check -D . && mio run -D .
```

在另一终端查询示例中被拒绝的域名。

```sh
dig @127.0.0.1 -p 5354 denied.example A
dig @127.0.0.1 -p 5354 denied.example A +tcp
```

两次都应返回 `status: NXDOMAIN`。这验证了本地监听和拒绝规则。再查询一个已知有 A 记录的域名，确认[上游](configuration/dns/index.md#servers)可达。

[文档首页](README.md) · [配置参考](configuration/index.md) · [部署为 systemd 服务](linux.md#使用-systemd)
