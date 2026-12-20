# Mio Linux amd64 部署与恢复

按 [README](../README.md#构建与快速检查) 构建 `dist/mio-linux-amd64`。部署时只需要这个二进制文件、配置和配置引用的资料。目标机器无需安装 Go。下文假设当前目录是仓库根目录，服务器为 Linux x86-64。

## 前台运行

```bash
chmod +x dist/mio-linux-amd64
./dist/mio-linux-amd64 check -c configs/dns.yaml
./dist/mio-linux-amd64 run -c configs/dns.yaml
```

DNS 示例监听 `127.0.0.1:5354`，运行后状态库写入 `configs/data/state.db`。生产环境建议使用单独的工作目录。`-D /opt/mio` 默认加载 `/opt/mio/config.yaml`，配置里的相对路径也以该目录为准。省略 `-D` 时相对路径按 YAML 所在目录解析。`-state-dir` 只影响状态库。每个实例必须使用独立的数据库。

## 准备配置

[机器模式](../configs/xboard.yaml) 需要替换 `api.url`、`machine-id` 和 `api.token`。可以在 `api` 中用 `token-file: secrets/xboard-machine` 替代内联令牌，两者只能保留一个。配置和凭据应仅对管理员和运行用户可读。

- 机器模式可省略 `permissions`。指定节点时用 `nodes`，每个节点提供 `id` 和 `protocol`。机器和节点模式都可用 `permissions.ports` 限制面板端口。
- [双协议模板](../deploy/linux/xboard-ss-snell.yaml) 只允许 Shadowsocks 和 Snell。请在面板选择 SS2022 加密方式和 Snell 版本。`sync.max-stale` 默认 `0s`，离线授权不设时限。
- [本地入站](../configs/local.yaml) 需要 PEM 证书链、私钥和 UUID。[完整示例](../configs/full.yaml) 还引用 `rules/blocked.txt`，请将[规则文件](../configs/rules/blocked.txt)放到工作目录的对应位置。
- **默认 `route.final` 为 `direct`。** 公网、私网、回环和 Tailscale 都使用相同路由。仅允许指定服务时，请配置 `route.rules` 并将 `route.final` 设为 `reject`。详见[配置参考](configuration.md)。

## 使用 Docker

只有推送 `vX.Y.Z` 格式的 Git 标签才会触发[发布工作流](../.github/workflows/docker.yml)。例如，推送 `v1.0.0` 后，工作流会用该标签指向的提交构建 Linux amd64 镜像。配置检查通过后，工作流将镜像推送到 GHCR，同时更新 `v1.0.0` 和 `latest` 两个镜像标签。

镜像默认以非 root 用户执行 `mio -D . run`。将配置和凭据放入宿主机的 `/opt/mio`，配置文件命名为 `config.yaml`。下面的示例使用当前用户的 UID 和 GID，需确保该用户能读取配置并写入状态目录。使用宿主机网络时，监听地址和端口直接作用于宿主机。

```bash
image=ghcr.io/yuu518/mio:v1.0.0
docker run --rm --user "$(id -u):$(id -g)" -v /opt/mio:/opt/mio "$image" check
docker run -d --name mio --network host --stop-timeout 60 \
  --user "$(id -u):$(id -g)" -v /opt/mio:/opt/mio "$image"
```

## 使用 systemd

以下步骤用于全新安装。已有 `mio` 用户、单元或安装脚本管理的符号链接时，请先核对现有布局。不要直接覆盖指向旧版本目录的链接。将已填写的配置保存为 `node.yaml`，并准备好所需文件。

```bash
sudo useradd --system --user-group --no-create-home --home-dir /opt/mio/data --shell /usr/sbin/nologin mio
sudo install -d -m 0755 -o root -g root /opt/mio
sudo install -d -m 0700 -o mio -g mio /opt/mio/data
sudo install -d -m 0750 -o root -g mio /opt/mio/secrets /opt/mio/tls /opt/mio/rules
sudo install -o root -g root -m 0755 dist/mio-linux-amd64 /opt/mio/mio
sudo install -o root -g mio -m 0640 node.yaml /opt/mio/config.yaml
```

将令牌、证书、私钥和规则放到相应目录，建议文件归 `root:mio` 所有、权限 `0640`。模板使用 `state.path: data/state.db`。若省略该字段，内置路径 `state.db` 会落在只允许 root 写入的工作目录。自定义状态目录时，请提前授予 mio 用户写入权限。

```bash
sudo -u mio /opt/mio/mio check -D /opt/mio
```

检查会校验本地凭据、资源预算、协议初始化、DNS 和本地规则，检查状态库所在目录和已有文件的访问权限。不会启动监听、创建数据库、拉取面板或下载远程规则。日志输出到文件时，检查成功可能没有终端输出，退出码为 0。检查失败请先修复再继续。

[服务模板](../deploy/linux/mio.service) 使用独立的 journald 命名空间。下面的命令适用于 systemd 254 及以上。249 至 253 请先在单元中移除 `RestartSteps` 和 `RestartMaxDelaySec` 并改用固定的 `RestartSec=30s`。

```bash
sudo install -m 0644 deploy/linux/mio.service /etc/systemd/system/mio.service
sudo install -Dm 0644 deploy/linux/journald@mio.conf /etc/systemd/journald@mio.conf.d/40-mio.conf
sudo systemd-analyze verify /etc/systemd/system/mio.service
sudo systemctl daemon-reload
sudo systemctl enable --now mio.service
sudo systemctl status mio.service
```

服务通过 `-D .` 从 `/opt/mio` 加载配置，使用 `ProtectSystem=strict`，允许在该目录内按文件权限写入。额外可写目录需通过 `systemctl edit mio.service` 添加 `ReadWritePaths`。模板不会开放防火墙端口，请核对实际需要的 TCP 和 UDP 入口。

## 更新与回退

同一格式下，本地凭据、常规路由、并发拨号及 `log.level` 可热重载，失败时保留运行中的配置。修改其他日志设置、全局预算、DNS、面板、状态库、超时或 `route.dial-timeout` 需要重启。修改面板令牌后先确认同步成功，再依赖离线快照。

**新版只接受新 YAML。** 升级前按新示例单独准备 `node.yaml`，核对节点名称和数据库实际路径。以下命令用于上面的单文件部署。先以服务用户运行候选版本检查，失败时不要停服。

```bash
sudo install -o root -g root -m 0755 dist/mio-linux-amd64 /opt/mio/mio.next
sudo install -o root -g mio -m 0640 node.yaml /opt/mio/config.next.yaml
sudo -u mio /opt/mio/mio.next check -D /opt/mio -c config.next.yaml
```

安排维护窗口，正常停服后备份二进制、配置、凭据和状态库。确认备份可用再执行替换。

```bash
sudo systemctl stop mio.service
sudo cp -a /opt/mio/mio /opt/mio/mio.previous
sudo cp -a /opt/mio/config.yaml /opt/mio/config.previous.yaml
sudo mv /opt/mio/mio.next /opt/mio/mio
sudo mv /opt/mio/config.next.yaml /opt/mio/config.yaml
sudo systemctl start mio.service
sudo systemctl status mio.service
```

回退时先停服，用 `mio.previous` 和 `config.previous.yaml` 恢复匹配的程序和配置，检查通过后再启动。跨版本请核对数据库兼容性。直接覆盖当前账本可能导致漏报或重复计量。

已有 `mioctl` 管理的安装仍使用原来的目录、服务和校验清单。可以继续用 `mioctl check`、`mioctl apply` 和 `mioctl logs` 管理已安装的版本。迁移到单文件部署前，先核对 `systemctl cat mio.service`、工作目录、状态目录和符号链接。保留原有凭据和状态库，避免两个实例同时运行。

## 异常恢复与日志

```bash
sudo journalctl --namespace=mio -u mio.service -f
sudo journalctl -u mio.service -n 50 --no-pager
sudo systemctl show mio.service -p MainPID -p NRestarts -p Result
```

第一条命令查看独立运行日志，第二条查看服务管理器记录的启停信息。选择 `log.output: data/mio.log` 时用 `sudo tail -F /opt/mio/data/mio.log` 查看文件日志。日志和状态库必须使用不同路径。

升级前删除旧的 `log.access`。默认 `info` 会记录用户 ID 和请求目标，不希望保存时使用 `warn`。排查连接时只改 `log.level` 为 `debug`，等配置重载后复现，查到连接 ID 后按 ID 筛选。下例使用文本日志和示例 ID `123456`。

```bash
sudo journalctl --namespace=mio -u mio.service --since "10 minutes ago" --no-pager | grep -F '[123456]'
sudo grep -F '[123456]' /opt/mio/data/mio.log
```

按输出方式选择其中一条。排障后将级别调回日常值。详见[日志分级和排障示例](configuration.md#日志级别与示例)。

进程异常退出后 systemd 自动重启。服务主循环向看门狗发送心跳，超时为 90 秒。正常停止使用 SIGTERM，默认核心关停预算为 15 秒，systemd 等待 60 秒。调大 `timeouts.shutdown` 时请同步增加 `TimeoutStopSec`。异常终止可能损失最后一次检查点之后的增量。遇到数据库错误时先停服并保留原库。
