# Mio Linux 部署与恢复

[文档首页](README.md) · [配置参考](configuration/index.md) · [更新与回退](#更新与回退) · [异常恢复与日志](#异常恢复与日志)

先[准备配置](#准备配置)，再根据手里的文件选择部署方式。单文件示例使用 Linux amd64，Docker 镜像支持 Linux amd64 和 arm64。运行服务器无需安装 Go。

| 已有文件 | 部署方式 |
| --- | --- |
| 按[构建说明](../README.md#构建与快速检查)生成的 `dist/mio-linux-amd64` | [前台运行](#前台运行)或[手动安装 systemd 单元](#使用-systemd) |
| 包含 `install.sh`、`SHA256SUMS` 和 `mio` 的完整发行包 | [使用发行包](#使用发行包) |
| 容器镜像 | [使用 Docker](#使用-docker) |

单文件安装和发行包安装都使用 `/opt/mio`。在同一台机器上选用一种布局，避免覆盖现有文件或让多个进程打开同一状态库。

## 前台运行

在仓库根目录检查并运行 DNS 示例。

```bash
chmod +x dist/mio-linux-amd64
./dist/mio-linux-amd64 check -c configs/dns.yaml
./dist/mio-linux-amd64 run -c configs/dns.yaml
```

示例监听 `127.0.0.1:5354`，状态库写入 `configs/data/state.db`。在另一终端[验证 UDP 和 TCP 查询](getting-started.md#独立-dns)，按 Ctrl+C 停止服务。正式部署时请使用单独的[工作目录](configuration/index.md#工作目录)。

## 准备配置

从下表选一份模板，复制后再修改。仅允许管理员和运行账户读取配置与凭据。

| 模板 | 运行前准备 |
| --- | --- |
| [本地 VLESS](../configs/local.yaml) | PEM 证书链、私钥、用户 UUID 文件 |
| [DNS](../configs/dns.yaml) | 确认回环端口空闲、上游可达 |
| [XBoard 机器](../configs/xboard.yaml) | 替换地址、机器编号和令牌，按需[限制端口](configuration/panel/permissions.md#ports) |
| [XBoard 双协议](../deploy/linux/xboard-ss-snell.yaml) | 填写机器凭据，在面板选择 Shadowsocks 加密方式和 Snell 版本 |
| [指定节点](configuration/panel/index.md#指定节点) | 准备服务端令牌，填写节点 ID、协议和所需证书 |
| [完整示例](../configs/full.yaml) | 按需保留各段，准备凭据、证书和[规则文件](../configs/rules/blocked.txt)，替换示例源地址 |

上线前检查[默认直连范围](configuration/route/index.md#final)、[日志中的用户信息](configuration/log.md#level)以及[面板离线授权期限](configuration/panel/sync.md#max-stale)。

## 使用发行包

适用于包含 [安装脚本](../deploy/linux/install.sh) 的完整发行包，需要 systemd 249 或更高版本。从解压目录运行，保留包内文件原样。脚本会检查文件校验清单和 CPU 架构。

```bash
sudo ./install.sh install
```

不带配置时只安装程序和管理工具。将配置另存为 `node.yaml`，把它引用的凭据、证书和规则放到 `/opt/mio` 下的相应目录。确认 `mio` 用户能读取这些文件，再检查、应用并查看服务状态。

```bash
sudo mioctl check node.yaml
sudo mioctl apply node.yaml
sudo mioctl status
sudo mioctl logs -n 50
```

已用脚本安装时，在新包目录执行 `sudo ./install.sh upgrade`。`sudo mioctl rollback` 切回上一版程序，`sudo mioctl restore` 恢复上一份配置。两者都需要对应的历史版本可用。

## 使用 Docker

推送 `vX.Y.Z` 格式的 Git 标签会触发[发布工作流](../.github/workflows/docker.yml)。工作流分别构建并检查 `linux/amd64` 和 `linux/arm64` 镜像，全部通过后将两个架构一起发布到 GHCR 的版本标签和 `latest`。Docker 会按宿主机架构选择镜像，无需在 Compose 中指定 `platform`。

`v1.0.0` 和 `v1.0.1` 只提供 amd64 镜像。部署前可用 `docker buildx imagetools inspect ghcr.io/yuu518/mio:latest` 查看当前标签支持的架构。

从 `v1.0.1` 起，镜像基于 Alpine Linux，默认以容器内的 root 用户（`0:0`）执行 `mio -D . run`。将配置和凭据放入宿主机的 `/opt/mio`，配置文件命名为 `config.yaml`。容器可以修改挂载目录中的文件。使用宿主机网络时，监听地址和端口直接作用于宿主机。

```bash
image=ghcr.io/yuu518/mio:latest
docker run --rm -v /opt/mio:/opt/mio "$image" check
docker run -d --name mio --network host --stop-timeout 60 \
  -v /opt/mio:/opt/mio "$image"
```

可用 `docker exec -it mio /bin/sh` 进入运行中的容器排查问题。[Compose 示例](../deploy/docker/docker-compose.yml) 显式设置了 `user: "0:0"`，即使使用 `v1.0.0` 镜像也会以 root 启动。更新 Compose 文件后，执行 `docker compose up -d --force-recreate mio` 重建已有容器。

如需使用非 root 用户，修改 Compose 的 `user`，或在两条 `docker run` 命令中都加上 `--user UID:GID`。该用户需要能读取配置和凭据、写入状态库。启用文件日志时，还需授予该用户在日志目录中创建、重命名和删除文件的权限。

## 使用 systemd

以下命令在仓库根目录执行，用于手动安装单个二进制文件。将配置保存为 `node.yaml`。如已有 `mio` 用户、服务单元或版本链接，请先核对现有布局。

### 安装文件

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

[配置检查](configuration/index.md#检查)成功后再启动服务。使用文件日志时以退出码为准。服务启动后还需确认实际端口绑定和面板同步结果。

### 启动服务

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

修改主配置或本地用户凭据后，先检查配置再重启服务。原路径下的[证书和规则集内容](configuration/index.md#生效方式)会自动更新。如果通过 `mioctl` 安装，请按[发行包流程](#使用发行包)更新。

以下命令用于手动安装的 systemd 服务。升级前按[迁移说明](configuration/index.md#迁移配置)单独准备 `node.yaml`，核对节点名称和数据库实际路径。先以服务用户运行候选版本检查，失败时不要停服。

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

升级前删除旧的 `log.access`。默认 `info` 会记录本地用户名称或面板用户 ID，以及请求目标，不希望保存时使用 `warn`。排查连接时只改 `log.level` 为 `debug`，检查配置并重启后复现，查到连接 ID 后按 ID 筛选。下例使用文本日志和示例 ID `123456`。

```bash
sudo journalctl --namespace=mio -u mio.service --since "10 minutes ago" --no-pager | grep -F '[123456]'
sudo grep -F '[123456]' /opt/mio/data/mio.log
```

按输出方式选择其中一条。排障后将级别调回日常值。详见[日志分级和排障示例](configuration/log.md#按连接排查)。

进程异常退出后 systemd 自动重启。服务主循环向看门狗发送心跳，超时为 90 秒。正常停止使用 SIGTERM，默认核心关停预算为 15 秒，systemd 等待 60 秒。调大 `timeouts.shutdown` 时请同步增加 `TimeoutStopSec`。异常终止可能损失最后一次检查点之后的增量。遇到数据库错误时先停服并保留原库。
