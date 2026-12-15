# FastPeer

[English](README.md) · **简体中文** · [下载最新正式版](https://github.com/leeechsh/fastpeer/releases/latest)

FastPeer 把不同网络中的电脑和服务器连成一个虚拟 IPv4 网络。两台设备即使都位于 NAT 后，也可以尝试建立直连，再通过组网 IP 使用 SSH、远程桌面或其他服务。只需要访问个别端口时，也可以配置 TCP/UDP 端口转发或 SOCKS5 代理。

默认网关是 `fastpeer.cslee.cc:27183`。网关负责设备登录、分配组网配置并交换打洞信令。客户端通过 UDP/QUIC 或 TCP 尝试直连。启用[中继策略](docs/node-relay.zh-CN.md)的 Mesh 组网可先用私有站点传输对端组网流量。授权节点中继就绪后优先使用节点，直连验证成功后优先直连。路径失效时客户端会选择仍可用的路径。未获授权的设备继续尝试直连。

## 安装

向网关管理员领取 **16 位接入 Token**。安装脚本会询问 Token，也可以留空，稍后在「连接设置」填写。统一安装入口跟随 GitHub 最新正式版；脚本根据系统和处理器选择整包，优先从镜像下载，失败时回退 GitHub，并核对 SHA-256。

| 平台 | 正式版支持 | 安装后如何打开 |
| --- | --- | --- |
| macOS 13 及以上 | Apple Silicon、Intel | 打开「应用程序」中的 FastPeer，点击菜单栏图标 |
| Windows | x86_64 | 从「开始」菜单打开 FastPeer，点击通知区域图标 |
| Linux | x86_64、aarch64 | 运行 `fastpeer` 打开终端界面，或用 `fastpeer status` 查看状态 |

**macOS 和 Linux** 在终端运行以下命令。安装系统服务时需要 root 或 sudo 权限。

```bash
curl -fsSL 'https://gh.cslee.cc/fastpeer/install' | bash
```

**Windows** 在管理员 PowerShell 中运行以下命令。

```powershell
& ([scriptblock]::Create((irm 'https://gh.cslee.cc/fastpeer/install?os=windows')))
```

仅下载并校验时，macOS/Linux 将末尾的 `bash` 改为 `bash -s -- --dry-run`，Windows 在命令末尾加 `-DryRun`。从早期 `cslee` 或 `0.1.x` 迁移时，请先用旧版对应的卸载工具移除旧安装，再安装当前版本。彻底卸载会删除节点身份；远程操作前请确保还有其他登录方式。

## 连接第一台对端

1. 在两台设备上分别安装 FastPeer，用各自的接入凭据登录同一组网。
2. 由管理员在网关为两台设备分别分配唯一的虚拟 IP，并配置为对端。
3. 在托盘或终端界面打开「节点」，找到对端的名称、组网 IP 和链路状态。「已登录网关」表示控制连接正常。对端显示直连或正在使用中继时，用它的组网 IP 测试 `ping` 或连接 SSH 等实际服务。

关闭托盘或退出终端界面后，后台服务继续运行。要临时停用网络，可以在「后台服务」中选择停止；重新启动会沿用配置和节点身份。Linux 普通用户可以查看状态，修改连接配置需要 root 或 `fastpeer` 组权限。

## 手动更新和网关更新

三端都可以在界面中选择「检查更新」。Linux 也可以直接使用命令行：

```bash
fastpeer update --check
sudo fastpeer update
```

手动更新和网关下发共用客户端更新器。网关通知目标版本，由客户端获取公开的 Ed25519 签名清单，校验文件大小和 SHA-256，然后一起替换核心和界面。更新会重启服务，隧道会短暂断开。

手动更新只需能访问发布源且本机服务就绪，网关暂时不可达时也可升级。网关下发更新还要求设备重新登录。若新服务未能稳定启动，更新器会尝试恢复上一版。已有本机快照时，Linux 可执行 `sudo fastpeer update --rollback` 手动回退。

卸载当前版本时，macOS/Linux 将安装命令末尾改为 `bash -s -- --uninstall`，Windows 在安装命令末尾加 `-Uninstall`。这样会保留配置和节点身份。需要一并删除时，改用 `--purge` 或 `-Purge`。

## 网络与排查

- **已登录但没有对端。** 先核对两台设备在网关上的组网、对端配置和虚拟 IP。「节点」列出本机已知的对端，管理员可在网关查看全网设备。
- **能看到对端但一直在建链。** 查看双方日志中的传输方式和 NAT 探测结果。TCP 和 UDP 的映射可能不同；代理或 VPN 也可能改变出口。排查时可对照同一次建链在两端的日志。
- **已直连但 ping 不通。** 检查目标虚拟 IP、到该地址的路由和对端的 ICMP 防火墙规则，再测试实际要用的服务端口。

后台核心的可执行文件沿用名称 `fastp2p`。macOS/Linux 的核心日志在 `/tmp/fastpeer/fastp2p.log`，Windows 在 `%SystemRoot%\Temp\fastpeer\fastp2p.log`。端口转发和代理配置分别见[端口转发示例](config.example.json)与 [SOCKS5 示例](config.socks5.example.json)。

## 开发与许可

FastPeer 的网络核心使用 C，桌面托盘和 Linux 终端界面使用 Go 与 NSGo。核心源自 [FastP2P](https://github.com/windows0041/fastp2p)，其设计借鉴了 [OpenP2P](https://github.com/openp2p-cn/openp2p) 和 [EasyTier](https://github.com/EasyTier/EasyTier)。项目使用 [MIT 许可证](LICENSE)。

- 嵌入网络核心可参考 [C SDK 头文件](include/fastp2p.h) 和[最小示例](examples/embed.c)。
- 0.4.0 开发分支的 [IPv4 接口与状态](docs/ip-io.zh-CN.md) 支持宿主收发原始 IPv4 包，无需由 FastPeer 创建系统虚拟网卡。
- 0.4.0 开发分支支持[普通用户无 TUN 接入](docs/no-tun.zh-CN.md)，可通过本地 SOCKS5 或 TCP、UDP 端口转发访问组网设备。
- 界面开发、服务权限和本机控制接口见[界面开发文档](ui/README.md)。
- 各平台的依赖安装、编译、测试和打包命令见 [GitHub Actions 工作流](.github/workflows/build.yml)。正式发布使用 `fastpeer-vX.Y.Z` 标签，版本号与 `ui/VERSION`、`ui/nsgo.yaml` 保持一致。
