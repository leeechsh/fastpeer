# FastPeer

[English](README.md) · **简体中文** · [下载正式版](https://github.com/leeechsh/fastpeer/releases/latest) · [管理设备](https://fastpeer.cslee.cc/)

FastPeer 将不同网络中的电脑和服务器接入同一个虚拟 IPv4 网络。给服务器分配一个组网 IP 后，笔记本就可以用这个地址连接 SSH、远程桌面或文件共享。即使两台设备都在 NAT 后，也可以尝试直连。

**优先直连，困难网络可用中继。** 两台设备之间有流量时才建立连接。允许中继时，双方先用最早就绪的路径传输数据，同时继续打洞，直连验证通过后自动切换。

## 安装

安装后用 Microsoft 账号登录，不需要接入码。登录同一账号的设备会自动组成一个网络。没有桌面的服务器运行 `fastpeer login`，在手机或其他电脑上打开显示的网址，登录后把网页给出的代码粘贴回来。使用自建网关时，给 macOS 和 Linux 安装脚本加上 `--server 主机:端口`，或在「连接设置」点「使用自建网关」，再输入管理员提供的 16 位接入码（Token）。FastPeer 自带的网关只能用账号登录，不接受 Token。

| 平台 | 支持的架构 | 打开方式 |
| --- | --- | --- |
| macOS 13 及以上 | Apple Silicon、Intel | 在「应用程序」打开 FastPeer，点击菜单栏图标 |
| Windows | x86_64 | 从「开始」菜单打开 FastPeer，点击通知区域图标 |
| Linux | x86_64、aarch64 | 运行 `fastpeer` 打开终端界面，或用 `fastpeer status` 查看状态 |

**macOS / Linux** 在终端执行。安装系统服务需要管理员权限。

```bash
curl -fsSL 'https://gh.cslee.cc/fastpeer/install' | bash
```

**Windows** 在管理员 PowerShell 中执行。

```powershell
& ([scriptblock]::Create((irm 'https://gh.cslee.cc/fastpeer/install?os=windows')))
```

安装入口跟随 GitHub 最新正式版，按架构选择整包，优先使用镜像，失败时回退 GitHub，并校验 SHA-256。只想检查下载和包校验时，将上面的 `| bash` 改为 `| bash -s -- --dry-run`，或在 PowerShell 命令末尾追加 `-DryRun`。默认的 TUN 模式需要创建虚拟网卡的权限。Linux 容器使用 TUN 时还需具备 `/dev/net/tun` 和 `CAP_NET_ADMIN`。

Linux 安装脚本默认使用 `--mode auto`，无法创建 TUN 时回退到无 TUN 模式。可用 `--mode tun` 强制要求网卡，或用 `--mode no-tun` 跳过网卡检查。没有服务管理器的新环境自动采用当前用户安装。用户后台和系统服务使用相同的 CLI。AutoDL 等容器可将上方命令末尾的 `| bash` 换成 `| bash -s -- --user --no-tun`，按提示登录。**本机其他用户也能访问免密 SOCKS5 代理。** 迁移时先停止旧前台实例，再使用最新安装脚本，详见[用户安装说明](docs/no-tun.zh-CN.md#linux-用户安装)。

从早期 `cslee` 或 `0.1.x` 版本迁移时，先用对应版本的卸载工具移除旧安装。远程操作前请保留其他登录方式。

## 连接第一台对端

以下步骤使用默认的 TUN 模式。只需要应用主动访问对端时，也可选择[无 TUN 模式](#无-tun-接入)。

1. 两台设备登录同一个账号。使用自建网关时，分别填写接入码。如果启用了人工审批，请管理员核对设备身份并批准入网。
2. 同一账号的设备自动分配组网 IP。使用自建网关时，管理员在「组网配置」分配不同的组网 IP，并确认分组允许互访。默认按对端添加 IPv4 主机路由。启用共享网段后，对应子网也可经指定节点访问。
3. 在托盘或终端界面查看本机和对端地址。假设服务器的组网 IP 为 `10.10.10.40`，可先测试 IP 连通性，再连接实际服务。

```bash
ping 10.10.10.40
ssh user@10.10.10.40
```

只需开放单个服务时，可参考 [TCP/UDP 端口转发](config.example.json) 和 [SOCKS5 代理](config.socks5.example.json) 的配置示例。

### 无 TUN 接入

使用配套的界面和核心时，在 macOS、Windows 托盘或 Linux 终端界面选择「切换到无 TUN」，将应用的 SOCKS5 代理指向 `127.0.0.1:1080`。使用节点名时，让代理解析名称。假设对端在 8080 端口提供 HTTP 服务，可这样测试。

```bash
curl --proxy socks5h://127.0.0.1:1080 http://10.10.10.40:8080/
```

0.4.2 将无 TUN 模式扩展为用户态 IPv4 组网。其他 Mesh 节点可直接 Ping 组网地址，并按网关授权访问本机 TCP、UDP 服务。本机出站仍使用应用代理或转发，不添加系统路由。**本机其他用户也能使用免密 SOCKS5。** 在线切换会中断已有连接并重连，保留节点身份。详见[无 TUN 接入指南](docs/no-tun.zh-CN.md)。

## 如何选路

网关通过 WSS 处理登录、组网配置、授权和打洞信令。客户端比较多个目的地看到的 TCP、UDP 映射，分析端口步长、端口块和多个公网出口，再与对端协商候选地址。双方确认可用路径后，按下表的优先级传输组网流量。

| 路径 | 数据经过哪里 | 何时使用 |
| --- | --- | --- |
| 直连 | 本机 ↔ 对端 | 局域网可达，或经 UDP/QUIC、TCP 建链成功 |
| 中继站点 | 本机 ↔ 独立 WSS 站点 ↔ 对端 | 组网允许使用中继，直连尚未建立 |

两台设备之间只有一条加密连接，电脑会一直保持，组网流量、转发和代理都走这条连接。手机有流量时才建立，空闲两分钟后断开。允许中继时，哪条路径先就绪就先用哪条，直连验证通过后切到直连，已有的 TCP 流不会中断。FastPeer 设备不再为其他设备转发流量。

实现细节见引擎文档：[组网](https://github.com/leeechsh/FastWire/blob/main/docs/mesh.zh-CN.md)、[转发](https://github.com/leeechsh/FastWire/blob/main/docs/forward.zh-CN.md)、[中继站点](https://github.com/leeechsh/FastWire/blob/main/docs/site-relay.zh-CN.md)。

### 版本差异

| 客户端版本 | 网络能力 |
| --- | --- |
| 0.3.0 | 支持多站点切换、节点中继和共享 QUIC 通道。旧版提供者最多支持 4 组配对 |
| [0.3.1](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.3.1/ui/releases/0.3.1.md) | 遇到 Fake-IP 或多个公网出口时，用打洞所用的 UDP 套接字复核映射。节点中继按需配对，有其他可用路径时可在空闲 45 秒后释放配对。配合网关 1.10.0 及以上版本可调至最多 64 组，实际负载取决于带宽和 CPU |
| [0.6.0](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.6.0/ui/releases/0.6.0.md) | 换用新的网络引擎，**不能与 0.5.4 及更早版本互连，所有设备都要更新**。电脑一直保持连接，换路时连接不断，端口转发更快。设备不再为其他设备中继，改由中继站点负责。网关和站点需要 1.34.0 或更高版本，新旧客户端混用同一账号时网关需要 1.34.1 |
| [0.5.1](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.5.1/ui/releases/0.5.1.md) | 自带网关只能用账号登录，不再接受 Token，0.5.0 里手动填写的 Token 更新后也会清除。自建网关不受影响。 |
| [0.5.0](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.5.0/ui/releases/0.5.0.md) | 改用 Microsoft 账号登录，同一账号的设备自动组网。用 Token 接入自带网关的设备更新后需要重新登录，自建网关不受影响。 |
| [0.4.8](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.8/ui/releases/0.4.8.md) | QUIC 只用 v2，与 0.4.7 及更早版本的 QUIC 隧道会回退到 TCP 或中继。加解密更快，改进对称 NAT 预测，DNS 解析不再阻塞主循环。 |
| [0.4.7](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.7/ui/releases/0.4.7.md) | 修复 macOS 和 iOS 内存泄漏：每条 JSON 消息漏 1.5 KB，运行三天约 339 MB。 |
| [0.4.6](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.6/ui/releases/0.4.6.md) | 同组自动节点中继复用已验证的 QUIC 直连，默认策略下设备可为同组成员转发流量。 |
| [0.4.5](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.5/ui/releases/0.4.5.md) | 托盘实时面板显示各节点当前路径，无 TUN 模式支持 Mesh 端口转发，区分节点离线与不可达，减少状态上报 |
| [0.4.4](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.4/ui/releases/0.4.4.md) | Mesh 客户端向网关报告直连端点、网卡依据、往返延迟与最近的发送路径切换 |
| [0.4.3](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.3/ui/releases/0.4.3.md) | 直连稳定后再从中继切回，改进 macOS 和 Linux 安装提示 |
| [0.4.2](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.2/ui/releases/0.4.2.md) | 无 TUN 用户态入站、在线管理端口转发和 Linux 用户后台 |
| [0.4.1](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.1/ui/releases/0.4.1.md) | 向网关上报应用类型和设备名称 |
| [0.4.0](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.0/ui/releases/0.4.0.md) | 可切换 TUN 和无 TUN 模式，应用可通过 SOCKS5 或本地端口转发访问对端 |

**0.6.0 不能与 0.5.4 及更早的客户端互通。** 请先将网关升级到 1.34.1、中继站点升级到 1.34.0 或更高版本，再同时升级两端。配置、登录和设备身份都会保留。

安装版本以[正式发布页](https://github.com/leeechsh/fastpeer/releases/latest)为准。测试版与正式版可能使用相同版本号，已安装同版本测试包的设备需手动安装正式包。自行编译时请检出相应标签，`main` 的代码可能与发布版本不同。

## 日常使用

在 macOS 或 Windows 托盘点击节点，或在 Linux 终端界面选择「测延迟」。也可以一次测试全部在线节点。显示值是当前连接的往返时间，直连和中继都能测。Linux 命令行示例如下。

```bash
fastpeer status
fastpeer ping 10.10.10.40
fastpeer ping --all
```

`fastpeer ping` 会在需要时先建立连接，可能要等几秒。它只能测组网成员。

- **已登录网关** 表示控制连接可用。对端能否收发数据，要看各自的链路状态。
- 电脑会和所有在线的对端一直保持连接，打通的线路不会因空闲而放弃。没有流量时每分钟只发几个小包。手机为了省电，有流量时才连接。
- **待用** 表示对端在线，目前没有流量，所以没有建立连接。发出第一个数据包时会自动连接。
- **对方需要更新** 表示对方的版本太旧，无法与本机连接，请更新对方设备。
- **未连通** 在测延迟后出现，表示既没有直连，也没有双方都能用的中继。请在网关检查两台设备的中继权限。

退出托盘或终端界面后，后台服务继续运行。可在「后台服务」中停止或启动服务，配置和节点身份会保留。Windows 和 Linux 的普通用户可查看状态和测延迟，修改设置需要操作员权限。

## 更新、回退和卸载

三端均可在界面选择「检查更新」。Linux 也可执行以下命令。

```bash
fastpeer update --check
sudo fastpeer update
```

手动更新和网关下发共用本机更新器。网关只通知目标版本。客户端验证公开清单的 Ed25519 签名、文件大小和 SHA-256，随后一起更新核心和界面。服务重启会短暂中断隧道。

**更新到 0.5.0 后需要登录。** 用 Token 接入 FastPeer 自带网关的设备会断开并变为「尚未登录」，请用 Microsoft 账号登录。只能通过 FastPeer 访问的远程设备，更新前请先准备其他登录方式。自建网关不受影响。

手动更新允许网关暂时不可达，只要能访问发布源且新服务通过本机健康检查。网关下发的更新还要求设备重新登录。健康检查失败时更新器会尝试恢复上一版。Linux 保有快照时可用 `sudo fastpeer update --rollback` 手动回退。

| 操作 | macOS / Linux 替换安装命令末尾的 `bash` | Windows 在安装命令末尾追加 |
| --- | --- | --- |
| 卸载，保留配置和节点身份 | `bash -s -- --uninstall` | `-Uninstall` |
| 彻底移除配置和身份 | `bash -s -- --purge` | `-Purge` |

## 排查连接问题

| 现象 | 建议检查 |
| --- | --- |
| 已登录但看不到对端 | 确认双方已获准加入同一网络，组网 IP 唯一且分组允许互访 |
| 持续建链或频繁切换 | 按同一隧道 ID 对照两端日志。检查 NAT 映射、UDP 可达性和代理 DNS 是否给网关返回 Fake-IP |
| 有路径但应用不通 | 核对目标地址的实际路由、防火墙和服务监听端口。ICMP 被禁时直接测试应用 |

后台程序沿用 `fastp2p` 名称。核心日志位于 macOS/Linux 的 `/tmp/fastpeer/fastp2p.log` 和 Windows 的 `%SystemRoot%\Temp\fastpeer\fastp2p.log`。分享日志前请移除接入凭据和登录 URL。

## 开发与许可

FastPeer 的 C 网络核心源自 [FastP2P](https://github.com/windows0041/fastp2p)，其设计借鉴了 [OpenP2P](https://github.com/openp2p-cn/openp2p) 和 [EasyTier](https://github.com/EasyTier/EasyTier)。托盘和终端界面使用 Go 与 NSGo。项目使用 [MIT 许可证](LICENSE)。

- 网络引擎在独立仓库 [FastWire](https://github.com/leeechsh/FastWire)，以子模块 `fastwire/` 引用。克隆时加 `--recurse-submodules`，已有仓库运行 `git submodule update --init`。
- [C SDK 头文件](https://github.com/leeechsh/FastWire/blob/main/include/fastp2p.h) · [设备网络服务接口](https://github.com/leeechsh/FastWire/blob/main/include/fastp2p_service.h) · [最小嵌入示例](https://github.com/leeechsh/FastWire/blob/main/examples/embed.c) · [界面与本机控制接口](ui/README.md)
- 宿主程序可通过 [IPv4 回调与网络状态接口](https://github.com/leeechsh/FastWire/blob/main/docs/ip-io.zh-CN.md)直接收发原始 IPv4 包，自行管理网络接入。
- [构建、测试和打包工作流](.github/workflows/build.yml)使用 `fastpeer-vX.Y.Z` 发布标签，版本号与 `ui/VERSION`、`ui/nsgo.yaml` 保持一致。
