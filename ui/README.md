# FastPeer 0.5.0

界面是独立的 Go 模块，使用 NSGo v0.6.0。Windows 与 macOS 使用系统托盘，Linux 使用终端界面。网络由 C 服务负责，安装包附带配套的 FastP2P C 核心。界面版本由 `ui/VERSION` 定义。设置显示已安装后台的版本，界面单独升级不会改变 Token、节点身份或后台的发布标签。

## 接入模式

默认使用 TUN。macOS、Windows 托盘及 Linux 终端界面均可切到无 TUN 用户态组网。Mesh 对端可直接 Ping 本机并按网关授权访问本机 TCP 和 UDP 服务。本机应用通过 SOCKS5 主动访问其他节点（默认 `127.0.0.1:1080`，本机所有用户可免密使用）。切换会中断已有连接并保存选择。查看[入站授权和普通用户前台用法](../docs/no-tun.zh-CN.md)。

```sh
fastpeer mode
fastpeer mode no-tun --port 1080 --reconnect
fastpeer mode tun --reconnect
```

## 后台管理

系统服务和 Linux 用户后台使用相同的连接、状态、模式和转发命令。可使用 `fastpeer start`、`fastpeer stop`、`fastpeer restart`、`fastpeer logs` 与 `fastpeer logs -f`。管理系统服务或读取系统日志可能需要额外权限。执行 `disconnect` 只断开组网，执行 `stop` 则停止后台并保留上次连接意愿。

Linux 用户安装的界面和核心位于 `~/.local/share/fastpeer/standalone/`。运行其中的 `fastpeer` 可打开终端界面。它只使用同目录的 `control.sock`。启动器通过独立会话托管核心，核心异常退出后重试，停止时仅向自己的子进程发送信号。用户安装不需要 sudo，容器重启后需重新执行 `fastpeer start`。详见[用户后台说明](../docs/no-tun.zh-CN.md#用户后台管理)。

## 端口转发

macOS、Windows 打开「连接设置 → 管理端口转发」，Linux 在终端界面选择「管理端口转发」。TUN 模式通常直接访问组网 IP 即可。

**Mesh 转发**适用于无 TUN 模式。选择「添加 Mesh 转发」，填写规则名、本机端口、目标节点名或组网 IPv4、目标端口，业务协议可选 TCP 或 UDP。发起端只监听 `127.0.0.1`，同机其他账户也能访问。数据与 SOCKS5 共用组网 IP 接口，与其他组网流量走同一条连接。目标需为可访问的 Mesh 主机，不支持共享子网或任意目标主机。对端使用无 TUN 时需授予相应的入站权限。

```sh
fastpeer forward add mesh-ssh --via mesh --listen 2222 --peer example-node --port 22
fastpeer forward add mesh-dns --via mesh --protocol udp --listen 1053 --peer 10.10.10.3 --port 53
fastpeer forward list
```

后台在 `.ui-state` 中保存本机 Mesh 规则。切回 TUN 时暂停，返回无 TUN 并连接后恢复。最多同时启用 15 条，另保留一个 SOCKS5 监听。监听中表示本机端口已打开，路径取自节点当前的组网状态，目标服务可用性需单独验证。重启后若单条端口冲突，释放端口后点击「重试」或执行 `fastpeer forward enable mesh-ssh`。

**普通转发**用「添加转发」创建，两种接入模式都能用。目标主机由对端访问，默认的 `127.0.0.1` 表示对端自己。它与 Mesh 转发的目标含义不同，切换类型请新建规则。CLI 未指定 `--via` 时创建普通转发。

例如从 Mac 访问无 TUN 容器内的 SSH。将 `example-node` 换成实际节点名。macOS 可使用 `/Applications/FastPeer.app/Contents/MacOS/fastpeer` 作为命令路径。

```sh
fastpeer forward list
fastpeer forward add dev-ssh --listen 2222 --peer example-node --port 22
ssh -p 2222 root@127.0.0.1
```

已有同名规则时直接编辑。以下命令分别展示修改、停用、启用和删除。

```sh
fastpeer forward edit dev-ssh --listen 2223
fastpeer forward disable dev-ssh
fastpeer forward enable dev-ssh
fastpeer forward delete dev-ssh
```

- 默认 `--protocol tcp --bind 127.0.0.1 --host 127.0.0.1`。业务协议可选 TCP 或 UDP。旧脚本里的 `--via tcp` 和 `--via quic` 仍可使用，但不影响选路。支持本机回环 `127.0.0.1` 或 `::1`，本机端口范围 1024–65535。回环端口也能被本机其他账户访问。手工配置的非回环规则仍会显示，可停用或删除，重新启用前需改成回环监听。
- `forward list` 展示监听和连接状态。「监听中，使用时连接」表示目前没有流量，「直连」或「站点中继」表示连接已建立，目标服务是否可用仍需实际连接验证。旧规则重名时用带引号的编号，例如 `fastpeer forward edit '#2' --name dev-ssh`。
- 普通规则保存在本机配置的 `apps`。两类规则在对应模式在线时立即应用，无需断开组网或重启服务。仅改名保留现有流，修改路径、停用或删除会关闭该规则的流。断开时保存，下次连接生效。若另一窗口已修改规则，请重新打开编辑器。
- 需要更新发起端的界面和后台服务。只读账户看不到转发详情，旧后台不显示入口。对端需要使用同一代引擎，0.5.4 及更早的客户端不能互通。独立的 `fastp2p run --no-tun` 前台进程本身不提供本机管理接口。

## 安装和管理后台服务

创建虚拟网卡需要管理员权限，所以网络由系统服务以 root 或 LocalSystem 身份运行，界面以普通用户身份运行。安装、更新和卸载服务需要管理员验证。Linux 和 Windows 系统服务默认允许本机普通用户只读查看状态，连接、断开和修改配置需要操作员权限。

| 操作 | 位置 | 说明 |
| --- | --- | --- |
| 安装后台服务 | 设置窗口；托盘菜单在未安装时显示 | 用界面附带的核心程序运行 `fastp2p setup-service`，不需要 Token。已有配置和节点身份保留 |
| 更新后台服务 | 已安装的程序与附带的不同时出现 | 同一命令，替换程序并重启服务 |
| 启动后台服务、停止后台服务 | 托盘「后台服务」子菜单、Linux TUI「后台服务」区域 | 操作已安装的系统服务。停止会断开隧道，保留配置、节点身份及开机启动设置。再次启动无需填写 Token |
| 卸载，保留配置 | 设置窗口；托盘「后台服务」 | `fastp2p uninstall --keep-config`，重新安装后可直接连接 |
| 卸载并删除配置 | 托盘「后台服务」，会先确认 | `fastp2p uninstall`，节点身份一并删除 |
| 登录时打开 FastPeer | 托盘菜单 | 只控制托盘，后台服务本身总是开机启动 |

- **macOS**：弹出系统的管理员密码框。核心程序在 `FastPeer.app/Contents/MacOS/fastp2p`，安装到 `/usr/local/fastpeer/fastp2p`，由 launchd 服务 `top.fastpeer` 运行。
- **Windows**：弹出 UAC 确认。核心程序 `fastp2p.exe` 与界面放在同一目录。
- **Linux**：终端界面占用屏幕，无法转交给 sudo，所以界面显示要运行的命令，例如 `sudo './fastp2p' setup-service`。界面本身以 root 运行时直接执行。

首次手动打开托盘、后台服务又未安装时，界面会打开设置窗口。安装后由有操作权限的用户在设置窗口登录账号。

`setup-service` 也可以直接在终端运行。它与 `--install <Token>` 不同：不连接网关，不校验 Token，只注册服务并创建空配置。服务启动后等待界面写入配置。

## 查看中继状态

网关管理员可决定设备能否使用中继站点。获准后，客户端先用最早就绪的路径访问对端，同时尝试直连，直连验证通过后自动切换。

- **托盘**左键打开实时状态面板，保持展开即可看到连接状态、节点上下线、延迟和路径变化。在线时后台约每秒采样一次，有变化才推送。再次左键或点击面板外部即可收起。右键保留系统快捷菜单，内容取自打开时的状态。
- **节点列表**显示当前路径：「直连」或「站点中继」，并带往返延迟；走中继时，有管理权限的用户还能看到站点主机名。没有连接时显示「连接中」「待用」「离线」「对方需要更新」或「状态未知」。电脑会和在线的对端一直保持连接；「待用」表示对端在线、暂无流量，有流量时自动连接。已建立的路径可以在对端短暂断开网关时继续使用。
- **节点详情**可从实时面板的「节点详情…」、右键菜单「节点 → 查看节点详情…」或连接设置打开。查看直连协议、中继站点、上次换路、累计及分路径流量。命令行可用 `fastpeer status` 查看。
- **网关诊断**在管理页的设备详情中按需开启。展开双向路径可核对直连端点、出口网卡、探测时序、建链耗时、失效原因和换路历史。查看本地详情不会自动开启详细上报。
- 设备身份首次登记需要管理员允许。请保留本机生成的 `.relay-id` 文件，勿复制给其他设备。更换设备或丢失身份文件时请联系管理员重新核验。
- FastPeer 设备不为其他设备转发流量。`FASTPEER_NODE_RELAY` 和 `FASTPEER_SITE_URL` 等旧环境变量已不起作用。

## 节点延迟

macOS 和 Windows 在实时面板或右键菜单「节点」中点击在线节点，Linux 在终端界面选择节点旁的「测延迟」。选择「测试全部节点延迟」可同时测试所有在线的组网节点。只读账户也能使用。

命令行支持 `fastpeer ping <节点名>`、`fastpeer ping <组网 IP>` 和 `fastpeer ping --all`。`fastpeer status` 显示最近一次测量结果。

延迟是当前连接的往返时间，直连和中继都能测。没有连接时会先建立连接，10 秒内没有连上则显示超时或「未连通」。只用于端口转发、不在组网中的节点不能单独测试。

## 客户端更新

需要先通过支持整包更新的安装脚本安装一次。安装脚本将同一份界面程序复制为受保护的 `fastpeer-update`（Windows 加 `.exe`），让网关通知和本机确认共用下载、验证、替换和回退流程。0.1.2 及更早版本的客户端没有此程序。对已配置好自建网关的设备，重新运行新版脚本时使用 Windows 的 `-NoPrompt` 或 macOS、Linux 的 `--no-prompt` 保留配置。

Windows 和 macOS 托盘、Linux TUI 均可选择「检查更新」。只读账户可以检查版本。操作员在有新版时可选择安装，Windows 和 macOS 由系统请求管理员授权。Linux 上以普通用户运行时按提示在终端用 sudo 执行。原有「更新后台服务」仍用于安装本地附带的核心。

| 命令 | 用途 |
| --- | --- |
| `fastpeer version` | 查看界面版本 |
| `fastpeer update --check` | 对比界面、核心和 GitHub 最新正式版，不写入安装目录 |
| `fastpeer update` | 先显示版本并询问是否安装 |
| `fastpeer update --yes` | 跳过交互确认，仍需要系统权限 |
| `fastpeer update --rollback` | 从本机快照切回上一套核心和界面，无需访问 GitHub |

Windows PowerShell 检查示例。GUI 程序接入管道可等待它输出完毕。

```powershell
& "$env:ProgramFiles\fastpeer\fastpeer.exe" update --check | Out-Host
```

macOS 在终端执行 `/Applications/FastPeer.app/Contents/MacOS/fastpeer update --check`。Linux 检查使用 `fastpeer update --check`，安装使用 `sudo fastpeer update`。安装时会重启服务，正在使用的隧道会暂时中断。完成后重新打开托盘或 TUI 加载新的界面文件。

手动和网关下发的整包更新优先从 `gh.cslee.cc` 获取签名清单及对应平台的安装包。镜像请求失败、清单验签失败、归档大小或 SHA-256 不符时，更新器向 GitHub 重试该文件；如果镜像清单与已确认的目标版本不一致，也会向 GitHub 复核。手动检查和安装无需登录网关。网关不可达时，本机状态接口须持续报告目标版本及原连接意图。正在重连可以完成手动升级，已主动断开的设备保持停止。网关下发时仍要求重新登录。每次成功安装保留一个本地版本。新服务未能按原连接意图稳定就绪时会尝试自动恢复旧文件并重新启动。手动回退也会验证备份和启动结果。网关不能命令客户端降级。详见[检查与回退机制](../README.zh-CN.md#手动更新和网关更新)。

## 一键安装

客户端仓库的 `scripts/install.sh.in`（macOS、Linux）和 `scripts/install.ps1.in`（Windows）是安装脚本模板。发布时 `scripts/render_installer.py` 写入版本、下载地址、各安装包的 SHA-256 和内置网关，生成 Release 里的 `install.sh` 和 `install.ps1`。统一入口从 GitHub 最新正式版提供对应的镜像脚本：macOS 和 Linux 使用同一 Shell 脚本，Windows 使用 PowerShell 脚本。

```sh
curl -fsSL 'https://gh.cslee.cc/fastpeer/install' | bash            # 装好后用 Microsoft 账号登录
curl -fsSL 'https://gh.cslee.cc/fastpeer/install' | bash -s -- --server vpn.example.com:27183 --no-prompt
```

脚本先下载并校验安装包，再用 sudo 一次完成安装。只有用 `--server` 指定自建网关时才询问 Token：

1. 检查能否创建虚拟网卡（`fastp2p --check-sdwan`）。
2. macOS 退出正在运行的托盘，把 `FastPeer.app` 装到 `/Applications`。Linux 创建用户组 `fastpeer`，安装 `/usr/local/fastpeer/fastpeer` 和 `/usr/local/bin/fastpeer`，已有组成员保留操作权限。脚本不会自动把安装者加入该组。
3. 运行附带核心的 `setup-service`，安装或更新系统服务，保留已有配置和节点身份。
4. 有 Token 时保存配置并连接。Token 通过标准输入传给服务，不出现在 sudo 的参数里。
5. 没有 Token 也没有登录过时，Linux 在终端里直接运行 `fastpeer login`，按 Ctrl+C 可以跳过；macOS 以当前用户打开托盘，在设置窗口登录。`--no-connect` 和 `--no-prompt` 不会要求登录。

重装或更新时，不带参数就沿用已保存的账号或 Token。带 `--token` 会先断开再改配置，因为服务在连接状态下不接受修改。指定了另一个服务器但没给 Token 时，如果那个服务器以前存过 Token 就切换过去，否则保留原配置并恢复连接。解压出的程序要能执行，`/tmp` 以 noexec 挂载时脚本改用 `/var/tmp` 或家目录，也可以用 `TMPDIR` 指定。

登录和连接也可以之后由有权限的用户在托盘设置、终端界面或命令行中进行，自建网关用 `configure`。macOS 的命令是 `/Applications/FastPeer.app/Contents/MacOS/fastpeer`，Linux 是 `fastpeer`：

```sh
sudo fastpeer configure --server vpn.example.com:27183   # 在终端输入 Token，不回显
echo 1234567890123456 | sudo fastpeer configure --server vpn.example.com --token-stdin
sudo fastpeer connect          # 等待登录网关，默认最多 30 秒
fastpeer status
sudo fastpeer disconnect
```

其他选项：`--no-connect` 只保存不连接，`--package 文件` 使用已下载的安装包（仍校验 SHA-256），`--dry-run` 只下载校验，`--uninstall` 卸载并保留配置，`--purge` 卸载并删除配置。支持 macOS arm64、x86_64（在 Rosetta 下运行时也装 arm64 版），Linux x86_64、aarch64；Linux 的核心静态链接，不依赖 glibc 版本。

Windows 在管理员 PowerShell 中运行 `& ([scriptblock]::Create((irm 'https://gh.cslee.cc/fastpeer/install?os=windows')))`。脚本校验 zip 和核心的控制接口版本，把 `fastp2p.exe` 和 `fastpeer.exe` 装到 `C:\Program Files\fastpeer`，默认运行 `setup-service`，再以当前用户打开托盘，在设置窗口登录。自建的发 Token 网关可以加 `-Token`，这时运行 `fastp2p install --service`（Token 经环境变量传入，不出现在命令行）。`-NoPrompt` 已不起作用，保留它是为了兼容旧命令。还支持 `-Package`、`-DryRun`、`-Uninstall`、`-Purge`。脚本只用 ASCII 字符，避免 Windows PowerShell 5 按本地代码页读错。

### 打包

```sh
python3 scripts/package.py --target macos-arm64 --ui fastpeer --core fastp2p --out dist
```

目标为 `macos-arm64`、`macos-x86_64`、`windows-x86_64`、`linux-x86_64`、`linux-aarch64`，输出 `dist/fastpeer-0.3.1-<目标>.zip`（Linux 为 `.tar.gz`），内含界面、核心、README 和依赖许可证。macOS 包做本地签名，未公证。GitHub Actions 用同一个脚本打包。

## 使用

### 账号登录（默认）

设置窗口默认显示「使用 Microsoft 登录」。点击后在浏览器中登录微软账号并确认，回到 FastPeer 后本机自动连接账号网关，不需要 Token。命令行用法：

```bash
sudo fastpeer login                      # 默认 Microsoft
sudo fastpeer login --provider choose    # 在登录网站上选择 Microsoft、Google 或 GitHub
sudo fastpeer login --code               # 在其他设备上登录，再粘贴代码
fastpeer login --no-browser              # 只显示网址，由你在本机的浏览器中打开
sudo fastpeer logout                     # 退出账号
```

没有桌面、通过 SSH 使用，或在 Linux 上以 root 运行时，`login` 自动改用粘贴代码的方式：在手机或其他电脑上打开显示的网址，登录后网站给出一段代码，粘贴回终端即可。代码 5 分钟内有效，只能用一次，别的程序拿到也用不了。

Linux 终端界面里也可以选择「使用 Microsoft 登录」。需要粘贴代码时，界面会暂时退回普通终端，显示完整网址并等待代码，完成后自动回到界面。

从 0.4.8 及更早版本更新时，用 Token 接入内置网关的设备会退出登录：清除 Token 和组网设置，断开连接，等待用账号登录。设备密钥和自己配置的端口转发保留。更新程序要确认新版能用原配置登录网关才算成功，所以后台先照常连接，等更新确认（`.fastpeer-state/pending` 消失）后再退出。使用其他网关的设备不受影响。

0.5.1 起内置网关只能用账号登录。0.5.0 里手动填写、记为 `tokenLogin` 的 Token 也会在更新确认后清除。设置窗口、`fastpeer configure`、安装脚本的 `--token`（macOS、Linux）和 `-Token`（Windows）、核心的 `install --token` 遇到内置网关都会拒绝，主机名不区分大小写。

过程：界面在 `127.0.0.1` 的随机端口等待，打开登录网站的 `/login/microsoft`。登录网站把一次性代码交回这个端口，界面请后台服务用本机设备密钥签名，换取 16 位 Token 和节点名，然后先断开、写入网关地址、Token 和节点名，再连接。设备密钥与网关准入使用的是同一把（配置旁的 `.relay-id`，或 `FASTPEER_RELAY_IDENTITY`），只在后台服务里使用，界面拿不到私钥。网关同时核对 Token 和这把密钥，所以把配置文件复制到别的电脑上也登录不了。

登录网站默认是 `https://fastremote.cslee.cc`，可以用 `FASTPEER_LOGIN_URL` 或 `--site` 改。默认登录网站对应的账号网关是内置的 `fastpeer.cslee.cc:27183`，核心自带它的 CA。换成别的登录网站时，网关默认在该网站的同一主机、端口 27183，按系统 CA 校验证书。都可以用 `FASTPEER_LOGIN_GATEWAY` 或 `--server` 改。账号网关只接受登录网站发放的 Token，且要和签名用的设备密钥对上。

登录后设置窗口和 `fastpeer status` 会显示账号，并可退出登录。退出时先通知登录网站收回 Token，再断开并清除本机的 Token、账号和组网设置，设备密钥和自己配置的端口转发保留。登录网站连不上时不会退出，连接也不变。登录或退出途中保存失败时，会恢复原来的连接。

直连不经过网关，所以由客户端结束不该再有的会话：本机被网关拒绝（已被移出账号，或账号停用）时关闭全部隧道；账号的设备名单里少了谁，就关闭与它的隧道。名单来自组网设置，不接收组网设置的设备（如没有网卡权限又没有启用无 TUN 模式的）不在名单里，对方无法据此断开。用 Token 接入的设备不受影响。

`--purge` 只清除本机，不会通知登录网站。彻底删除前先退出登录。

### Token

自建网关仍用 Token，内置网关不接受：点击「使用自建网关」，在表单输入主机和端口，例如 `vpn.example.com:27183`。IPv6 地址带方括号。Token 是 16 位十进制数字。点击「保存配置」后点击「连接」。更改配置前先断开。同一服务器留空 Token 会沿用已保存的凭据，更换主机或端口必须重新输入。内置网关使用自带的信任锚；其他网关默认使用系统 CA。已有配置中的私有 CA 可在同一地址使用，更换地址会清除原来的 CA 设置。

「已登录网关」表示本机网关连接已就绪。虚拟网卡启用时，托盘、连接设置或状态窗口、Linux TUI 和 `fastpeer status` 会在连接状态下方显示「本机组网 IP」。只读账户也可查看。仅使用端口转发、网卡关闭或旧版后台未提供地址时，界面隐藏这一行。

「节点」显示本地组网配置、应用和隧道所知的对端。网关的全网设备清单不会下发给普通客户端。只有 C 核心确认隧道已就绪才显示直连或中继。没有已知的节点 IP 时只显示名称与链路状态。退出托盘或关闭终端不会断开网络。主动断开时关闭网络实例，保存选择，服务继续等待本机命令。

## 本地开发与独立试用

从本目录运行 Go 1.27.5 或兼容的新版本。Go 工具链或模块首次下载需要联网。修改界面只需重编本模块。编译 CLI、SDK 或 OpenWrt 包仍沿用原有 CMake 工程，无需安装 Go。

```sh
# macOS 托盘
go build -tags nsgo_release -trimpath -o fastpeer .

# Linux TUI
CGO_ENABLED=0 go build -tags nsgo_release,nsgotui -trimpath -o fastpeer .

# Windows 托盘（本轮未在 Windows 实机运行）
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags nsgo_release -trimpath -ldflags="-H=windowsgui" -o fastpeer.exe .
```

不想安装系统服务时，可以让核心以普通用户运行一个独立实例，Linux 也可以用 `scripts/start-user-session.sh`。实例使用独立的用户配置目录 `~/.fastp2p-ui-preview`，无需管理员权限，退出界面后服务仍在。可以用两个终端运行独立实例。以下命令在**解压后的目录**执行，服务以前台方式运行，可用 Ctrl+C 结束；不需要停止或替换已安装的系统服务。不要用正式服务的配置文件测试。

```sh
# 终端一。选择短路径，Unix 套接字的路径长度有限。
umask 077
state="$HOME/.fastp2p-ui-preview"
mkdir -p "$state"
./fastp2p control --config "$state/profile" --socket "$state/control.sock"

# 终端二，选择与系统对应的一条
FASTP2P_UI_SOCKET="$HOME/.fastp2p-ui-preview/control.sock" ./FastPeer.app/Contents/MacOS/fastpeer
FASTP2P_UI_SOCKET="$HOME/.fastp2p-ui-preview/control.sock" ./fastpeer
```

用户级实例适合测试配置、登录及普通转发。创建 TUN 与修改系统路由仍需要系统授予相应权限。默认直接打开 App 或 TUI 会连接本机系统服务，不会创建第二个客户端。

## Linux 只读和管理权限

运行 `fastpeer` 打开 TUI，或用 `fastpeer status` 查询一次。旧安装保留的 `fastp2p-tui` 链接也可使用。

| 身份 | 可用操作 |
| --- | --- |
| 本机普通用户 | 查看本机状态、节点名、对端名称、虚拟 IP 和链路类型。界面隐藏网关地址、Token 表单、连接开关和服务管理按钮 |
| `fastpeer` 组成员 | 另可管理端口转发、连接、断开、更换网关及设置 Token。已保存的 Token 不回传 |
| root | 另可启动、停止、安装、更新和卸载后台服务 |

临时管理可以使用 `sudo fastpeer`。在普通用户的 TUI 中，启停操作可以使用已有的 sudo 授权；需要交互输入密码时，界面会显示对应的 sudo 命令。需要长期授权时，由管理员将指定用户加入 `fastpeer` 组并让其重新登录。移除权限后须结束仍携带该组的旧登录会话。旧安装曾自动给安装者授权，升级保留这些成员。共享服务器上的所有本机用户都能看到上表的只读信息。

系统服务的 Unix 套接字使用 `0666`，通过 `SO_PEERCRED` 和 `SO_PEERGROUPS` 读取连接进程的 UID、主组和补充组。无法核验身份时拒绝连接，无法读取补充组时仅 root 和主组匹配者能写。未找到操作组时只有 root 能写。普通用户仅可请求 `status` 和 `watch`，两者均返回 `readOnly: true`，省略网关主机、端口及凭据配置标识。独立的 `control --socket` 实例保持 `0600`。

请同时升级后台与界面。旧版后台没有按命令鉴权，切勿手工放宽旧套接字权限。只更新后台时，旧版界面可能仍显示设置按钮，但只读用户的写入会被拒绝。

## Windows 托盘权限

新版 Windows 后台和托盘需要一起升级。普通用户打开托盘就能看到本机连接状态和节点，点击「查看状态…」可打开详情。托盘保留当前用户的登录自启和退出功能。查看状态不需要 UAC，也不需要加入操作员组。

| 本机接口 | 可连接的账户 | 后台允许的操作 |
| --- | --- | --- |
| `status.sock` | 本机 Users 组、管理员、SYSTEM | 仅限 `status` 和 `watch`。显示本机状态、节点名称、本机与对端的组网 IP 和链路类型，隐藏网关地址、端口和凭据配置情况 |
| `control.sock` | SYSTEM、已提权的管理员、本机 `FastPeer Operators` 组、本机所有者 | 另可管理端口转发、连接、断开、修改网关和设置 Token。已保存的 Token 不回传 |

两个接口都位于 `%ProgramFiles%\fastp2p`。Windows AF_UNIX 流连接需要套接字文件写权限，服务仅在状态套接字上授予 Users 读写权限。服务按接受连接的接口固定权限，即使请求里声称是管理员也无法通过状态接口写入。托盘优先尝试管理接口，连接失败时仅将状态查询和订阅转向只读接口。显式指定 `FASTP2P_UI_SOCKET` 的独立实例不回退到系统服务。

和 Tailscale 一样，第一个在本机桌面打开托盘的账户成为所有者，以后无需 UAC 即可连接、断开和修改设置。安装后脚本会以当前用户打开托盘，所以通常是安装者。刚装好的服务没有所有者，状态接口的回复中带 `claimable`；托盘看到它时通过状态接口发一次 `claim`，服务用 `SIO_AF_UNIX_GETPEERPID` 取得对方进程，读取其令牌中的账户 SID，确认进程在本机控制台会话中，然后把 SID 写入 `%ProgramData%\fastpeer\config.conf.owner`（只有 SYSTEM 和管理员可写），并在 `control.sock` 的 ACL 中给该账户读写权限。远程桌面会话、系统服务和其他账户不能认领；已有所有者时其他账户只能查看。要更换所有者，由管理员删除该文件后重启服务，下一个打开托盘的桌面账户成为所有者。卸载时不保留配置则一并删除。

临时修改配置时，退出普通托盘，右键以管理员身份运行 `fastpeer.exe`。长期授权时，仅将可信用户加入本机 `FastPeer Operators` 组。新建组后需要重启客户端服务，网络会短暂中断。新增成员需注销后重新登录。安装、更新和卸载系统服务仍要求管理员授权。

cslee.8 只有管理接口。不要手工向 Users 或 Everyone 开放 `control.sock`，也不要放宽安装目录或配置文件权限。cslee 版本的客户端不能远程更新到 FastPeer，须卸载后用安装脚本重新安装。

## 本机控制接口

已安装的新版 C 服务启动时建立本机流套接字。macOS 默认使用 `/private/var/fastpeer/control.sock`，其目录由 root 管理。Linux 默认使用 `/var/run/fastpeer-control.sock`。macOS 对系统管理员组开放，服务还按对端 UID 检查身份；Linux 系统服务在连接时获取内核提供的身份，根据操作分别授权。Windows 10/11 使用 WinSock AF_UNIX，按两个套接字的文件 ACL 和各自允许的命令鉴权；可用本地 `FastPeer Operators` 组向指定用户授权。授予操作权限意味着允许该用户改变整台设备的网关和网络连接。

接口只接受有界的 JSON 行，操作包括 `status`、`watch`、`configure`、`connect`、`disconnect`、`setMode`、`forward`、`loginSign` 和 `signOut`，Windows 状态接口另有 `claim`。`configure` 可带 `node`，写入账号登录确定的节点名并关闭自动命名，这时必须同时给 Token。账号登录还带上 `account`（登录网站、平台和账号名），只有管理端能在状态里看到，`signOut` 清除它和 Token。`loginSign` 只在管理端可用：不带 `message` 时返回设备公钥；带 `message` 时只签以 `FastP2P login v1`、`FastP2P logout v1` 或 `FastP2P vouch v1` 加换行开头、不超过 1024 字节的消息，与网关准入证明的签名内容互不重叠。只有管理端收到 `forwards`、`forwardRevision` 和可选的 `meshForward` 能力标记。Mesh 规则使用同一 `forward` 接口，指定 `via=mesh`，省略 `host`，仅允许 IPv4 回环监听。修改请求携带读到的规则版本，按从 1 起的编号定位已有规则。状态和错误响应均不返回凭据。Unix 配置是权限 0600 的文件，Windows 复用已有 DPAPI 配置读写。连接意图保存在配置旁的 `.ui-state` 文件。界面通过单个订阅接收状态；规则修改成功后订阅者会收到新的状态。不要把控制套接字转发到网络。

## 验证

```sh
go test -race ./...                        # 从 macOS 运行桌面交互测试
go test -tags nsgotui ./...                 # 表单与控制协议
# Linux 上以普通用户运行已构建的 CTest 套件，覆盖系统控制接口权限
ctest --test-dir /path/to/build -R '^(control-access|local-control)$' --output-on-failure
# Windows 管理员终端，使用临时目录和内存配置，不安装服务
ctest --test-dir build/windows -R '^control-windows$' --output-on-failure
python3 ../scripts/test-installer.py       # 安装脚本，用替身程序，不联网也不需要 root
python3 scripts/test_control.py --core /path/to/fastp2p --cli /path/to/fastpeer --gateway /path/to/test-gateway
python3 scripts/bench_build.py /tmp/new-build-results macos-arm64 linux-amd64
python3 scripts/bench_idle.py --ui /path/to/ui --core /path/to/fastp2p --seconds 120
```

性能脚本使用独立目录，不清理用户的全局 Go 缓存。运行 TUI 占用测试时加入 `--tui`，测试已登录的空闲状态时加入 `--gateway /path/to/test-gateway`。本轮结果见[构建与运行测量](BENCHMARKS.md)。
