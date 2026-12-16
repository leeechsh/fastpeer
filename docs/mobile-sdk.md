# FastPeer 移动 SDK

基于 0.4.0，沿用 fastp2p ABI 1。每个实例由 VPN 宿主的单一线程持有，页面只发控制命令。手机自带的系统 VPN 状态由宿主提供。SDK 不加载桌面更新器。Android 使用 VpnService 的 TUN 副本，iOS 使用 [IPv4 回调](ip-io.zh-CN.md)，不读取系统私有 fd。

## 构建

在安装完整 Xcode、Ninja、CMake 和 Python 3 的 Apple Silicon Mac 上，从仓库根目录运行以下命令。

~~~sh
d="$PWD/build/ios"
for target in ios-arm64 ios-simulator-arm64; do
    python3 scripts/build-deps.py "$target" --work "$d/$target"
done
scripts/build-ios-sdk.sh "$d"
~~~

产物为 FastPeerCore.xcframework，最低 iOS 16。脚本为每种架构链接 C 调用方并检查 Swift 适配代码。扩展需要链接 Security、CoreFoundation、SystemConfiguration。iOS 使用系统选择的出口，不读取 macOS 路由表，不创建 utun，不向路由器申请端口映射。引入 XCFramework 的宿主仍需 Network Extension 权限和签名。

Android 沿用 android/ 的 Gradle 工程，准备好 android-arm64-v8a、android-x86_64 依赖前缀后设置 FASTP2P_DEPS_BASE，在 android/ 下执行 ./gradlew :app:assembleDebug :app:assembleDebugAndroidTest。

## 身份与诊断

- 创建实例后，在 start 前调用 fastp2p_client_set_enrollment_seed。传入 32 字节随机 Ed25519 种子，调用后清理原始缓冲区。注入成功后只使用该密钥，核心不会再尝试读写 .relay-id。更换账号时销毁旧实例并加载对应身份。
- Android 在已有的 Keystore 加密记录中按配置来源隔离。该来源摘要包含网关身份和凭据，凭据轮换会切换身份，可能需要重新审批。iOS 的 EnrollmentIdentity 使用宿主提供的稳定网关和账户标识，使用共享访问组、本机专属且首次解锁后可用的 Keychain 条目。读取错误时终止启动。
- fastp2p_client_snapshot 返回 schema 1 的 UTF-8 JSON。先查询长度或预分配，遇到 ELIMIT 按 needed 扩容重试。仅在 owner 上按需调用。连接代次和系统 VPN 状态由宿主补充。快照含内网元数据，仅供应用内使用。
- gatewayOnline 表示网关登录。relayEnrollment 表示中继准入证明进度，unknown 表示没有证据，不能当作已审批。networkReady、ipReady、tunActive 分别代表拓扑、IP 适配器及核心持有的 TUN。routes 排除本地及跳过的路由。安装路由前宿主还应检查授权和冲突。peers 提供路径、流量及有样本时的 RTT。fastp2p_client_probe_peer 只探测已有直连。
- SDK 测试只链接公开库。网关隔离测试 TestAutoNativeMesh 配合 FASTPEER_TEST_IP_IO=host 和 FASTPEER_TEST_HOST_SEED=1 可验证内存密钥、票据续期、撤销恢复和双向传输，同时检查没有落盘身份文件。
