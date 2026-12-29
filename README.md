# FastPeer

**English** · [简体中文](README.zh-CN.md) · [Download the latest release](https://github.com/leeechsh/fastpeer/releases/latest) · [Manage devices](https://fastpeer.cslee.cc/)

FastPeer connects computers and servers on different networks through a virtual IPv4 network. Give a server an overlay IP and use that address for SSH, remote desktop, or file sharing. Devices can attempt a direct connection even when both are behind NAT.

**Direct connections take priority.** In a mesh with relaying enabled, traffic can start on a verified relay while the clients continue hole punching. Each endpoint independently switches its outgoing traffic back after repeated successful checks on the direct path.

## Install

Install FastPeer, then sign in with your Microsoft account. Devices signed in to the same account form one network, and no access token is needed. On a server without a desktop, `fastpeer login` prints an address to open on your phone or another computer, then asks for the code that the page shows. To use a gateway of your own instead, pass `--server host:port` to the macOS and Linux installer, or choose the self-hosted gateway form (使用自建网关) in connection settings, and enter the 16-digit token from its administrator. The built-in gateway takes accounts only, not tokens.

| Platform | Architectures | Where to find FastPeer |
| --- | --- | --- |
| macOS 13 or later | Apple Silicon, Intel | Open FastPeer from Applications and use its menu bar icon |
| Windows | x86_64 | Open FastPeer from Start and use its notification area icon |
| Linux | x86_64, aarch64 | Run `fastpeer` for the terminal UI or `fastpeer status` for a report |

**macOS / Linux** — Run this command in a terminal. Installing the system service requires administrator privileges.

```bash
curl -fsSL 'https://gh.cslee.cc/fastpeer/install' | bash
```

**Windows** — Run this command in an administrator PowerShell window.

```powershell
& ([scriptblock]::Create((irm 'https://gh.cslee.cc/fastpeer/install?os=windows')))
```

The installer selects the latest stable package for your architecture, tries the mirror first, falls back to GitHub, and checks the SHA-256 digest. To download and verify only, replace the final `| bash` with `| bash -s -- --dry-run` or append `-DryRun` in PowerShell. The default TUN mode requires privileges to create a virtual adapter. Linux containers using TUN need access to `/dev/net/tun` and `CAP_NET_ADMIN`.

The Linux installer defaults to `--mode auto` and falls back to local SOCKS5 if TUN is unavailable. Use `--mode tun` to require an adapter or `--mode no-tun` to skip the probe. A fresh installation without a service manager uses the current account. The installer runs a user daemon with the same CLI as the system service. To explicitly choose this on a container, replace `| bash` above with `| bash -s -- --user --no-tun` and sign in when prompted. **Other local users can access the unauthenticated loopback proxy.** Stop the old foreground instance before upgrading with a fresh installer.

When migrating from a legacy `cslee` or `0.1.x` release, use its matching uninstaller first. Keep a second way to reach remote machines during migration.

## Connect your first two devices

These steps use the default TUN mode. For outbound access from individual apps, you can also [connect without TUN](#connect-without-tun).

1. Sign both devices in to the same account. On a gateway of your own, enter a token on each. If it uses manual approval, ask the administrator to verify each device identity and approve access.
2. Devices of one account get their overlay IPs automatically. On a gateway of your own, assign a unique one to each device and check that their groups allow communication. FastPeer normally adds an IPv4 host route for each peer. A peer can also advertise routes to shared subnets.
3. Check the local and peer addresses in the tray or terminal UI. For a server with the example overlay IP `10.10.10.40`, test IP connectivity and then the service you want to use.

```bash
ping 10.10.10.40
ssh user@10.10.10.40
```

For individual services, see the [TCP/UDP port forwarding](config.example.json) and [SOCKS5 proxy](config.socks5.example.json) configuration examples.

### Connect without TUN

With the matching UI and core installed together, switch to no-TUN mode in the macOS or Windows tray or the Linux terminal UI. Point your app at the SOCKS5 proxy on `127.0.0.1:1080`. Let the proxy resolve peer names. To reach a peer running an HTTP service on port 8080, try this command.

```bash
curl --proxy socks5h://127.0.0.1:1080 http://10.10.10.40:8080/
```

FastPeer 0.4.2 supports userspace IPv4 networking. Mesh peers can ping the overlay IP and reach TCP and UDP services allowed by FastPeer gateway 1.14.0 or later. Outbound apps still use a proxy or local forwards because this mode adds no system routes. **Other local users can use SOCKS5 without a password.** Switching modes interrupts active connections and reconnects with the same identity. See the [no-TUN guide (Chinese)](docs/no-tun.zh-CN.md).

## How FastPeer chooses a path

The gateway handles sign-in, network configuration, authorization, and connection signaling over WSS. Clients compare TCP and UDP mappings across destinations, look for port allocation patterns, port blocks, and multiple public addresses, then exchange candidate endpoints. They prefer verified paths in this order.

| Path | Where packets travel | When clients use it |
| --- | --- | --- |
| Direct | Device ↔ peer | The peer is reachable on the LAN or the clients establish a UDP/QUIC or TCP tunnel |
| Relay site | Device ↔ standalone WSS site ↔ peer | The network allows it and there is no direct path yet |

Two devices share one encrypted connection, which computers keep open all the time. Everything between them uses it: mesh traffic, forwards and proxies. Phones open it when a packet needs it and close it after two idle minutes. With a relay allowed, traffic starts over whichever path is ready first and moves to the direct path once that is verified; a TCP stream survives the change. FastPeer devices do not forward traffic for others.

[Mesh](https://github.com/leeechsh/FastWire/blob/main/docs/mesh.zh-CN.md), [forwards](https://github.com/leeechsh/FastWire/blob/main/docs/forward.zh-CN.md) and [relay sites](https://github.com/leeechsh/FastWire/blob/main/docs/site-relay.zh-CN.md) are described in the engine's documentation (Chinese).

### Version compatibility

| Client | Network features |
| --- | --- |
| 0.3.0 | Multiple sites, relay nodes, and shared QUIC connections. Providers on this version support up to four pairs |
| [0.3.1](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.3.1/ui/releases/0.3.1.md) | Rechecks mappings on the UDP punch socket when DNS returns a Fake-IP or the network has multiple public addresses. Pairs on demand and can release a pair after 45 idle seconds if another path is available. With gateway 1.10.0 or later, providers can accept up to 64 configured pairs, subject to CPU and bandwidth |
| [0.6.0](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.6.0/ui/releases/0.6.0.md) | New network engine. **Does not connect to 0.5.4 or older clients: update all your devices.** Computers stay connected, paths change without breaking connections, and faster forwards. Devices no longer relay for others; relay sites do. Needs gateway and sites 1.34.0 or later; 1.34.1 if old and new clients share an account |
| [0.5.1](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.5.1/ui/releases/0.5.1.md) | The built-in gateway takes accounts only, not tokens; a token typed into 0.5.0 is dropped after updating. Gateways of your own are not affected. |
| [0.5.0](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.5.0/ui/releases/0.5.0.md) | Sign in with a Microsoft account; devices of one account form a network. Devices that joined the built-in gateway with a token must sign in after updating. Gateways of your own are not affected. |
| [0.4.8](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.8/ui/releases/0.4.8.md) | QUIC v2 only, so QUIC tunnels to 0.4.7 or older fall back to TCP or a relay. Faster encryption, better symmetric NAT prediction, DNS off the event loop. |
| [0.4.7](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.7/ui/releases/0.4.7.md) | Fixes a macOS and iOS memory leak: every JSON message leaked 1.5 KB, about 339 MB after three days. |
| [0.4.6](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.6/ui/releases/0.4.6.md) | Automatic same-group relays reuse verified QUIC connections. Devices on the default policy can forward traffic for peers. |
| [0.4.5](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.5/ui/releases/0.4.5.md) | Live tray panel with the current path of each peer, mesh port forwarding in no-TUN mode, gateway presence, and less frequent status reports |
| [0.4.4](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.4/ui/releases/0.4.4.md) | Mesh clients report live direct endpoints, interface evidence, RTT and recent route changes to the gateway |
| [0.4.3](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.3/ui/releases/0.4.3.md) | Smoother transitions between direct paths and relays, plus clearer macOS and Linux installation prompts |
| [0.4.2](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.2/ui/releases/0.4.2.md) | Userspace inbound networking, live port forwarding and a Linux user daemon |
| [0.4.1](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.1/ui/releases/0.4.1.md) | Report application and device names to the gateway |
| [0.4.0](https://github.com/leeechsh/fastpeer/blob/fastpeer-v0.4.0/ui/releases/0.4.0.md) | Switch between TUN and no-TUN modes. Apps can reach peers through SOCKS5 or local TCP and UDP forwards |

**0.6.0 does not connect to 0.5.4 or older clients.** Upgrade both ends together, after the gateway is on 1.34.1 and its relay sites are on 1.34.0 or later. Settings, sign-in and device identity are kept.

Check the [release page](https://github.com/leeechsh/fastpeer/releases/latest) for the version the installer serves. If a test build shares the same version number, install the official package manually. To build a release yourself, check out its tag. The source on `main` can differ from a release.

## Everyday use

Click a peer in the macOS or Windows tray, or use the latency action in the Linux terminal UI. You can also test all online peers at once. The reading is the round trip of the connection, direct or relayed. On Linux, use the following commands.

```bash
fastpeer status
fastpeer ping 10.10.10.40
fastpeer ping --all
```

`fastpeer ping` connects to the peer first if needed, which can take a few seconds. It works for members of the mesh.

- **Signed in** means the control connection is up. Check the individual peer to see whether a data path is available.
- Computers stay connected to every online peer, so a path that was hard to punch is not given up. While nothing is sent this costs a few small packets a minute. Phones connect when a packet needs it, to save power.
- **At rest** (待用) means the peer is online and there is no connection because nothing needs one. It connects with the first packet.
- **对方需要更新** means the peer runs a version that cannot connect to this one. Update it.
- **Not connected** (未连通) after a test means there was no direct path, and no relay that both devices may use. Check their relay permissions on the gateway.

Closing the tray or terminal UI leaves the service running. The background service menu lets you stop and start it without losing settings or identity. On Windows and Linux, regular users can view status and measure latency. Changing settings requires operator privileges.

## Update, roll back, or remove

Check for updates in the UI on any supported platform. Linux also supports the following commands.

```bash
fastpeer update --check
sudo fastpeer update
```

Manual and gateway-requested updates share the local updater. The gateway announces a target version. The client verifies the Ed25519 signature on the public manifest, file sizes, and SHA-256 digests before replacing the core and UI together. A service restart briefly interrupts tunnels.

**Version 0.5.0 asks you to sign in.** Devices that joined the built-in gateway with a token disconnect after updating and wait for a Microsoft account login. If you can reach a remote device only through FastPeer, set up another way in before updating it. Gateways of your own are not affected.

Manual updates can complete while the gateway is offline if the release source is reachable and the new service passes its local health check. Gateway-requested updates also require the device to sign back in. If health checks fail, the updater attempts to restore the previous release. On Linux, use `sudo fastpeer update --rollback` when a local snapshot is available.

| Action | macOS / Linux replacement for the final `bash` | Windows argument to append |
| --- | --- | --- |
| Remove the app and keep settings and identity | `bash -s -- --uninstall` | `-Uninstall` |
| Also delete settings and identity | `bash -s -- --purge` | `-Purge` |

## Troubleshooting

On a gateway that supports layered reporting, the client checks for changed peers every five seconds, confirms idle state every 30 seconds and sends a full snapshot every minute. Route changes and tunnel failures can be reported sooner. The 15-second gateway heartbeat is independent.

For endpoint, interface, RTT and probe timing details, open the device editor on the gateway and enable path diagnostics. This includes all mesh peers of that device. Enable each end separately for a two-way comparison. Diagnostics end after five minutes, on manual cancellation or when the control connection is replaced. Older gateways receive full status reports without detailed endpoint samples.

| Symptom | What to check |
| --- | --- |
| Signed in but missing a peer | Confirm both devices are admitted to the same network, have distinct overlay IPs, and can reach each other under the group policy |
| Repeated connection attempts or path switches | Match tunnel IDs in both logs. Compare NAT mappings, UDP reachability, and whether a DNS proxy returns a Fake-IP for the gateway |
| A path is active but the app cannot connect | Check the route to the overlay IP, firewall rules, and the listening service. Test the application directly if ICMP is blocked |

The core executable retains the name `fastp2p`. Logs are at `/tmp/fastpeer/fastp2p.log` on macOS/Linux and `%SystemRoot%\Temp\fastpeer\fastp2p.log` on Windows. Remove credentials and sign-in URLs before sharing logs.

## Development and license

FastPeer uses a C networking core based on [FastP2P](https://github.com/windows0041/fastp2p), which draws on [OpenP2P](https://github.com/openp2p-cn/openp2p) and [EasyTier](https://github.com/EasyTier/EasyTier). The UI uses Go and NSGo. FastPeer is distributed under the [MIT License](LICENSE).

- The network engine lives in [FastWire](https://github.com/leeechsh/FastWire), a submodule at `fastwire/`. Clone with `--recurse-submodules`, or run `git submodule update --init`.
- [C SDK header](https://github.com/leeechsh/FastWire/blob/main/include/fastp2p.h) · [Device network service interface](https://github.com/leeechsh/FastWire/blob/main/include/fastp2p_service.h) · [Minimal embedding example](https://github.com/leeechsh/FastWire/blob/main/examples/embed.c) · [UI and local control interface](ui/README.md)
- Hosts that manage their own packet I/O can use the [raw IPv4 callbacks and network status API (Chinese)](https://github.com/leeechsh/FastWire/blob/main/docs/ip-io.zh-CN.md).
- The [build, test, and packaging workflow](.github/workflows/build.yml) uses a `fastpeer-vX.Y.Z` release tag matching `ui/VERSION` and `ui/nsgo.yaml`.
