# FastPeer

**English** · [简体中文](README.zh-CN.md) · [Download the latest release](https://github.com/leeechsh/fastpeer/releases/latest)

FastPeer connects computers and servers on different networks through a virtual IPv4 network. Two devices behind NAT can establish a direct tunnel and reach each other by their overlay IPs for SSH, remote desktop, or other services. To expose individual services, the client also supports TCP/UDP port forwarding and a SOCKS5 proxy.

The default gateway at `fastpeer.cslee.cc:27183` authenticates devices, distributes overlay configuration, and exchanges connection signals. Clients try a direct UDP/QUIC or TCP tunnel. In a mesh with [relaying enabled](docs/node-relay.zh-CN.md), authorized peers can use a private relay while the direct tunnel is being established. Clients prefer a verified direct path, then an available relay node, then the private relay. If a path fails, the client can switch to another available path.

## Install

Ask your gateway administrator for a **16-digit access token**. The installer prompts for it. You can also leave it blank and enter it later in connection settings. The install URL follows the latest stable GitHub release. The installer selects the package for your OS and CPU, downloads it from the mirror with GitHub as a fallback, and checks its SHA-256 digest.

| Platform | Release architectures | Open the client |
| --- | --- | --- |
| macOS 13 or later | Apple Silicon and Intel | Open FastPeer from Applications, then use its menu bar icon |
| Windows | x86_64 | Open FastPeer from Start, then use its notification area icon |
| Linux | x86_64 and aarch64 | Run `fastpeer` for the terminal UI or `fastpeer status` for a status report |

**macOS and Linux** users can install from a terminal. Installing the system service requires root or sudo access.

```bash
curl -fsSL 'https://gh.cslee.cc/fastpeer/install' | bash
```

**Windows** users can run this command in an administrator PowerShell window.

```powershell
& ([scriptblock]::Create((irm 'https://gh.cslee.cc/fastpeer/install?os=windows')))
```

To download and verify the package only, replace the final `bash` with `bash -s -- --dry-run` on macOS/Linux, or append `-DryRun` on Windows. When moving from a legacy `cslee` or `0.1.x` installation, remove it with its matching uninstaller before installing the current version. A purge deletes the node identity. Keep another way to log in if you are working on a remote machine.

## Connect two devices

1. Install FastPeer on both devices and sign in to the same overlay using the access credentials for each device.
2. Have the gateway administrator assign a unique virtual IP to each device and configure them as peers.
3. Open the peer list in the tray or terminal UI. It shows each known peer's name, overlay IP, and link state. Gateway login confirms the control connection. Once the peer shows an active direct or relayed path, try pinging its overlay IP or connecting to a service such as SSH.

Closing the tray or terminal UI leaves the background service running. To take a device offline temporarily, stop the service from the background service menu. Starting it again restores the saved configuration and node identity. On Linux, any local user can view status. Changing connection settings requires root or membership in the `fastpeer` group.

## Updates and removal

Select the update check in the tray or terminal UI on any supported platform. On Linux you can also use the command line:

```bash
fastpeer update --check
sudo fastpeer update
```

Manual and gateway-requested updates use the same local updater. The gateway announces a target version. The client fetches a public Ed25519-signed manifest, verifies file sizes and SHA-256 digests, and replaces the core and UI together. The service restarts, briefly interrupting tunnels.

A manual update can finish while the gateway is unreachable if the release source is accessible and the local service becomes ready. A gateway-requested update also requires the device to sign back in. If the new service fails its health check, the updater attempts to restore the previous version. When a local snapshot is available, Linux users can run `sudo fastpeer update --rollback` to restore it manually.

To uninstall the current version and keep your configuration and node identity, replace the final `bash` in the macOS/Linux install command with `bash -s -- --uninstall`, or append `-Uninstall` to the Windows command. Use `--purge` or `-Purge` to remove the configuration and identity as well.

## Troubleshooting connections

- **Signed in, but the peer is missing.** Check both devices' overlay membership, peer configuration, and virtual IPs on the gateway. The client lists its known peers. The gateway's admin page shows the full device list.
- **The peer is visible but the tunnel is still connecting.** Compare the transport and NAT probe results in both devices' logs for the same attempt. TCP and UDP mappings can differ, and a VPN or proxy can change the network path.
- **The peer shows a direct link but does not answer ping.** Check the destination overlay IP, its route, and the peer's ICMP firewall rules. Then test the service port you want to use.

The background core executable retains the name `fastp2p`. Its log is at `/tmp/fastpeer/fastp2p.log` on macOS/Linux and `%SystemRoot%\Temp\fastpeer\fastp2p.log` on Windows. For service-specific configurations, see the [port forwarding example](config.example.json) and the [SOCKS5 example](config.socks5.example.json).

## Development and license

FastPeer uses a C networking core and a Go/NSGo interface for the desktop tray and Linux terminal. The core is based on [FastP2P](https://github.com/windows0041/fastp2p), which draws on [OpenP2P](https://github.com/openp2p-cn/openp2p) and [EasyTier](https://github.com/EasyTier/EasyTier). FastPeer is distributed under the [MIT License](LICENSE).

- To embed the core, see the [C SDK header](include/fastp2p.h) and [minimal example](examples/embed.c).
- The 0.4.0 development branch supports [raw IPv4 callbacks and network status (Chinese)](docs/ip-io.zh-CN.md) for hosts that manage their own packet I/O without a system TUN.
- On the 0.4.0 development branch, [run without a TUN (Chinese)](docs/no-tun.zh-CN.md) to reach overlay peers via local SOCKS5 or TCP/UDP forwarding as an unprivileged user.
- For UI development, service permissions, and the local control interface, see the [UI guide](ui/README.md).
- For the dependency, build, test, and packaging commands used for each platform, see the [GitHub Actions workflow](.github/workflows/build.yml). Stable releases use a `fastpeer-vX.Y.Z` tag matching `ui/VERSION` and `ui/nsgo.yaml`.
