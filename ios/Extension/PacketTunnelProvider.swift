import Foundation
import FastPeerCore
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private enum Failure: Int, Error { case busy, enrollment, core, timeout, cancelled }
    private struct Gateway: Decodable { let host, ca: String; let port: Int }
    private let control = DispatchQueue(label: "fastpeer.provider")
    private var tunnel: MobileTunnel?
    private var generation = UUID()
    private var starting: ((Error?) -> Void)?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        control.async {
            guard self.tunnel == nil else { completionHandler(Failure.busy); return }
            let id = UUID()
            self.generation = id
            self.starting = completionHandler
            do {
                let worker = try self.configure(id)
                self.tunnel = worker
                worker.start()
                self.control.asyncAfter(deadline: .now() + 45) {
                    if self.generation == id && self.starting != nil { self.terminate(.timeout) }
                }
            } catch { self.terminate(.enrollment) }
        }
    }

    private func configure(_ id: UUID) throws -> MobileTunnel {
        guard let item = try Membership.load(), let preset = fastp2p_default_gateway() else {
            throw Failure.enrollment
        }
        let gateway = try JSONDecoder().decode(Gateway.self, from: Data(String(cString: preset).utf8))
        let host = gateway.host
        let hash = String(cString: fastp2p_builtin_ca_hash())
        var profile: [String: Any] = ["product": "fastp2p", "network": [
            "AutoNode": true, "DeviceID": item.deviceID, "Token": 0,
            "ServerHost": host, "ServerPort": gateway.port] as [String: Any]]
        if !gateway.ca.isEmpty { profile["CACertBuiltin"] = hash }
        let data = try JSONSerialization.data(withJSONObject: profile)
        var handle: OpaquePointer?
        let rc = fastp2p_client_create_json(String(decoding: data, as: UTF8.self), item.code, nil, nil, nil, &handle)
        guard rc == 0, let c = handle else { throw Failure.core }
        do {
            try EnrollmentIdentity.install(on: c, gateway: "\(host):\(gateway.port)/\(hash)",
                                           account: item.code, accessGroup: Membership.group)
            guard fastp2p_client_enable_mobile_vpn(c) == 0 else { throw Failure.core }
            return try MobileTunnel(client: c, flow: packetFlow, install: { [weak self] data, done in
                guard let self else { done(false); return }
                self.control.async {
                    guard id == self.generation else { done(false); return }
                    self.apply(data, host, done)
                }
            }, ready: { [weak self] in
                guard let self else { return }
                self.control.async {
                    guard self.generation == id else { return }
                    let completion = self.starting
                    self.starting = nil
                    self.reasserting = false
                    completion?(nil)
                }
            }, failed: { [weak self] _ in
                guard let self else { return }
                self.control.async { if self.generation == id { self.terminate(.core) } }
            })
        } catch {
            fastp2p_client_destroy(c)
            throw error
        }
    }

    private func apply(_ data: Data?, _ host: String, _ done: @escaping (Bool) -> Void) {
        if starting == nil { reasserting = true }
        guard let data else {
            setTunnelNetworkSettings(nil) { done($0 == nil) }
            return
        }
        guard let plan = try? RoutePlan(data) else { done(false); return }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: host)
        let mask = "255.255.255.255"
        let ipv4 = NEIPv4Settings(addresses: [plan.address], subnetMasks: [mask])
        ipv4.includedRoutes = plan.peers.map { NEIPv4Route(destinationAddress: $0, subnetMask: mask) }
        settings.ipv4Settings = ipv4
        settings.mtu = 1280
        setTunnelNetworkSettings(settings) { done($0 == nil) }
    }

    private func terminate(_ reason: Failure, stopped: (() -> Void)? = nil) {
        generation = UUID()
        let completion = starting
        starting = nil
        let worker = tunnel
        tunnel = nil
        let finish = {
            if let completion { completion(reason) }
            else if stopped == nil { self.cancelTunnelWithError(reason) }
            stopped?()
        }
        if let worker { worker.stop(completion: finish) } else { finish() }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        control.async { self.terminate(.cancelled, stopped: completionHandler) }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        control.async {
            guard let worker = self.tunnel else { completionHandler(); return }
            worker.update(suspended: true, completion: completionHandler)
        }
    }

    override func wake() { control.async { self.tunnel?.update(suspended: false) } }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        control.async {
            guard let worker = self.tunnel, messageData.count <= 512,
                  let message = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any]
            else { completionHandler?(nil); return }
            switch message["command"] as? String {
            case "status":
                worker.snapshot { completionHandler?($0) }
            case "probe":
                guard let peer = message["peer"] as? String, (8...31).contains(peer.utf8.count)
                else { completionHandler?(nil); return }
                worker.probe(peer) { completionHandler?(Data([$0 ? 1 : 0])) }
            case "background":
                if let background = message["value"] as? Bool { worker.update(background: background) }
                completionHandler?(nil)
            default:
                completionHandler?(nil)
            }
        }
    }
}
