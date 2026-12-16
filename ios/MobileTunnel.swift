import FastPeerCore
import Foundation
import Network
import NetworkExtension

/// Single-use owner for an already configured core and a provider's packetFlow.
/// The provider owns route settings, approval and system completion handlers.
final class MobileTunnel: @unchecked Sendable {
    private let owner = DispatchQueue(label: "fastpeer.packet.owner", qos: .userInitiated)
    private let notifications = DispatchQueue(label: "fastpeer.path")
    private let monitor = NWPathMonitor()
    private let flow: NEPacketTunnelFlow
    private let inbox = PacketInbox()
    private let lifetime = NSLock()
    private var client: OpaquePointer?
    private var powerObserver: NSObjectProtocol?
    private var path: Network.NWPath?
    private var generation: UInt64 = 1
    private var suspended = false, background = false, reading = false, started = false
    private let failed: (Int32) -> Void

    /// Takes ownership on success. The caller must call stop before release.
    init(client: OpaquePointer, flow: NEPacketTunnelFlow, failed: @escaping (Int32) -> Void) throws {
        self.flow = flow
        self.failed = failed
        guard fastp2p_client_set_mobile_state(client, generation, 0) == 0 else {
            throw EnrollmentIdentity.Failure.invalid
        }
        let result = fastp2p_client_set_ip_io(client, { ctx, dest, capacity in
            guard let ctx, let dest else { return -1 }
            let host = Unmanaged<MobileTunnel>.fromOpaque(ctx).takeUnretainedValue()
            return host.inbox.read(dest, capacity: capacity)
        }, { ctx, data, size in
            guard let ctx, let data else { return -1 }
            let host = Unmanaged<MobileTunnel>.fromOpaque(ctx).takeUnretainedValue()
            return host.flow.writePackets([Data(bytes: data, count: size)],
                                          withProtocols: [NSNumber(value: AF_INET)]) ? 0 : -1
        }, Unmanaged.passUnretained(self).toOpaque())
        guard result == 0 else { throw EnrollmentIdentity.Failure.core(result) }
        self.client = client
    }

    private func signal() {
        lifetime.lock()
        if let client { _ = fastp2p_client_wake(client) }
        lifetime.unlock()
    }

    func start() {
        owner.async {
            guard !self.started, let c = self.client else { return }
            self.started = true
            let rc = fastp2p_client_start(c)
            guard rc == 0 else { self.finish(rc); return }
            self.observeChanges()
            self.step()
        }
    }

    private func observeChanges() {
        powerObserver = NotificationCenter.default.addObserver(
            forName: .NSProcessInfoPowerStateDidChange, object: nil, queue: nil
        ) { [weak self] _ in self?.update() }
        monitor.pathUpdateHandler = { [weak self] path in self?.update(path: path) }
        monitor.start(queue: notifications)
    }

    private func step() {
        guard let client else { return }
        let rc = fastp2p_client_step(client, 250)
        if rc != 0 { finish(rc); return }
        owner.async { self.step() }
    }

    /// Call from provider sleep/wake or foreground-state notifications.
    func update(path: Network.NWPath? = nil, suspended: Bool? = nil, background: Bool? = nil,
                completion: (() -> Void)? = nil) {
        owner.async {
            defer { completion?() }
            guard let c = self.client else { return }
            let before = self.suspended
            if let suspended { self.suspended = suspended }
            if let background { self.background = background }
            let changed = path != nil && path != self.path
            if changed {
                self.path = path
                self.generation += 1
            }
            let online = self.path?.status == .satisfied
            let low = ProcessInfo.processInfo.isLowPowerModeEnabled
            let flags: UInt32 = (online ? 1 : 0) | (self.background ? 2 : 0)
                | (low ? 4 : 0) | (self.suspended ? 8 : 0)
            if changed || before != self.suspended {
                self.inbox.reset(active: online && !self.suspended)
            }
            let rc = fastp2p_client_set_mobile_state(c, self.generation, flags)
            guard rc == 0 else { self.finish(rc); return }
            self.readBatch()
        }
        signal()
    }

    private func readBatch() {
        guard started, client != nil, !reading, let epoch = inbox.state().epoch else { return }
        reading = true
        flow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let wake = self.inbox.push(packets, epoch: epoch)
            self.owner.async {
                self.reading = false
                self.readBatch()
            }
            if wake || self.inbox.state().epoch != epoch { self.signal() }
        }
    }

    /// Fetch on demand from the provider message handler, never on a timer.
    func snapshot(completion: @escaping (Data?) -> Void) {
        owner.async {
            guard let c = self.client else { completion(nil); return }
            var capacity = 16384
            while capacity <= 1024 * 1024 {
                var data = Data(count: capacity)
                var needed = 0
                let rc = data.withUnsafeMutableBytes {
                    fastp2p_client_snapshot(c, $0.bindMemory(to: CChar.self).baseAddress, capacity, &needed)
                }
                if rc == 0 {
                    data.count = needed - 1
                    completion(data)
                    return
                }
                guard needed > capacity else { break }
                capacity = max(needed, capacity * 2)
            }
            completion(nil)
        }
        signal()
    }

    func probe(_ name: String, completion: @escaping (Bool) -> Void) {
        owner.async {
            guard let c = self.client, !name.utf8.contains(0) else { completion(false); return }
            completion(fastp2p_client_probe_peer(c, name) == 0)
        }
        signal()
    }

    func stop(completion: @escaping () -> Void) {
        owner.async { self.finish(0); completion() }
        signal()
    }

    private func finish(_ code: Int32) {
        guard let c = client else { return }
        monitor.cancel()
        if let powerObserver { NotificationCenter.default.removeObserver(powerObserver) }
        inbox.reset(active: false)
        lifetime.lock()
        client = nil
        lifetime.unlock()
        fastp2p_client_destroy(c)
        if code != 0 { failed(code) }
    }
}
