import Foundation

/// One producer (packetFlow) and one consumer (core owner). A read that
/// completes after a handover cannot inject data into the next session.
final class PacketInbox: @unchecked Sendable {
    private let lock = NSLock()
    private var ring = [Data?](repeating: nil, count: 64)
    private var head = 0, count = 0
    private var epoch: UInt64 = 0
    private var active = false
    private var drops: UInt64 = 0

    func reset(active: Bool) {
        lock.lock()
        defer { lock.unlock() }
        self.active = active
        epoch &+= 1
        drops &+= UInt64(count)
        while count > 0 { _ = pop() }
    }

    func state() -> (epoch: UInt64?, count: Int, drops: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        return (active ? epoch : nil, count, drops)
    }

    /// Signal the owner only on the empty-to-nonempty transition.
    func push(_ packets: [Data], epoch readEpoch: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard active, epoch == readEpoch else {
            drops &+= UInt64(packets.count)
            return false
        }
        let empty = count == 0
        for packet in packets {
            guard count < ring.count, (20...1280).contains(packet.count),
                  packet.first.map({ $0 >> 4 == 4 }) == true else {
                drops &+= 1
                continue
            }
            // Materialize a bounded copy even if packet is a slice of a large batch.
            ring[(head + count) % ring.count] = packet.withUnsafeBytes { Data($0) }
            count += 1
        }
        return empty && count != 0
    }

    private func pop() -> Data? {
        guard count > 0 else { return nil }
        let packet = ring[head]
        ring[head] = nil
        head = (head + 1) % ring.count
        count -= 1
        return packet
    }

    func read(_ target: UnsafeMutablePointer<UInt8>, capacity: Int) -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        guard let packet = pop() else { return 0 }
        guard packet.count <= capacity else { drops &+= 1; return -1 }
        packet.copyBytes(to: target, count: packet.count)
        return Int32(packet.count)
    }
}
