import Foundation

@main enum PacketInboxTests {
    static func main() {
        let queue = PacketInbox()
        let packet = Data([0x45] + Array(repeating: UInt8(0), count: 1279))
        queue.reset(active: true)
        let first = queue.state().epoch!
        precondition(queue.push(Array(repeating: packet, count: 100), epoch: first))
        precondition(queue.state().count == 64 && queue.state().drops == 36)
        precondition(!queue.push([packet], epoch: first))
        var buf = [UInt8](repeating: 0, count: 1280)
        for _ in 0..<64 {
            precondition(queue.read(&buf, capacity: 1280) == 1280 && buf[0] == 0x45)
        }
        precondition(queue.read(&buf, capacity: 1280) == 0)
        precondition(!queue.push([Data(), packet + Data([0]), Data(repeating: 0x60, count: 40)], epoch: first))
        precondition(queue.push([packet], epoch: first))
        queue.reset(active: false)
        precondition(!queue.push([packet], epoch: first))
        queue.reset(active: true)
        precondition(!queue.push([packet], epoch: first) && queue.state().count == 0)
        DispatchQueue.concurrentPerform(iterations: 10000) { i in
            if i % 13 == 0 { queue.reset(active: true) }
            if let current = queue.state().epoch { _ = queue.push([packet], epoch: current) }
        }
        precondition(queue.state().count <= 64)
        queue.reset(active: false)
        precondition(queue.state().epoch == nil && queue.state().count == 0)
        print("PASS bounded queue, malformed packets, invalidation, concurrent resets")
    }
}
