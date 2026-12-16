import Foundation

struct RoutePlan {
    enum Invalid: Error { case settings }
    let address: String
    let peers: [String]

    private struct Snapshot: Decodable {
        struct Peer: Decodable { let ip: String? }
        let localIP: String
        let admitted, installPending, gatewayOnline: Int
        let routes: [String]
        let peers: [Peer]
    }

    init(_ data: Data) throws {
        let s = try JSONDecoder().decode(Snapshot.self, from: data)
        guard s.gatewayOnline == 1, s.admitted == 1, s.installPending == 1,
              Self.unicast(s.localIP), (1...32).contains(s.routes.count) else { throw Invalid.settings }
        let allowed = Set(s.peers.compactMap { $0.ip })
        var seen = Set<String>()
        address = s.localIP
        peers = try s.routes.map { route in
            let ip = String(route.dropLast(3))
            guard route.hasSuffix("/32"), Self.unicast(ip), ip != s.localIP,
                  allowed.contains(ip), seen.insert(ip).inserted else { throw Invalid.settings }
            return ip
        }
    }

    private static func unicast(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        let bytes = parts.compactMap { UInt8($0) }
        return bytes.count == 4 && bytes.map(String.init).joined(separator: ".") == value
            && (1...223).contains(bytes[0]) && bytes[0] != 127
    }
}
