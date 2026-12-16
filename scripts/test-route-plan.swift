import Foundation

@main enum RoutePlanTests {
    static func main() throws {
        if CommandLine.arguments.contains("--snapshot") {
            // Read a fresh, pending SDK snapshot directly from the loopback test.
            _ = try RoutePlan(FileHandle.standardInput.readDataToEndOfFile())
            return
        }
        let local = "10.8.0.1", peer = "10.8.0.2"
        let valid: [String: Any] = [
            "admitted": 1, "gatewayOnline": 1, "installPending": 1, "localIP": local,
            "routes": [peer + "/32"], "peers": [["ip": peer]]
        ]
        func parse(_ changes: [String: Any]) throws -> RoutePlan {
            try RoutePlan(JSONSerialization.data(withJSONObject: valid.merging(changes) { _, v in v }))
        }
        let plan = try parse([:])
        precondition(plan.address == local && plan.peers == [peer])
        for field in ["admitted", "gatewayOnline", "installPending"] {
            precondition((try? parse([field: 0])) == nil)
        }
        for ip in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "10.08.0.2", local, "10.0.0.300", "::1"] {
            precondition((try? parse(["routes": [ip + "/32"], "peers": [["ip": ip]]])) == nil)
        }
        for routes in [[], [peer + "/24"], ["0.0.0.0/0"], ["10.8.0.3/32"],
                       [peer + "/32", peer + "/32"]] {
            precondition((try? parse(["routes": routes])) == nil)
        }
        let ips = (2...34).map { "10.8.0.\($0)" }
        for count in [32, 33] {
            let list = ips.prefix(count)
            let value = try? parse(["routes": list.map { $0 + "/32" }, "peers": list.map { ["ip": $0] }])
            precondition((value != nil) == (count <= 32))
        }
        print("PASS pending peer route validation and capacity limits")
    }
}
