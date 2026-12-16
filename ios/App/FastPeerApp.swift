import FastPeerUI
import Network
import NetworkExtension
import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        NSGoStart()
        return true
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private let controller = ConnectionController()

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession,
               options connectionOptions: UIScene.ConnectionOptions) {
        guard let scene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: scene)
        window.rootViewController = controller
        window.makeKeyAndVisible()
        self.window = window
    }

    func sceneDidBecomeActive(_ scene: UIScene) { controller.foreground(true) }
    func sceneDidEnterBackground(_ scene: UIScene) { controller.foreground(false) }
}

final class ConnectionController: UIViewController {
    private let screen = NSGoView(frame: .zero)
    private let providerID = Bundle.main.bundleIdentifier! + ".PacketTunnel"
    private var manager: NETunnelProviderManager?
    private var active = false, saving = false, loaded = false
    private var timer: Timer?
    private var session = 0, request = 0
    private var latest = "{}", notice = ""
    private var previous = NEVPNStatus.invalid

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemGroupedBackground
        screen.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(screen)
        let guide = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            screen.leadingAnchor.constraint(equalTo: guide.leadingAnchor),
            screen.trailingAnchor.constraint(equalTo: guide.trailingAnchor),
            screen.topAnchor.constraint(equalTo: guide.topAnchor),
            screen.bottomAnchor.constraint(equalTo: guide.bottomAnchor)
        ])
        screen.handle("status") { [weak self] _, reply in reply(self?.latest ?? "{}", nil) }
        screen.handle("connect") { [weak self] _, _ in self?.connect(false) }
        screen.handle("enroll") { [weak self] _, _ in self?.connect(true) }
        screen.handle("disconnect") { [weak self] _, _ in
            guard let self else { return }
            self.notice = ""
            self.manager?.connection.stopVPNTunnel()
        }
        screen.handle("copy") { value, _ in
            guard let ip = value as? String, IPv4Address(ip) != nil else { return }
            UIPasteboard.general.string = ip
        }
        screen.handle("probe") { [weak self] value, _ in
            guard let self, let command = value as? [String: Any],
                  (command["session"] as? NSNumber)?.intValue == self.session,
                  let peer = command["peer"] as? String else { return }
            self.send(["command": "probe", "peer": peer])
        }
        NotificationCenter.default.addObserver(self, selector: #selector(changed),
                                                name: .NEVPNStatusDidChange, object: nil)
        load()
    }

    private func load() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] list, error in
            guard let self else { return }
            self.loaded = error == nil
            if let list {
                self.manager = list.first {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.providerID
                }
            }
            if error != nil { self.notice = "读取系统 VPN 配置失败，点连接重试" }
            self.changed()
        }
    }

    func foreground(_ enabled: Bool) {
        active = enabled
        timer?.invalidate()
        timer = nil
        send(["command": "background", "value": !enabled])
        guard enabled else { request += 1; return }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.refresh() }
    }

    private func connect(_ enroll: Bool) {
        guard !saving, presentedViewController == nil else { return }
        guard loaded else { load(); return }
        if let connection = manager?.connection,
           connection.status != .disconnected && connection.status != .invalid { return }
        notice = ""
        if !enroll, (try? Membership.load()) != nil { configure(); return }
        let alert = UIAlertController(title: "接入 FastPeer", message: "接入码仅保存在此设备的钥匙串中。", preferredStyle: .alert)
        alert.addTextField {
            $0.keyboardType = .numberPad
            $0.isSecureTextEntry = true
            $0.placeholder = "16 位接入码"
        }
        alert.addAction(UIAlertAction(title: "取消", style: .cancel))
        alert.addAction(UIAlertAction(title: "连接", style: .default) { [weak self, weak alert] _ in
            guard let self, let field = alert?.textFields?.first else { return }
            let code = field.text ?? ""
            field.text = nil
            guard Membership.valid(code) else { self.notice = "请输入完整的 16 位接入码"; self.refresh(); return }
            do { try Membership.save(code); self.configure() }
            catch { self.notice = "无法保存到钥匙串，请检查签名和共享组"; self.refresh() }
        })
        present(alert, animated: true)
    }

    private func configure() {
        saving = true
        let vpn = manager ?? NETunnelProviderManager()
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerID
        proto.serverAddress = "FastPeer"
        vpn.protocolConfiguration = proto
        vpn.localizedDescription = "FastPeer"
        vpn.isEnabled = true
        vpn.saveToPreferences { [weak self] error in
            guard let self else { return }
            if error != nil { self.unavailable(); return }
            vpn.loadFromPreferences { [weak self] error in
                guard let self else { return }
                self.saving = false
                guard error == nil else { self.unavailable(); return }
                self.manager = vpn
                do { try vpn.connection.startVPNTunnel(); self.changed() }
                catch { self.unavailable() }
            }
        }
    }

    private func unavailable() {
        saving = false
        notice = "VPN 未启动，请检查系统授权后重试"
        refresh()
    }

    private func send(_ message: [String: Any], reply: ((Data?) -> Void)? = nil) {
        guard let vpn = manager?.connection as? NETunnelProviderSession,
              vpn.status == .connected || vpn.status == .reasserting,
              let data = try? JSONSerialization.data(withJSONObject: message) else { reply?(nil); return }
        do { try vpn.sendProviderMessage(data, responseHandler: reply) }
        catch { reply?(nil) }
    }

    @objc private func changed() {
        let status = manager?.connection.status ?? .invalid
        guard previous != status else { refresh(); return }
        if status == .disconnected && previous == .connecting {
            notice = "未建立 VPN，请检查网络、接入码和设备审批后重试"
        }
        previous = status
        session += 1
        send(["command": "background", "value": !active])
        refresh()
    }

    private func refresh() {
        guard active else { return }
        let state = manager?.connection.status ?? .invalid
        if state != previous { changed(); return }
        request += 1
        let ticket = request
        let running = state != .invalid && state != .disconnected
        if state != .connected && state != .reasserting {
            publish([:], running, running ? (state == .connecting ? "等待网关审批和系统路由，最长 45 秒" : "正在断开") : notice)
            return
        }
        send(["command": "status"]) { [weak self] data in
            DispatchQueue.main.async {
                guard let self, self.active, self.request == ticket else { return }
                let snapshot = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
                self.publish(snapshot ?? [:], true, snapshot == nil ? "等候 VPN 扩展响应" : "")
            }
        }
    }

    private func publish(_ snapshot: [String: Any], _ running: Bool, _ message: String) {
        var state = snapshot
        state["session"] = session
        state["running"] = running
        state["message"] = message
        state["vpn"] = previous == .connected && snapshot["ipReady"] as? Int == 1
        guard let data = try? JSONSerialization.data(withJSONObject: state) else { return }
        latest = String(decoding: data, as: UTF8.self)
        screen.send("status", latest)
    }
}
