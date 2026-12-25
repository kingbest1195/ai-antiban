// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import NetworkExtension

private let kBundleIdentifier = "io.zastava.desktop.packet-tunnel"
private let kDefaultMtu = 1500
private let kSidecarWatchdogIntervalSec: TimeInterval = 2.0

// MARK: - Wire Contract (mirrors src-tauri/src/tunnel/macos_ne_ipc_wire.rs)

private struct NeStartConfig: Equatable {
    let mixedPort: UInt16
    let dnsPort: UInt16
    let tunnelMode: String
    let excludedCidrs: [String]
    let mtu: UInt16

    var usesL3Tun: Bool {
        tunnelMode == "full_vpn_except_ru" && dnsPort > 0
    }
}

private enum NeControlRequest {
    case start(sessionToken: String, config: NeStartConfig)
    case stop(sessionToken: String)
    case status(sessionToken: String)

    static func decode(from data: Data) throws -> NeControlRequest {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let type = obj["type"] as? String
        else {
            throw NeIpcError.invalidRequest("missing required field: type")
        }
        let token = (obj["session_token"] as? String) ?? ""

        switch type {
        case "start":
            guard let portNum = obj["mixed_port"] as? NSNumber else {
                throw NeIpcError.invalidRequest("missing mixed_port")
            }
            let portVal = portNum.intValue
            guard portVal > 0, portVal <= Int(UInt16.max) else {
                throw NeIpcError.invalidRequest("invalid mixed_port")
            }
            let dnsVal = (obj["dns_port"] as? NSNumber)?.intValue ?? 0
            let dnsPort = (dnsVal > 0 && dnsVal <= Int(UInt16.max)) ? UInt16(dnsVal) : 0
            let tunnelMode = (obj["tunnel_mode"] as? String) ?? "smart_ai_tunnel"
            let excludedCidrs = (obj["excluded_cidrs"] as? [String]) ?? []
            let mtuVal = (obj["mtu"] as? NSNumber)?.intValue ?? kDefaultMtu
            let mtu = (mtuVal > 0 && mtuVal <= Int(UInt16.max)) ? UInt16(mtuVal) : UInt16(kDefaultMtu)
            let cfg = NeStartConfig(
                mixedPort: UInt16(portVal),
                dnsPort: dnsPort,
                tunnelMode: tunnelMode,
                excludedCidrs: excludedCidrs,
                mtu: mtu
            )
            return .start(sessionToken: token, config: cfg)
        case "stop":
            return .stop(sessionToken: token)
        case "status":
            return .status(sessionToken: token)
        default:
            throw NeIpcError.invalidRequest("unsupported request type: \(type)")
        }
    }
}

private enum NeControlResponse {
    case started(utunInterface: String)
    case stopped
    case status(running: Bool, utunInterface: String?, approvalRequired: Bool)
    case approvalRequired(message: String)
    case error(code: String, message: String)

    func encodeData() -> Data {
        let dict: [String: Any]
        switch self {
        case let .started(utunInterface):
            dict = ["type": "started", "utun_interface": utunInterface]
        case .stopped:
            dict = ["type": "stopped"]
        case let .status(running, utunInterface, approvalRequired):
            dict = [
                "type": "status",
                "running": running,
                "utun_interface": utunInterface ?? NSNull(),
                "approval_required": approvalRequired,
            ]
        case let .approvalRequired(message):
            dict = ["type": "approval_required", "message": message]
        case let .error(code, message):
            dict = ["type": "error", "code": code, "message": message]
        }
        return (try? JSONSerialization.data(withJSONObject: dict))
            ?? Data("{\"type\":\"error\",\"code\":\"encode_failed\",\"message\":\"JSON encoding failed\"}".utf8)
    }
}

private enum NeIpcError: Error {
    case invalidRequest(String)
}

// MARK: - CIDR & Network Helpers

private func ipv4MaskString(prefixLength: Int) -> String? {
    guard prefixLength >= 0 && prefixLength <= 32 else { return nil }
    let mask: UInt32 = prefixLength == 0 ? 0 : (~UInt32(0) << (32 - prefixLength))
    let b1 = (mask >> 24) & 0xFF
    let b2 = (mask >> 16) & 0xFF
    let b3 = (mask >> 8) & 0xFF
    let b4 = mask & 0xFF
    return "\(b1).\(b2).\(b3).\(b4)"
}

private func parseIPv6Route(_ cidr: String) -> NEIPv6Route? {
    let parts = cidr.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "/", maxSplits: 1)
    let addr = String(parts[0])
    var sin6 = in6_addr()
    guard inet_pton(AF_INET6, addr, &sin6) == 1 else { return nil }
    let prefix = parts.count == 2 ? Int(parts[1]) ?? -1 : 128
    guard prefix >= 0 && prefix <= 128 else { return nil }
    return NEIPv6Route(destinationAddress: addr, networkPrefixLength: NSNumber(value: prefix))
}

private func parseIPv4Route(_ cidr: String) -> NEIPv4Route? {
    let parts = cidr.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "/", maxSplits: 1)
    let addr = String(parts[0])
    var sin = in_addr()
    guard inet_pton(AF_INET, addr, &sin) == 1 else { return nil }
    let prefix = parts.count == 2 ? Int(parts[1]) ?? -1 : 32
    guard let mask = ipv4MaskString(prefixLength: prefix) else { return nil }
    return NEIPv4Route(destinationAddress: addr, subnetMask: mask)
}

private func findZastavaUtunInterfaceOnce() -> String? {
    var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
    defer { freeifaddrs(first) }

    var expectedV6 = in6_addr()
    let hasExpectedV6 = inet_pton(AF_INET6, "fd00:198:19::1", &expectedV6) == 1

    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let ifa = cursor?.pointee {
        defer { cursor = ifa.ifa_next }
        guard let namePtr = ifa.ifa_name else { continue }
        let name = String(cString: namePtr)
        guard name.hasPrefix("utun") else { continue }
        let flags = Int32(ifa.ifa_flags)
        guard (flags & IFF_UP) != 0, let sa = ifa.ifa_addr else { continue }
        if sa.pointee.sa_family == UInt8(AF_INET) {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            let sinPtr = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self)
            var addr = sinPtr.pointee.sin_addr
            if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                let ip = String(cString: buf)
                if ip == "198.19.0.1" || ip == "198.18.0.1" {
                    return name
                }
            }
        } else if hasExpectedV6 && sa.pointee.sa_family == UInt8(AF_INET6) {
            let sin6Ptr = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self)
            var addr6 = sin6Ptr.pointee.sin6_addr
            if memcmp(&addr6, &expectedV6, MemoryLayout<in6_addr>.size) == 0 {
                return name
            }
        }
    }
    return nil
}

private func detectActiveUtunInterface() -> String {
    if let found = findZastavaUtunInterfaceOnce() {
        return found
    }
    usleep(100_000)
    return findZastavaUtunInterfaceOnce() ?? "utun-ne"
}

private func isLoopbackPortReachable(port: UInt16) -> Bool {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }

    var tv = timeval(tv_sec: 0, tv_usec: 300_000)
    _ = withUnsafePointer(to: &tv) {
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
    }
    _ = withUnsafePointer(to: &tv) {
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
    }

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")

    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    return rc == 0
}

// MARK: - L3 Tun2Socks Relay Box

private final class TunRelayBox: @unchecked Sendable {
    private let pushLock = NSLock()
    private let stateLock = NSLock()
    let writeQueue = DispatchQueue(label: "\(kBundleIdentifier).packet-write")
    weak var provider: PacketTunnelProvider?
    private var tunHandle: UnsafeMutableRawPointer?
    private var stopped = false

    init(provider: PacketTunnelProvider) {
        self.provider = provider
    }

    var isStopped: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }

    func setHandle(_ handle: UnsafeMutableRawPointer) {
        pushLock.lock()
        tunHandle = handle
        pushLock.unlock()
    }

    func pushPacket(_ data: Data, family: Int32) {
        guard !isStopped else { return }
        pushLock.lock()
        let handle = tunHandle
        if let handle {
            data.withUnsafeBytes { raw in
                if let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) {
                    zastava_tun_push_packet(handle, base, data.count, family)
                }
            }
        }
        pushLock.unlock()
    }

    func enqueueWrite(data: Data, proto: NSNumber) {
        guard !isStopped else { return }
        writeQueue.async { [weak self] in
            guard let self, !self.isStopped, let flow = self.provider?.packetFlow else { return }
            flow.writePackets([data], withProtocols: [proto])
        }
    }

    func stopAndDrain() {
        stateLock.lock()
        stopped = true
        stateLock.unlock()

        pushLock.lock()
        let handle = tunHandle
        tunHandle = nil
        pushLock.unlock()

        if let handle {
            zastava_tun_stop(handle)
        }
    }
}

private let zastavaTunWriteCallback: ZastavaTunWriteCallback = { ctx, dataPtr, len, family in
    guard let ctx, let dataPtr, len > 0 else { return }
    let box = Unmanaged<TunRelayBox>.fromOpaque(ctx).takeUnretainedValue()
    let pkt = Data(bytes: dataPtr, count: len)
    let protoFamily = family == 10 ? Int32(AF_INET6) : family
    box.enqueueWrite(data: pkt, proto: NSNumber(value: protoFamily))
}

// MARK: - NEPacketTunnelProvider

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private let stateQueue = DispatchQueue(label: "\(kBundleIdentifier).state")
    private var activeConfig: NeStartConfig?
    private var isTunnelRunning = false
    private var currentUtun: String?
    private var watchdogTimer: DispatchSourceTimer?
    private var tunBox: TunRelayBox?
    private var tunBoxOpaque: UnsafeMutableRawPointer?

    private static let mandatoryExcludedCidrs: [String] = [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
    ]

    private static let mandatoryExcludedV6Cidrs: [String] = [
        "::1/128",
        "fe80::/10",
        "fc00::/7",
    ]

    private static let fullVpnExceptionList: [String] = [
        "localhost", "127.0.0.1", "::1", "*.local",
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
        "10.*", "192.168.*", "*.ru", "ru", "*.рф", "рф", "*.xn--p1ai", "xn--p1ai", "*.su", "su",
    ]

    private static let smartAiMatchDomains: [String] = [
        "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com",
        "console.anthropic.com", "statsig.anthropic.com", "clau.de",
        "openai.com", "chatgpt.com", "chat.com", "oaistatic.com", "oaiusercontent.com",
        "auth0.openai.com", "platform.openai.com", "chat.openai.com", "sora.com",
        "generativelanguage.googleapis.com", "aistudio.google.com", "gemini.google.com",
        "makersuite.google.com", "aiplatform.googleapis.com", "ai.google.dev",
        "daily-cloudcode-pa.googleapis.com", "cloudcode-pa.googleapis.com",
        "cloudaicompanion.googleapis.com", "antigravity.google", "antigravity.google.com",
        "cursor.sh", "cursor.com", "cursorapi.com", "cursor-cdn.com",
        "perplexity.ai", "pplx.ai", "githubcopilot.com", "api.githubcopilot.com",
        "copilot.microsoft.com", "copilot.cloud.microsoft", "officecopilot.microsoft.com",
        "copilot-proxy.githubusercontent.com", "copilot-telemetry.githubusercontent.com",
        "windsurf.com", "codeium.com", "codeiumdata.com", "supermaven.com",
        "deepseek.com", "grok.com", "x.ai", "mistral.ai", "openrouter.ai", "poe.com",
        "midjourney.com", "higgsfield.ai", "suno.com", "suno.ai", "runwayml.com", "klingai.com",
        "workos.com", "authkit.com", "stripe.com", "js.stripe.com", "api.stripe.com",
        "checkout.stripe.com", "billing.stripe.com", "m.stripe.com", "m.stripe.network",
        "r.stripe.com", "q.stripe.com", "hooks.stripe.com", "link.com", "b.stripecdn.com",
        "withpersona.com", "inquiry.withpersona.com", "challenges.cloudflare.com",
        "hcaptcha.com", "js.hcaptcha.com", "newassets.hcaptcha.com", "arkoselabs.com",
        "pay.google.com", "payments.google.com", "paddle.com", "stripe.network",
        "stripecdn.com", "funcaptcha.com", "recaptcha.net", "lemonsqueezy.com",
        "veriff.com", "veriff.me", "sumsub.com", "onfido.com",
    ]

    deinit {
        stopSidecarWatchdog()
        stopTun2Socks()
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        if let cfg = parseStartConfig(from: options) {
            guard isLoopbackPortReachable(port: cfg.mixedPort) else {
                let err = NSError(
                    domain: kBundleIdentifier,
                    code: 503,
                    userInfo: [NSLocalizedDescriptionKey: "loopback mihomo proxy 127.0.0.1:\(cfg.mixedPort) is not reachable"]
                )
                completionHandler(err)
                return
            }
            applyTunnelConfiguration(cfg) { [weak self] result in
                switch result {
                case .success:
                    self?.startSidecarWatchdog(port: cfg.mixedPort)
                    completionHandler(nil)
                case let .failure(err):
                    completionHandler(err)
                }
            }
            return
        }

        // Launched in standby mode awaiting XPC `handleAppMessage` `start` command.
        stateQueue.sync {
            self.isTunnelRunning = false
            self.currentUtun = nil
            self.activeConfig = nil
        }
        completionHandler(nil)
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        stopSidecarWatchdog()
        stopTun2Socks()
        stateQueue.sync {
            self.isTunnelRunning = false
            self.currentUtun = nil
            self.activeConfig = nil
        }
        setTunnelNetworkSettings(nil) { _ in
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let request: NeControlRequest
        do {
            request = try NeControlRequest.decode(from: messageData)
        } catch let NeIpcError.invalidRequest(msg) {
            completionHandler?(NeControlResponse.error(code: "invalid_request", message: msg).encodeData())
            return
        } catch {
            completionHandler?(NeControlResponse.error(code: "invalid_json", message: error.localizedDescription).encodeData())
            return
        }
        handleControlRequest(request) { response in
            completionHandler?(response.encodeData())
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        stateQueue.async { [weak self] in
            guard let self, self.isTunnelRunning, let port = self.activeConfig?.mixedPort else { return }
            if !isLoopbackPortReachable(port: port) {
                self.failClosed(reason: "mihomo loopback proxy unavailable after wake")
            }
        }
    }

    // MARK: - Internal Control Handling

    private func handleControlRequest(_ request: NeControlRequest, reply: @escaping (NeControlResponse) -> Void) {
        switch request {
        case let .start(_, config):
            guard isLoopbackPortReachable(port: config.mixedPort) else {
                reply(.error(code: "sidecar_unavailable", message: "loopback mihomo proxy 127.0.0.1:\(config.mixedPort) is not reachable"))
                return
            }
            applyTunnelConfiguration(config) { [weak self] result in
                switch result {
                case let .success(utun):
                    self?.startSidecarWatchdog(port: config.mixedPort)
                    reply(.started(utunInterface: utun))
                case let .failure(err):
                    reply(.error(code: "apply_settings_failed", message: err.localizedDescription))
                }
            }

        case .stop:
            stopSidecarWatchdog()
            stopTun2Socks()
            stateQueue.sync {
                self.isTunnelRunning = false
                self.currentUtun = nil
                self.activeConfig = nil
            }
            setTunnelNetworkSettings(nil) { [weak self] _ in
                reply(.stopped)
                self?.cancelTunnelWithError(nil)
            }

        case .status:
            let snapshot = stateQueue.sync { (self.isTunnelRunning, self.currentUtun) }
            reply(.status(running: snapshot.0, utunInterface: snapshot.1, approvalRequired: false))
        }
    }

    private func parseStartConfig(from options: [String: NSObject]?) -> NeStartConfig? {
        guard let options else { return nil }

        if let rawData = options["request_json"] as? Data,
           case let .start(_, cfg) = try? NeControlRequest.decode(from: rawData)
        {
            return cfg
        }
        if let rawString = options["request_json"] as? String,
           let rawData = rawString.data(using: .utf8),
           case let .start(_, cfg) = try? NeControlRequest.decode(from: rawData)
        {
            return cfg
        }

        guard let portObj = options["mixed_port"] as? NSNumber else { return nil }
        let port = portObj.intValue
        guard port > 0, port <= Int(UInt16.max) else { return nil }
        let dnsVal = (options["dns_port"] as? NSNumber)?.intValue ?? 0
        let dnsPort = (dnsVal > 0 && dnsVal <= Int(UInt16.max)) ? UInt16(dnsVal) : 0
        let mode = (options["tunnel_mode"] as? String) ?? "smart_ai_tunnel"
        let excluded = (options["excluded_cidrs"] as? [String]) ?? []
        let mtuVal = (options["mtu"] as? NSNumber)?.intValue ?? kDefaultMtu
        let mtu = (mtuVal > 0 && mtuVal <= Int(UInt16.max)) ? UInt16(mtuVal) : UInt16(kDefaultMtu)
        return NeStartConfig(mixedPort: UInt16(port), dnsPort: dnsPort, tunnelMode: mode, excludedCidrs: excluded, mtu: mtu)
    }

    private func buildExcludedRoutes(from cidrs: [String]) -> [NEIPv4Route] {
        var routes: [NEIPv4Route] = []
        var seen = Set<String>()
        for cidr in Self.mandatoryExcludedCidrs + cidrs {
            guard let route = parseIPv4Route(cidr) else { continue }
            let key = "\(route.destinationAddress)/\(route.destinationSubnetMask)"
            if seen.insert(key).inserted {
                routes.append(route)
            }
        }
        return routes
    }

    private func buildExcludedV6Routes(from cidrs: [String]) -> [NEIPv6Route] {
        var routes: [NEIPv6Route] = []
        var seen = Set<String>()
        for cidr in Self.mandatoryExcludedV6Cidrs + cidrs {
            guard let route = parseIPv6Route(cidr) else { continue }
            let key = "\(route.destinationAddress.lowercased())/\(route.destinationNetworkPrefixLength.intValue)"
            if seen.insert(key).inserted {
                routes.append(route)
            }
        }
        return routes
    }

    private func buildNetworkSettings(for config: NeStartConfig) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: config.mtu)
        let excludedV4 = buildExcludedRoutes(from: config.excludedCidrs)

        if config.usesL3Tun {
            // L3 packetFlow + mihomo FakeIP DNS captures 100% TCP/UDP/DNS without double-proxying.
            settings.proxySettings = nil
            let ipv4 = NEIPv4Settings(addresses: ["198.19.0.1"], subnetMasks: ["255.255.255.252"])
            ipv4.includedRoutes = [NEIPv4Route.default()]
            ipv4.excludedRoutes = excludedV4
            settings.ipv4Settings = ipv4

            let ipv6 = NEIPv6Settings(addresses: ["fd00:198:19::1"], networkPrefixLengths: [126])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            ipv6.excludedRoutes = buildExcludedV6Routes(from: config.excludedCidrs)
            settings.ipv6Settings = ipv6

            let dns = NEDNSSettings(servers: ["198.19.0.2"])
            dns.matchDomains = [""]
            settings.dnsSettings = dns
            return settings
        }

        let proxy = NEProxySettings()
        let loopbackServer = NEProxyServer(address: "127.0.0.1", port: Int(config.mixedPort))
        proxy.httpEnabled = true
        proxy.httpServer = loopbackServer
        proxy.httpsEnabled = true
        proxy.httpsServer = loopbackServer
        proxy.excludeSimpleHostnames = true

        if config.tunnelMode == "full_vpn_except_ru" {
            proxy.matchDomains = [""]
            proxy.exceptionList = Self.fullVpnExceptionList
        } else {
            proxy.matchDomains = Self.smartAiMatchDomains
            proxy.exceptionList = ["localhost", "127.0.0.1", "::1", "*.local"]
        }
        settings.proxySettings = proxy

        // Non-blackhole virtual tunnel interface address/route for Smart AI Proxy mode.
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "198.18.0.1", subnetMask: "255.255.255.255")]
        ipv4.excludedRoutes = excludedV4
        settings.ipv4Settings = ipv4

        return settings
    }

    private func startTun2Socks(config: NeStartConfig) -> Bool {
        let box = TunRelayBox(provider: self)
        let opaque = Unmanaged.passRetained(box).toOpaque()
        guard let handle = zastava_tun_start(
            config.mixedPort,
            config.dnsPort,
            config.mtu,
            zastavaTunWriteCallback,
            opaque
        ) else {
            Unmanaged<TunRelayBox>.fromOpaque(opaque).release()
            return false
        }
        box.setHandle(handle)
        stateQueue.sync {
            self.tunBox = box
            self.tunBoxOpaque = opaque
        }
        pumpPacketFlow(box: box)
        return true
    }

    private func stopTun2Socks() {
        let (box, opaque): (TunRelayBox?, UnsafeMutableRawPointer?) = stateQueue.sync {
            let b = self.tunBox
            let o = self.tunBoxOpaque
            self.tunBox = nil
            self.tunBoxOpaque = nil
            return (b, o)
        }
        box?.stopAndDrain()
        if let opaque {
            Unmanaged<TunRelayBox>.fromOpaque(opaque).release()
        }
    }

    private func pumpPacketFlow(box: TunRelayBox) {
        guard !box.isStopped else { return }
        packetFlow.readPackets { [weak self, weak box] packets, protocols in
            guard let self, let box, !box.isStopped else { return }
            let count = min(packets.count, protocols.count)
            for idx in 0..<count {
                box.pushPacket(packets[idx], family: protocols[idx].int32Value)
            }
            self.pumpPacketFlow(box: box)
        }
    }

    private func applyTunnelConfiguration(
        _ config: NeStartConfig,
        completion: @escaping (Result<String, Error>) -> Void
    ) {
        stopTun2Socks()
        let settings = buildNetworkSettings(for: config)
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else {
                completion(.failure(NEVPNError(.configurationInvalid)))
                return
            }
            if let error {
                self.stateQueue.sync {
                    self.isTunnelRunning = false
                    self.currentUtun = nil
                    self.activeConfig = nil
                }
                completion(.failure(error))
                return
            }
            if config.usesL3Tun && !self.startTun2Socks(config: config) {
                self.stateQueue.sync {
                    self.isTunnelRunning = false
                    self.currentUtun = nil
                    self.activeConfig = nil
                }
                completion(.failure(NSError(
                    domain: kBundleIdentifier,
                    code: 500,
                    userInfo: [NSLocalizedDescriptionKey: "failed to initialize zastava_tun2socks engine"]
                )))
                return
            }
            let utun = detectActiveUtunInterface()
            self.stateQueue.sync {
                self.activeConfig = config
                self.isTunnelRunning = true
                self.currentUtun = utun
            }
            completion(.success(utun))
        }
    }

    private func startSidecarWatchdog(port: UInt16) {
        stopSidecarWatchdog()
        let timer = DispatchSource.makeTimerSource(queue: stateQueue)
        timer.schedule(deadline: .now() + kSidecarWatchdogIntervalSec, repeating: kSidecarWatchdogIntervalSec)
        timer.setEventHandler { [weak self] in
            guard let self, self.isTunnelRunning else { return }
            if !isLoopbackPortReachable(port: port) {
                self.failClosed(reason: "loopback mihomo proxy 127.0.0.1:\(port) stopped responding")
            }
        }
        stateQueue.sync {
            watchdogTimer = timer
        }
        timer.resume()
    }

    private func stopSidecarWatchdog() {
        stateQueue.sync {
            watchdogTimer?.cancel()
            watchdogTimer = nil
        }
    }

    /// Must be invoked strictly on `stateQueue`.
    private func failClosed(reason: String) {
        NSLog("ZastavaPacketTunnel fail-closed: %@", reason)
        watchdogTimer?.cancel()
        watchdogTimer = nil
        let (box, opaque) = (tunBox, tunBoxOpaque)
        tunBox = nil
        tunBoxOpaque = nil
        isTunnelRunning = false
        currentUtun = nil
        activeConfig = nil
        DispatchQueue.global(qos: .utility).async {
            box?.stopAndDrain()
            if let opaque {
                Unmanaged<TunRelayBox>.fromOpaque(opaque).release()
            }
        }
        setTunnelNetworkSettings(nil) { [weak self] _ in
            let err = NSError(
                domain: kBundleIdentifier,
                code: 503,
                userInfo: [NSLocalizedDescriptionKey: reason]
            )
            self?.cancelTunnelWithError(err)
        }
    }
}
