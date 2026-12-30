// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import NetworkExtension
import SystemExtensions
import os

private let hostLogger = os.Logger(subsystem: "io.zastava.desktop.ne-host", category: "host")

private let kSysextBundleID = "io.zastava.desktop.packet-tunnel"
private let kTunnelDescription = "Zastava"
private let kMaxRequestBytes = 64 * 1024
private let kDefaultHostTimeoutSeconds: TimeInterval = 15.0
private let kTunnelStartWaitSeconds: TimeInterval = 8.0
private let kTunnelStartGraceSeconds: TimeInterval = 2.0

private enum HostResponse: Error {
    case started(utunInterface: String)
    case stopped
    case status(running: Bool, utunInterface: String?, approvalRequired: Bool)
    case approvalRequired(message: String)
    case error(code: String, message: String)

    func jsonLine() -> String {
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
        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let str = String(data: data, encoding: .utf8)
        else {
            return "{\"type\":\"error\",\"code\":\"encode_failed\",\"message\":\"JSON encoding failed\"}"
        }
        return str
    }
}

private enum HostCommand {
    case start(rawJson: String, rawData: Data, sessionToken: String)
    case stop(rawData: Data)
    case status(rawData: Data)
    case updateRoutes(rawData: Data)
}

private final class RequestCompletion: @unchecked Sendable {
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var completed = false
    private var response: HostResponse?
    private var rawJsonLine: String?

    func finish(_ response: HostResponse) {
        lock.lock()
        defer { lock.unlock() }
        guard !completed else { return }
        completed = true
        self.response = response
        semaphore.signal()
    }

    func finishRawJsonLine(_ data: Data) {
        let resolved: HostResponse?
        let rawLine: String?
        if let text = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !text.isEmpty,
           (try? JSONSerialization.jsonObject(with: Data(text.utf8))) != nil
        {
            resolved = nil
            rawLine = text
        } else {
            resolved = .error(code: "invalid_response", message: "invalid response from PacketTunnelProvider")
            rawLine = nil
        }

        lock.lock()
        defer { lock.unlock() }
        guard !completed else { return }
        completed = true
        self.response = resolved
        self.rawJsonLine = rawLine
        semaphore.signal()
    }

    func wait(timeoutSeconds: TimeInterval) -> String {
        let clamped = max(timeoutSeconds, 0.05)
        let nanos = Int(min(clamped, 3600.0) * 1_000_000_000.0)
        let waitResult = semaphore.wait(timeout: .now() + .nanoseconds(nanos))
        lock.lock()
        defer { lock.unlock() }
        if waitResult == .timedOut && !completed {
            completed = true
            return HostResponse.error(
                code: "timeout",
                message: "ZastavaNeHost timed out waiting for NetworkExtension"
            ).jsonLine()
        }
        if let rawJsonLine {
            return rawJsonLine
        }
        if let response {
            return response.jsonLine()
        }
        return HostResponse.error(
            code: "timeout",
            message: "ZastavaNeHost timed out waiting for NetworkExtension"
        ).jsonLine()
    }
}

private final class SysextActivationDelegate: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var completed = false
    private let onComplete: (Result<Void, HostResponse>) -> Void

    init(onComplete: @escaping (Result<Void, HostResponse>) -> Void) {
        self.onComplete = onComplete
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        finishOnce(.failure(.approvalRequired(
            message: "System Extension approval required in System Settings -> Privacy & Security"
        )))
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        switch result {
        case .completed: finishOnce(.success(()))
        case .willCompleteAfterReboot:
            finishOnce(.failure(.approvalRequired(message: "System Extension activation will complete after macOS reboot")))
        @unknown default:
            finishOnce(.failure(.approvalRequired(message: "System Extension requires user approval")))
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let nsErr = error as NSError
        if nsErr.domain == OSSystemExtensionErrorDomain,
           let code = OSSystemExtensionError.Code(rawValue: nsErr.code),
           code == .authorizationRequired
        {
            finishOnce(.failure(.approvalRequired(message: "System Extension authorization required: \(error.localizedDescription)")))
            return
        }
        finishOnce(.failure(.error(code: "sysext_activation_failed", message: error.localizedDescription)))
    }

    private func finishOnce(_ result: Result<Void, HostResponse>) {
        lock.lock()
        let shouldComplete = !completed
        if shouldComplete { completed = true }
        lock.unlock()
        if shouldComplete { onComplete(result) }
    }
}

private final class DelegateRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var delegates: [String: SysextActivationDelegate] = [:]

    func insert(_ delegate: SysextActivationDelegate, for requestId: String) {
        lock.lock()
        delegates[requestId] = delegate
        lock.unlock()
    }

    func remove(for requestId: String) {
        lock.lock()
        delegates.removeValue(forKey: requestId)
        lock.unlock()
    }
}

private let delegateRegistry = DelegateRegistry()

private func parseRequest(_ rawJson: String) -> Result<HostCommand, HostResponse> {
    let line = rawJson.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !line.isEmpty else {
        return .failure(.error(code: "invalid_request", message: "empty request"))
    }
    guard let lineData = line.data(using: .utf8), lineData.count <= kMaxRequestBytes else {
        return .failure(.error(code: "invalid_request", message: "request exceeded 64 KiB limit"))
    }
    guard let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
          let type = obj["type"] as? String
    else {
        return .failure(.error(code: "invalid_request", message: "invalid JSON request or missing type"))
    }

    let token = (obj["session_token"] as? String) ?? ""
    switch type {
    case "start":
        return .success(.start(rawJson: line, rawData: lineData, sessionToken: token))
    case "stop":
        return .success(.stop(rawData: lineData))
    case "status":
        return .success(.status(rawData: lineData))
    case "update_routes":
        return .success(.updateRoutes(rawData: lineData))
    default:
        return .failure(.error(code: "invalid_request", message: "unsupported request type: \(type)"))
    }
}

private func findZastavaManager(in managers: [NETunnelProviderManager]?) -> NETunnelProviderManager? {
    return managers?.first { manager in
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == kSysextBundleID
    }
}

private func activateSystemExtension(requestId: String, completion: @escaping (Result<Void, HostResponse>) -> Void) {
    let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: kSysextBundleID, queue: .main)
    let delegate = SysextActivationDelegate { result in
        delegateRegistry.remove(for: requestId)
        completion(result)
    }
    delegateRegistry.insert(delegate, for: requestId)
    req.delegate = delegate
    OSSystemExtensionManager.shared.submitRequest(req)
}

private func handleStart(
    requestId: String,
    rawJson: String,
    rawData: Data,
    sessionToken: String,
    timeoutSeconds: TimeInterval,
    completion: RequestCompletion
) {
    activateSystemExtension(requestId: requestId) { sysextResult in
        if case let .failure(resp) = sysextResult {
            completion.finish(resp)
            return
        }

        NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
            if let loadError {
                completion.finish(.error(code: "ne_load_failed", message: loadError.localizedDescription))
                return
            }

            let manager = findZastavaManager(in: managers) ?? NETunnelProviderManager()
            let existingProto = manager.protocolConfiguration as? NETunnelProviderProtocol
            var excludeAPNsMatches = true
            if #available(macOS 13.3, *) {
                excludeAPNsMatches = existingProto?.excludeAPNs == true
            }
            let needsSave = existingProto == nil
                || existingProto?.providerBundleIdentifier != kSysextBundleID
                || existingProto?.serverAddress != "198.19.0.2"
                || existingProto?.excludeLocalNetworks != true
                || !excludeAPNsMatches
                || manager.localizedDescription != kTunnelDescription
                || !manager.isEnabled

            let proceedWithManager: () -> Void = {
                guard let session = manager.connection as? NETunnelProviderSession else {
                    completion.finish(.error(code: "ne_session_unavailable", message: "NETunnelProviderSession unavailable"))
                    return
                }

                let status = session.status
                if status == .connected || status == .connecting || status == .reasserting {
                    do {
                        try session.sendProviderMessage(rawData) { responseData in
                            if let responseData {
                                completion.finishRawJsonLine(responseData)
                            } else {
                                let currentStatus = session.status
                                hostLogger.warning(
                                    "sendProviderMessage(start) returned nil response (status=\(currentStatus.rawValue, privacy: .public))"
                                )
                                if currentStatus == .connected {
                                    completion.finish(.started(utunInterface: "utun-ne"))
                                } else {
                                    completion.finish(.error(
                                        code: "empty_response",
                                        message: "no response from PacketTunnelProvider (status=\(currentStatus.rawValue))"
                                    ))
                                }
                            }
                        }
                    } catch {
                        let nsErr = error as NSError
                        hostLogger.error(
                            "sendProviderMessage(start) failed [domain=\(nsErr.domain, privacy: .public) code=\(nsErr.code, privacy: .public)]: \(nsErr.localizedDescription, privacy: .private)"
                        )
                        completion.finish(.error(code: "send_provider_message_failed", message: error.localizedDescription))
                    }
                    return
                }

                do {
                    try session.startVPNTunnel(options: ["request_json": rawJson as NSObject])
                } catch {
                    completion.finish(.error(code: "tunnel_start_failed", message: error.localizedDescription))
                    return
                }

                let waitBudget = min(kTunnelStartWaitSeconds, max(timeoutSeconds, 0.5))
                let startTime = Date()
                waitForTunnelConnected(
                    session: session,
                    sessionToken: sessionToken,
                    startTime: startTime,
                    deadline: startTime.addingTimeInterval(waitBudget),
                    sawConnecting: false,
                    completion: completion
                )
            }

            if !needsSave {
                hostLogger.info("NE preferences already match target config; skipping saveToPreferences")
                proceedWithManager()
                return
            }

            let proto = existingProto ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = kSysextBundleID
            proto.serverAddress = "198.19.0.2"
            proto.excludeLocalNetworks = true
            if #available(macOS 13.3, *) {
                proto.excludeAPNs = true
            }
            manager.protocolConfiguration = proto
            manager.localizedDescription = kTunnelDescription
            manager.isEnabled = true

            hostLogger.info("NE preferences differ from target config; calling saveToPreferences")
            manager.saveToPreferences { saveError in
                if let saveError {
                    let nsErr = saveError as NSError
                    if nsErr.domain == NEVPNErrorDomain,
                       nsErr.code == NEVPNError.configurationDisabled.rawValue || nsErr.code == NEVPNError.configurationReadWriteFailed.rawValue
                    {
                        completion.finish(.approvalRequired(
                            message: "VPN configuration permission required: \(saveError.localizedDescription)"
                        ))
                        return
                    }
                    completion.finish(.error(code: "ne_save_failed", message: saveError.localizedDescription))
                    return
                }

                manager.loadFromPreferences { reloadError in
                    if let reloadError {
                        completion.finish(.error(code: "ne_reload_failed", message: reloadError.localizedDescription))
                        return
                    }
                    proceedWithManager()
                }
            }
        }
    }
}

private func waitForTunnelConnected(
    session: NETunnelProviderSession,
    sessionToken: String,
    startTime: Date = Date(),
    deadline: Date,
    sawConnecting: Bool = false,
    completion: RequestCompletion
) {
    let status = session.status
    if status == .connected {
        if let reqData = try? JSONSerialization.data(withJSONObject: ["type": "status", "session_token": sessionToken]) {
            do {
                try session.sendProviderMessage(reqData) { responseData in
                    if let responseData,
                       let obj = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any],
                       let utun = obj["utun_interface"] as? String,
                       !utun.isEmpty
                    {
                        completion.finish(.started(utunInterface: utun))
                    } else {
                        let currentStatus = session.status
                        if let responseData {
                            hostLogger.warning(
                                "sendProviderMessage(status after connect) missing utun_interface (status=\(currentStatus.rawValue, privacy: .public) bytes=\(responseData.count, privacy: .public))"
                            )
                        } else {
                            hostLogger.warning(
                                "sendProviderMessage(status after connect) returned nil response (status=\(currentStatus.rawValue, privacy: .public))"
                            )
                        }
                        if currentStatus == .connected {
                            completion.finish(.started(utunInterface: "utun-ne"))
                        } else {
                            completion.finish(.error(
                                code: "tunnel_start_failed",
                                message: "PacketTunnelProvider IPC returned empty/invalid status (status=\(currentStatus.rawValue))"
                            ))
                        }
                    }
                }
                return
            } catch {
                let nsErr = error as NSError
                hostLogger.warning(
                    "sendProviderMessage(status after connect) failed [domain=\(nsErr.domain, privacy: .public) code=\(nsErr.code, privacy: .public)]: \(nsErr.localizedDescription, privacy: .private)"
                )
            }
        } else {
            hostLogger.warning("failed to serialize status request JSON after tunnel connect")
        }
        let currentStatus = session.status
        if currentStatus == .connected {
            completion.finish(.started(utunInterface: "utun-ne"))
        } else {
            completion.finish(.error(
                code: "send_provider_message_failed",
                message: "PacketTunnelProvider IPC failed after connect (status=\(currentStatus.rawValue))"
            ))
        }
        return
    }

    let now = Date()
    let updatedSawConnecting = sawConnecting || status == .connecting || status == .reasserting
    let graceElapsed = now.timeIntervalSince(startTime) >= kTunnelStartGraceSeconds
    let fatalDisconnect = status == .disconnected && (updatedSawConnecting || graceElapsed)
    if fatalDisconnect || status == .invalid || now >= deadline {
        let baseMessage = "Packet tunnel failed to reach connected state (status=\(status.rawValue))"
        if #available(macOS 13.0, *) {
            session.fetchLastDisconnectError { err in
                if let err {
                    let nsErr = err as NSError
                    completion.finish(.error(
                        code: "tunnel_start_failed",
                        message: "\(baseMessage): \(nsErr.localizedDescription) [domain=\(nsErr.domain) code=\(nsErr.code)]"
                    ))
                } else {
                    completion.finish(.error(code: "tunnel_start_failed", message: baseMessage))
                }
            }
            return
        }
        completion.finish(.error(code: "tunnel_start_failed", message: baseMessage))
        return
    }

    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
        waitForTunnelConnected(
            session: session,
            sessionToken: sessionToken,
            startTime: startTime,
            deadline: deadline,
            sawConnecting: updatedSawConnecting,
            completion: completion
        )
    }
}

private func handleStop(rawData: Data, completion: RequestCompletion) {
    NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
        if let loadError {
            completion.finish(.error(code: "ne_load_failed", message: loadError.localizedDescription))
            return
        }
        guard let manager = findZastavaManager(in: managers) else {
            completion.finish(.stopped)
            return
        }
        guard let session = manager.connection as? NETunnelProviderSession else {
            manager.connection.stopVPNTunnel()
            completion.finish(.stopped)
            return
        }

        if session.status == .connected || session.status == .connecting || session.status == .reasserting {
            final class StopOnceGuard: @unchecked Sendable {
                private let lock = NSLock()
                private var fired = false
                func claim() -> Bool {
                    lock.lock()
                    defer { lock.unlock() }
                    guard !fired else { return false }
                    fired = true
                    return true
                }
            }
            let stopGuard = StopOnceGuard()
            let finishStop: @Sendable () -> Void = {
                if stopGuard.claim() {
                    session.stopVPNTunnel()
                    completion.finish(.stopped)
                }
            }
            do {
                try session.sendProviderMessage(rawData) { responseData in
                    if responseData == nil {
                        hostLogger.warning(
                            "sendProviderMessage(stop) returned nil response (status=\(session.status.rawValue, privacy: .public))"
                        )
                    }
                    finishStop()
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    finishStop()
                }
            } catch {
                let nsErr = error as NSError
                hostLogger.warning(
                    "sendProviderMessage(stop) failed [domain=\(nsErr.domain, privacy: .public) code=\(nsErr.code, privacy: .public)]: \(nsErr.localizedDescription, privacy: .private)"
                )
                finishStop()
            }
            return
        }

        session.stopVPNTunnel()
        completion.finish(.stopped)
    }
}

private func handleStatus(rawData: Data, completion: RequestCompletion) {
    NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
        if let loadError {
            completion.finish(.error(code: "ne_load_failed", message: loadError.localizedDescription))
            return
        }
        guard let manager = findZastavaManager(in: managers),
              let session = manager.connection as? NETunnelProviderSession
        else {
            completion.finish(.status(running: false, utunInterface: nil, approvalRequired: false))
            return
        }

        guard session.status == .connected else {
            completion.finish(.status(running: false, utunInterface: nil, approvalRequired: false))
            return
        }

        do {
            try session.sendProviderMessage(rawData) { responseData in
                if let responseData {
                    completion.finishRawJsonLine(responseData)
                } else {
                    let currentStatus = session.status
                    hostLogger.warning(
                        "sendProviderMessage(status) returned nil response (status=\(currentStatus.rawValue, privacy: .public))"
                    )
                    if currentStatus == .connected {
                        completion.finish(.status(running: true, utunInterface: "utun-ne", approvalRequired: false))
                    } else {
                        completion.finish(.status(running: false, utunInterface: nil, approvalRequired: false))
                    }
                }
            }
        } catch {
            let nsErr = error as NSError
            let currentStatus = session.status
            hostLogger.warning(
                "sendProviderMessage(status) failed (status=\(currentStatus.rawValue, privacy: .public)) [domain=\(nsErr.domain, privacy: .public) code=\(nsErr.code, privacy: .public)]: \(nsErr.localizedDescription, privacy: .private)"
            )
            if currentStatus == .connected {
                completion.finish(.status(running: true, utunInterface: "utun-ne", approvalRequired: false))
            } else {
                completion.finish(.status(running: false, utunInterface: nil, approvalRequired: false))
            }
        }
    }
}

private func handleUpdateRoutes(rawData: Data, completion: RequestCompletion) {
    NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
        if let loadError {
            completion.finish(.error(code: "ne_load_failed", message: loadError.localizedDescription))
            return
        }
        guard let manager = findZastavaManager(in: managers),
              let session = manager.connection as? NETunnelProviderSession,
              session.status == .connected
        else {
            completion.finish(.error(code: "not_running", message: "packet tunnel is not connected"))
            return
        }
        do {
            try session.sendProviderMessage(rawData) { responseData in
                if let responseData {
                    completion.finishRawJsonLine(responseData)
                } else {
                    hostLogger.warning(
                        "sendProviderMessage(update_routes) returned nil response (status=\(session.status.rawValue, privacy: .public))"
                    )
                    completion.finish(.error(code: "empty_response", message: "no response from PacketTunnelProvider"))
                }
            }
        } catch {
            let nsErr = error as NSError
            hostLogger.error(
                "sendProviderMessage(update_routes) failed [domain=\(nsErr.domain, privacy: .public) code=\(nsErr.code, privacy: .public)]: \(nsErr.localizedDescription, privacy: .private)"
            )
            completion.finish(.error(code: "send_provider_message_failed", message: error.localizedDescription))
        }
    }
}

@_cdecl("zastava_ne_request_json")
public func zastava_ne_request_json(
    _ requestJson: UnsafePointer<CChar>?,
    _ timeoutMs: UInt32
) -> UnsafeMutablePointer<CChar>? {
    if Thread.isMainThread {
        return strdup(HostResponse.error(code: "main_thread_blocked", message: "zastava_ne_request_json must not be called on the main thread").jsonLine())
    }
    guard let requestJson else {
        return strdup(HostResponse.error(code: "invalid_request", message: "null request_json pointer").jsonLine())
    }

    let rawJson = String(cString: requestJson)
    let parsedCommand: HostCommand
    switch parseRequest(rawJson) {
    case let .success(cmd): parsedCommand = cmd
    case let .failure(errResp): return strdup(errResp.jsonLine())
    }

    let timeoutSeconds = timeoutMs == 0 ? kDefaultHostTimeoutSeconds : TimeInterval(timeoutMs) / 1000.0
    let requestId = UUID().uuidString
    let completion = RequestCompletion()
    defer { delegateRegistry.remove(for: requestId) }

    DispatchQueue.main.async {
        switch parsedCommand {
        case let .start(json, rawData, sessionToken):
            handleStart(requestId: requestId, rawJson: json, rawData: rawData, sessionToken: sessionToken, timeoutSeconds: timeoutSeconds, completion: completion)
        case let .stop(rawData):
            handleStop(rawData: rawData, completion: completion)
        case let .status(rawData):
            handleStatus(rawData: rawData, completion: completion)
        case let .updateRoutes(rawData):
            handleUpdateRoutes(rawData: rawData, completion: completion)
        }
    }

    return strdup(completion.wait(timeoutSeconds: timeoutSeconds))
}

@_cdecl("zastava_ne_free_string")
public func zastava_ne_free_string(_ ptr: UnsafeMutablePointer<CChar>?) {
    if let ptr { Darwin.free(ptr) }
}
