// SPDX-License-Identifier: MIT
import Darwin
import Foundation
import NetworkExtension
import SystemExtensions

private let kSysextBundleID = "io.zastava.desktop.packet-tunnel"
private let kTunnelDescription = "Zastava"
private let kMaxStdinBytes = 64 * 1024
private let kHostTimeoutSeconds: TimeInterval = 15.0
private let kTunnelStartWaitSeconds: TimeInterval = 8.0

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
}

private final class ResponseEmitter {
    private var finished = false

    func emit(_ response: HostResponse) -> Never {
        if !finished {
            finished = true
            print(response.jsonLine())
            fflush(stdout)
        }
        exit(0)
    }

    func emitRawJsonLine(_ data: Data) -> Never {
        if !finished {
            finished = true
            if let text = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !text.isEmpty,
               (try? JSONSerialization.jsonObject(with: Data(text.utf8))) != nil
            {
                print(text)
            } else {
                print(HostResponse.error(code: "invalid_response", message: "invalid response from PacketTunnelProvider").jsonLine())
            }
            fflush(stdout)
        }
        exit(0)
    }
}

private let emitter = ResponseEmitter()
private var activeDelegate: SysextActivationDelegate?

private final class SysextActivationDelegate: NSObject, OSSystemExtensionRequestDelegate {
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
        case .completed:
            finishOnce(.success(()))
        case .willCompleteAfterReboot:
            finishOnce(.failure(.approvalRequired(
                message: "System Extension activation will complete after macOS reboot"
            )))
        @unknown default:
            finishOnce(.failure(.approvalRequired(
                message: "System Extension requires user approval"
            )))
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let nsErr = error as NSError
        if nsErr.domain == OSSystemExtensionErrorDomain,
           let code = OSSystemExtensionError.Code(rawValue: nsErr.code),
           code == .authorizationRequired
        {
            finishOnce(.failure(.approvalRequired(
                message: "System Extension authorization required: \(error.localizedDescription)"
            )))
            return
        }
        finishOnce(.failure(.error(
            code: "sysext_activation_failed",
            message: error.localizedDescription
        )))
    }

    private func finishOnce(_ result: Result<Void, HostResponse>) {
        guard !completed else { return }
        completed = true
        onComplete(result)
    }
}

private func readSingleLineRequest() -> Result<HostCommand, HostResponse> {
    var buffer = Data()
    while buffer.count <= kMaxStdinBytes {
        let chunk = FileHandle.standardInput.availableData
        if chunk.isEmpty { break }
        if let nlIndex = chunk.firstIndex(of: 0x0A) {
            buffer.append(chunk[..<nlIndex])
            break
        }
        buffer.append(chunk)
    }

    guard buffer.count <= kMaxStdinBytes else {
        return .failure(.error(code: "invalid_request", message: "request exceeded 64 KiB limit"))
    }
    guard let line = String(data: buffer, encoding: .utf8)?
        .trimmingCharacters(in: .whitespacesAndNewlines),
          !line.isEmpty,
          let lineData = line.data(using: .utf8)
    else {
        return .failure(.error(code: "invalid_request", message: "empty stdin request"))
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
    default:
        return .failure(.error(code: "invalid_request", message: "unsupported request type: \(type)"))
    }
}

private func findZastavaManager(in managers: [NETunnelProviderManager]?) -> NETunnelProviderManager? {
    return managers?.first { manager in
        (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == kSysextBundleID
    }
}

private func activateSystemExtension(completion: @escaping (Result<Void, HostResponse>) -> Void) {
    let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: kSysextBundleID, queue: .main)
    let delegate = SysextActivationDelegate { result in
        activeDelegate = nil
        completion(result)
    }
    activeDelegate = delegate
    req.delegate = delegate
    OSSystemExtensionManager.shared.submitRequest(req)
}

private func handleStart(rawJson: String, rawData: Data, sessionToken: String) {
    activateSystemExtension { sysextResult in
        if case let .failure(resp) = sysextResult {
            emitter.emit(resp)
        }

        NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
            if let loadError {
                emitter.emit(.error(code: "ne_load_failed", message: loadError.localizedDescription))
            }

            let manager = findZastavaManager(in: managers) ?? NETunnelProviderManager()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = kSysextBundleID
            proto.serverAddress = "127.0.0.1"
            manager.protocolConfiguration = proto
            manager.localizedDescription = kTunnelDescription
            manager.isEnabled = true

            manager.saveToPreferences { saveError in
                if let saveError {
                    let nsErr = saveError as NSError
                    if nsErr.domain == NEVPNErrorDomain,
                       nsErr.code == NEVPNError.configurationDisabled.rawValue || nsErr.code == NEVPNError.configurationReadWriteFailed.rawValue
                    {
                        emitter.emit(.approvalRequired(
                            message: "VPN configuration permission required: \(saveError.localizedDescription)"
                        ))
                    }
                    emitter.emit(.error(code: "ne_save_failed", message: saveError.localizedDescription))
                }

                manager.loadFromPreferences { reloadError in
                    if let reloadError {
                        emitter.emit(.error(code: "ne_reload_failed", message: reloadError.localizedDescription))
                    }

                    guard let session = manager.connection as? NETunnelProviderSession else {
                        emitter.emit(.error(code: "ne_session_unavailable", message: "NETunnelProviderSession unavailable"))
                    }

                    let status = session.status
                    if status == .connected || status == .connecting || status == .reasserting {
                        do {
                            try session.sendProviderMessage(rawData) { responseData in
                                if let responseData {
                                    emitter.emitRawJsonLine(responseData)
                                } else {
                                    emitter.emit(.started(utunInterface: "utun-ne"))
                                }
                            }
                        } catch {
                            emitter.emit(.error(code: "send_provider_message_failed", message: error.localizedDescription))
                        }
                        return
                    }

                    do {
                        try session.startVPNTunnel(options: ["request_json": rawJson as NSObject])
                    } catch {
                        emitter.emit(.error(code: "tunnel_start_failed", message: error.localizedDescription))
                    }

                    waitForTunnelConnected(session: session, sessionToken: sessionToken, deadline: Date().addingTimeInterval(kTunnelStartWaitSeconds))
                }
            }
        }
    }
}

private func waitForTunnelConnected(session: NETunnelProviderSession, sessionToken: String, deadline: Date) {
    let status = session.status
    if status == .connected {
        let statusPayload: [String: Any] = ["type": "status", "session_token": sessionToken]
        if let reqData = try? JSONSerialization.data(withJSONObject: statusPayload) {
            do {
                try session.sendProviderMessage(reqData) { responseData in
                    if let responseData,
                       let obj = try? JSONSerialization.jsonObject(with: responseData) as? [String: Any],
                       let utun = obj["utun_interface"] as? String,
                       !utun.isEmpty
                    {
                        emitter.emit(.started(utunInterface: utun))
                    } else {
                        emitter.emit(.started(utunInterface: "utun-ne"))
                    }
                }
                return
            } catch {
                // Fall back to default interface name if status probe fails immediately after connect.
            }
        }
        emitter.emit(.started(utunInterface: "utun-ne"))
    }

    if status == .disconnected || status == .invalid || Date() >= deadline {
        emitter.emit(.error(
            code: "tunnel_start_failed",
            message: "Packet tunnel failed to reach connected state (status=\(status.rawValue))"
        ))
    }

    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
        waitForTunnelConnected(session: session, sessionToken: sessionToken, deadline: deadline)
    }
}

private func handleStop(rawData: Data) {
    NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
        if let loadError {
            emitter.emit(.error(code: "ne_load_failed", message: loadError.localizedDescription))
        }
        guard let manager = findZastavaManager(in: managers) else {
            emitter.emit(.stopped)
        }
        guard let session = manager.connection as? NETunnelProviderSession else {
            manager.connection.stopVPNTunnel()
            emitter.emit(.stopped)
        }

        if session.status == .connected || session.status == .connecting || session.status == .reasserting {
            var didReply = false
            let finishStop = {
                if !didReply {
                    didReply = true
                    session.stopVPNTunnel()
                    emitter.emit(.stopped)
                }
            }
            do {
                try session.sendProviderMessage(rawData) { _ in
                    finishStop()
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                    finishStop()
                }
            } catch {
                finishStop()
            }
            return
        }

        session.stopVPNTunnel()
        emitter.emit(.stopped)
    }
}

private func handleStatus(rawData: Data) {
    NETunnelProviderManager.loadAllFromPreferences { managers, loadError in
        if let loadError {
            emitter.emit(.error(code: "ne_load_failed", message: loadError.localizedDescription))
        }
        guard let manager = findZastavaManager(in: managers),
              let session = manager.connection as? NETunnelProviderSession
        else {
            emitter.emit(.status(running: false, utunInterface: nil, approvalRequired: false))
        }

        guard session.status == .connected else {
            emitter.emit(.status(running: false, utunInterface: nil, approvalRequired: false))
        }

        do {
            try session.sendProviderMessage(rawData) { responseData in
                if let responseData {
                    emitter.emitRawJsonLine(responseData)
                } else {
                    emitter.emit(.status(running: true, utunInterface: "utun-ne", approvalRequired: false))
                }
            }
        } catch {
            emitter.emit(.status(running: true, utunInterface: "utun-ne", approvalRequired: false))
        }
    }
}

private let parsedCommand: HostCommand
switch readSingleLineRequest() {
case let .success(cmd):
    parsedCommand = cmd
case let .failure(errResp):
    emitter.emit(errResp)
}

DispatchQueue.main.asyncAfter(deadline: .now() + kHostTimeoutSeconds) {
    emitter.emit(.error(code: "timeout", message: "ZastavaNeHost timed out waiting for NetworkExtension"))
}

DispatchQueue.main.async {
    switch parsedCommand {
    case let .start(rawJson, rawData, sessionToken):
        handleStart(rawJson: rawJson, rawData: rawData, sessionToken: sessionToken)
    case let .stop(rawData):
        handleStop(rawData: rawData)
    case let .status(rawData):
        handleStatus(rawData: rawData)
    }
}

dispatchMain()
