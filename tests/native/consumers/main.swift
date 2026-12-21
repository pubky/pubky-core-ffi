import Foundation
import Dispatch

func signal(_ line: String) {
    print(line)
    fflush(stdout)
    precondition(readLine() == "ok")
}

final class Listener: EventListener {
    func onEventOccurred(eventData: String) {}
}

func callbacks() {
    for _ in 0..<500 {
        var listener: Listener? = Listener()
        weak var ref: Listener?
        ref = listener
        setEventListener(listener: listener!)
        listener = nil
        precondition(ref != nil)
        removeEventListener()
        precondition(ref == nil)
    }
}

func config(_ relay: String) -> GrantAuthFlowConfig {
    GrantAuthFlowConfig(capabilities: "/pub/mobile/:rw", clientId: "consumer.test",
        homeserver: nil, signupToken: nil, relay: relay, clientSecret: nil,
        clientKeySecret: nil, approvalFormat: nil, xSource: nil, xSuccess: nil,
        xError: nil, xCancel: nil)
}

func prepare(_ relay: String) throws {
    let a = try startGrantAuthFlowWithConfig(config: config(relay))
    let state = try saveGrantAuthFlow()
    cancelGrantAuthFlow()
    do {
        _ = try saveGrantAuthFlow()
        preconditionFailure("cancel retained the pending flow")
    } catch PubkyCoreError.State {}
    precondition(a.authorizationUrl == state.authorizationUrl)
    print(state.authorizationUrl, state.clientKeySecret.base64EncodedString(),
          state.approvalKeySecret?.base64EncodedString() ?? "-")
}

func auth(_ recordLine: String) throws {
    let parts = recordLine.components(separatedBy: " ")
    let state = GrantAuthFlowStateRecord(authorizationUrl: parts[0],
        clientKeySecret: Data(base64Encoded: parts[1])!,
        approvalKeySecret: parts[2] == "-" ? nil : Data(base64Encoded: parts[2])!)
    let url = try restoreGrantAuthFlow(state: state)
    precondition(url == state.authorizationUrl)
    signal("approve " + url)
    let response = try awaitGrantAuthFlow()
    let record = try JSONSerialization.jsonObject(with: Data(response.utf8)) as! [String: Any]
    let saved = record["grant_secret"] as! String
    signal("saved " + saved)
}

func restore(_ saved: String) throws {
    let path = "/pub/mobile/restart"
    let bytes = Data([1, 2, 255])
    try sessionPutBytes(pathOrAddress: path, content: bytes, sessionSecret: saved)
    let read = try sessionGetBytes(pathOrAddress: path, sessionSecret: saved)
    precondition(read == bytes)
    precondition(signOut(sessionSecret: saved).first == "false")
}

func cancel(_ relay: String) throws {
    let a = try startGrantAuthFlowWithConfig(config: config(relay))
    let result = DispatchGroup()
    result.enter()
    DispatchQueue.global().async {
        defer { result.leave() }
        do {
            _ = try awaitGrantAuthFlow()
            fputs("cancelled wait accepted a late approval\n", stderr)
            exit(2)
        } catch { }
    }
    let deadline = Date().addingTimeInterval(5)
    while true {
        do { _ = try saveGrantAuthFlow() }
        catch PubkyCoreError.State { break }
        precondition(Date() < deadline)
        Thread.sleep(forTimeInterval: 0.01)
    }
    cancelGrantAuthFlow()
    signal("approve " + a.authorizationUrl)
    precondition(result.wait(timeout: .now() + 10) == .success)
}

func storage(_ saved: String) throws {
    let path = "/pub/mobile/serial"
    let bytes = Data([0, 255, 7])
    try sessionPutBytes(pathOrAddress: path, content: bytes, sessionSecret: saved)
    let read = try sessionGetBytes(pathOrAddress: path, sessionSecret: saved)
    precondition(read == bytes)
    try sessionDelete(pathOrAddress: path, sessionSecret: saved)
    signal("serial")
    DispatchQueue.concurrentPerform(iterations: 4) { i in
        do {
            try sessionPutBytes(pathOrAddress: "/pub/mobile/p\(i)", content: Data([UInt8(i)]), sessionSecret: saved)
        } catch { fputs("parallel write refused\n", stderr); exit(3) }
    }
    signal("parallel")
    for i in 0..<4 {
        let b = try sessionGetBytes(pathOrAddress: "/pub/mobile/p\(i)", sessionSecret: saved)
        precondition(b == Data([UInt8(i)]))
    }
}

func errors(_ saved: String) throws {
    do {
        _ = try sessionGetBytes(pathOrAddress: "/pub/mobile/missing", sessionSecret: saved)
        preconditionFailure("missing file")
    } catch PubkyCoreError.Server(let status, _, let retry) {
        precondition(status == 404 && retry == nil)
    }
    precondition(signOut(sessionSecret: saved).first == "false")
    do {
        _ = try sessionExists(pathOrAddress: "/pub/mobile/missing", sessionSecret: saved)
        preconditionFailure("expected rejection")
    } catch PubkyCoreError.Server(let status, _, _) {
        precondition(status == 401)
    }
}

func transfer(_ size: Int, _ saved: String) throws {
    let path = "/pub/mobile/file"
    signal("baseline")
    let bytes = Data(repeating: 0xa5, count: size * 1024 * 1024)
    try sessionPutBytes(pathOrAddress: path, content: bytes, sessionSecret: saved)
    signal("uploaded")
    let read = try sessionGetBytes(pathOrAddress: path, sessionSecret: saved)
    precondition(read == bytes)
    signal("downloaded")
    try sessionDelete(pathOrAddress: path, sessionSecret: saved)
}

do {
    let relay = readLine()!
    let saved = readLine()!
    try configureClient(config: PubkyClientConfig(useTestnet: true, testnetHost: "127.0.0.1",
        requestTimeoutMs: 30000, readTimeoutMs: nil, poolMaxIdlePerHost: nil,
        maxErrorBodyBytes: nil, userAgentExtra: nil))
    switch CommandLine.arguments[1] {
    case "prepare": try prepare(relay)
    case "auth": try auth(saved)
    case "restore": try restore(saved)
    case "cancel": try cancel(relay)
    case "errors": try errors(saved)
    case "callbacks": callbacks()
    case "storage": try storage(saved)
    case let n: try transfer(Int(n)!, saved)
    }
    print("done")
} catch {
    // Never print native error details or grant data.
    fputs("unexpected Swift error \(type(of: error))\n", stderr)
    exit(1)
}
