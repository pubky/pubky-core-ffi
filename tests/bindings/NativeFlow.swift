import Foundation

// The test relay answers GET /open with the number of long polls still open.
func openPolls(_ relay: String, _ expected: Int) async throws {
    let probe = URL(string: "/open", relativeTo: URL(string: relay)!)!.absoluteURL
    var seen = ""
    for _ in 0..<250 {
        let (data, _) = try await URLSession.shared.data(from: probe)
        seen = String(decoding: data, as: UTF8.self)
        if seen == String(expected) { return }
        try await Task.sleep(nanoseconds: 20_000_000)
    }
    fatalError("expected \(expected) open relay polls, saw \(seen)")
}

@main
struct NativeFlowCheck {
    static func main() async throws {
        let relay = CommandLine.arguments[1]
        let config = GrantAuthFlowConfig(
            capabilities: "/pub/example/:rw", clientId: "example.app",
            homeserver: nil, signupToken: nil, relay: relay,
            clientSecret: nil, clientKeySecret: nil, approvalFormat: nil,
            xSource: nil, xSuccess: nil, xError: nil, xCancel: nil)
        let first = try beginAuthFlow(config: config)
        let second = try beginAuthFlow(config: config)
        try await openPolls(relay, 2)
        let state = try second.save()
        let wait = Task { try await first.waitForApproval() }
        while (try? first.save()) != nil { await Task.yield() }
        wait.cancel()
        do {
            _ = try await wait.value
            fatalError("cancelled wait succeeded")
        } catch is CancellationError {}
        // Cancelling the task dropped the native wait and its relay poll.
        try await openPolls(relay, 1)
        let after = try second.save()
        precondition(after.authorizationUrl == state.authorizationUrl)
        second.cancel()
        try await openPolls(relay, 0)
        let restored = try resumeAuthFlow(state: state)
        restored.cancel()
        do {
            _ = try await restored.pollApproval()
            fatalError("cancelled poll succeeded")
        } catch PubkyCoreError.Cancelled {}
        print("Swift independent flow and task cancellation passed")
    }
}
