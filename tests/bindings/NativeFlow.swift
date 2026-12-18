import Foundation

@main
struct NativeFlowCheck {
    static func main() async throws {
        let config = GrantAuthFlowConfig(
            capabilities: "/pub/example/:rw", clientId: "example.app",
            homeserver: nil, signupToken: nil, relay: CommandLine.arguments[1],
            clientSecret: nil, clientKeySecret: nil, approvalFormat: nil,
            xSource: nil, xSuccess: nil, xError: nil, xCancel: nil)
        let first = try beginAuthFlow(config: config)
        let second = try beginAuthFlow(config: config)
        let state = try second.save()
        let wait = Task { try await first.waitForApproval() }
        while (try? first.save()) != nil { await Task.yield() }
        wait.cancel()
        do {
            _ = try await wait.value
            fatalError("cancelled wait succeeded")
        } catch is CancellationError {}
        let after = try second.save()
        precondition(after.authorizationUrl == state.authorizationUrl)
        second.cancel()
        let restored = try resumeAuthFlow(state: state)
        restored.cancel()
        do {
            _ = try await restored.pollApproval()
            fatalError("cancelled poll succeeded")
        } catch PubkyCoreError.Cancelled {}
        print("Swift independent flow and task cancellation passed")
    }
}
