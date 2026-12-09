import Foundation

let args = CommandLine.arguments
_ = switchNetwork(useTestnet: true)
let result: [String]
switch args[1] {
case "support": result = ["false", try grantDelegationSupport(userPublicKey: args[2])]
case "parse": result = parseAuthUrl(url: args[2])
case "approve-all": result = auth(url: args[2], secretKey: args[3])
case "approve": result = authWithCapabilities(url: args[2], secretKey: args[3], approvedCapabilities: args[4])
case "list": result = listGrants(sessionSecret: args[2])
case "revoke": result = revokeGrant(sessionSecret: args[2], grantId: args[3])
case "revalidate": result = revalidateSession(sessionSecret: args[2])
default: fatalError("Unknown grant test operation")
}
print(result.joined(separator: "\n"))
