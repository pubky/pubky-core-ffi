import uniffi.pubkycore.*

fun main(args: Array<String>) {
    switchNetwork(true)
    val result = when (args[0]) {
        "support" -> listOf("false", grantDelegationSupport(args[1]))
        "parse" -> parseAuthUrl(args[1])
        "approve-all" -> auth(args[1], args[2])
        "approve" -> authWithCapabilities(args[1], args[2], args[3])
        "list" -> try { listOf("false", listGrants(args[1])) } catch (e: PubkyCoreException) { listOf("true", e.toString()) }
        "revoke" -> revokeGrant(args[1], args[2])
        "revalidate" -> revalidateSession(args[1])
        else -> error("Unknown grant test operation")
    }
    println(result.joinToString("\n"))
}
