import kotlinx.coroutines.*
import uniffi.pubkycore.*

// The test relay answers GET /open with the number of long polls still open.
suspend fun openPolls(relay: String, expected: Int) {
    val probe = java.net.URI(relay).resolve("/open").toURL()
    var seen = ""
    repeat(250) {
        seen = probe.readText().trim()
        if (seen == expected.toString()) return
        delay(20)
    }
    error("expected $expected open relay polls, saw $seen")
}

fun main(args: Array<String>) = runBlocking {
    val relay = args.single()
    val config = GrantAuthFlowConfig("/pub/example/:rw", "example.app", null, null,
        relay, null, null, null, null, null, null, null)
    beginAuthFlow(config).use { first ->
        beginAuthFlow(config).use { second ->
            openPolls(relay, 2)
            val saved = second.save()
            val wait = async { first.waitForApproval() }
            while (runCatching { first.save() }.isSuccess) yield()
            wait.cancelAndJoin()
            check(wait.isCancelled)
            // Cancelling the coroutine dropped the native wait and its relay poll.
            openPolls(relay, 1)
            check(second.save().authorizationUrl == saved.authorizationUrl)
            second.cancel()
            openPolls(relay, 0)
            resumeAuthFlow(saved).use { restored ->
                restored.cancel()
                try {
                    restored.pollApproval()
                    error("cancelled poll succeeded")
                } catch (_: PubkyCoreException.Cancelled) {}
            }
        }
    }
    println("Kotlin independent flow and coroutine cancellation passed")
}
