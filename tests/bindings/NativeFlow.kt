import kotlinx.coroutines.*
import uniffi.pubkycore.*

fun main(args: Array<String>) = runBlocking {
    val config = GrantAuthFlowConfig("/pub/example/:rw", "example.app", null, null,
        args.single(), null, null, null, null, null, null, null)
    beginAuthFlow(config).use { first ->
        beginAuthFlow(config).use { second ->
            val saved = second.save()
            val wait = async(start = CoroutineStart.UNDISPATCHED) { first.waitForApproval() }
            wait.cancelAndJoin()
            check(wait.isCancelled)
            check(second.save().authorizationUrl == saved.authorizationUrl)
            second.cancel()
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
