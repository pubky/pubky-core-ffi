import uniffi.pubkycore.*
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private fun signal(line: String) {
    println(line)
    System.out.flush()
    check(readln() == "ok")
}

private fun callbacks() {
    val handles = FfiConverterTypeEventListener.handleMap
    val before = handles.size
    repeat(500) {
        setEventListener(object : EventListener {
            override fun onEventOccurred(eventData: String) {}
        })
        check(handles.size == before + 1)
        removeEventListener()
        check(handles.size == before)
    }
}

private fun start(relay: String) = startGrantAuthFlowWithConfig(
    GrantAuthFlowConfig("/pub/mobile/:rw", "consumer.test", null, null, relay, null,
        null, null, null, null, null, null)
)

private fun prepare(relay: String) {
    val a = start(relay)
    val state = saveGrantAuthFlow()
    cancelGrantAuthFlow()
    check(runCatching { saveGrantAuthFlow() }.exceptionOrNull() is PubkyCoreException.State)
    check(a.authorizationUrl == state.authorizationUrl)
    val encoder = Base64.getEncoder()
    val key = encoder.encodeToString(state.clientKeySecret)
    val approval = state.approvalKeySecret?.let(encoder::encodeToString) ?: "-"
    println("${state.authorizationUrl} $key $approval")
}

private fun auth(record: String) {
    val (original, key, approval) = record.split(" ")
    val decoder = Base64.getDecoder()
    val state = GrantAuthFlowStateRecord(original, decoder.decode(key),
        if (approval == "-") null else decoder.decode(approval))
    val url = restoreGrantAuthFlow(state)
    check(url == original)
    signal("approve $url")
    val response = awaitGrantAuthFlow()
    // The exported fixture is an ASCII string without JSON escapes.
    val saved = Regex(""""grant_secret"\s*:\s*"([^"]+)"""").find(response)!!.groupValues[1]
    signal("saved $saved")
}

private fun restore(saved: String) {
    val path = "/pub/mobile/restart"
    val bytes = byteArrayOf(1, 2, -1)
    sessionPutBytes(path, bytes, saved)
    check(sessionGetBytes(path, saved).contentEquals(bytes))
    check(signOut(saved).first() == "false")
}

private fun cancel(relay: String) {
    val a = start(relay)
    val pool = Executors.newSingleThreadExecutor()
    try {
        val wait = pool.submit<Boolean> {
            try { awaitGrantAuthFlow(); true } catch (_: PubkyCoreException) { false }
        }
        val start = System.nanoTime()
        while (true) {
            try { saveGrantAuthFlow() } catch (_: PubkyCoreException.State) { break }
            check(System.nanoTime() - start < 5_000_000_000)
            Thread.sleep(10)
        }
        cancelGrantAuthFlow()
        signal("approve ${a.authorizationUrl}")
        if (wait.get(10, TimeUnit.SECONDS)) {
            System.err.println("cancelled wait accepted a late approval")
            kotlin.system.exitProcess(2)
        }
    } finally { pool.shutdownNow() }
}

private fun storage(saved: String) {
    val path = "/pub/mobile/serial"
    val bytes = byteArrayOf(0, -1, 7)
    sessionPutBytes(path, bytes, saved)
    check(sessionGetBytes(path, saved).contentEquals(bytes))
    sessionDelete(path, saved)
    signal("serial")
    val pool = Executors.newFixedThreadPool(4)
    val ready = CountDownLatch(4)
    try {
        val writes = (0..3).map { i ->
            pool.submit {
                ready.countDown()
                check(ready.await(5, TimeUnit.SECONDS))
                sessionPutBytes("/pub/mobile/p$i", byteArrayOf(i.toByte()), saved)
            }
        }
        writes.forEach { it.get() }
        signal("parallel")
        for (i in 0..3) {
            check(sessionGetBytes("/pub/mobile/p$i", saved).contentEquals(byteArrayOf(i.toByte())))
        }
    } finally { pool.shutdownNow() }
}

private fun errors(saved: String) {
    val path = "/pub/mobile/missing"
    val file = runCatching { sessionGetBytes(path, saved) }.exceptionOrNull()
    check(file is PubkyCoreException.Server && file.status.toInt() == 404 && file.retryAfterSecs == null)
    check(signOut(saved).first() == "false")
    val auth = runCatching { sessionExists(path, saved) }.exceptionOrNull()
    check(auth is PubkyCoreException.Server && auth.status.toInt() == 401)
}

private fun transfer(size: Int, saved: String) {
    val path = "/pub/mobile/file"
    signal("baseline")
    val bytes = ByteArray(size * 1024 * 1024) { 0xa5.toByte() }
    sessionPutBytes(path, bytes, saved)
    signal("uploaded")
    check(sessionGetBytes(path, saved).contentEquals(bytes))
    signal("downloaded")
    sessionDelete(path, saved)
}

fun main(args: Array<String>) {
    val relay = readln()
    val saved = readln()
    try {
        configureClient(PubkyClientConfig(true, "127.0.0.1", 30000uL, null, null, null, null))
        when (val mode = args.single()) {
            "prepare" -> prepare(relay)
            "auth" -> auth(saved)
            "restore" -> restore(saved)
            "cancel" -> cancel(relay)
            "storage" -> storage(saved)
            "errors" -> errors(saved)
            "callbacks" -> callbacks()
            else -> transfer(mode.toInt(), saved)
        }
        println("done")
    } catch (e: Throwable) {
        // Keep session data, links and underlying request details out of logs.
        System.err.println("Kotlin check failed: ${e.javaClass.simpleName} at ${e.stackTrace.firstOrNull()}")
        kotlin.system.exitProcess(1)
    }
}
