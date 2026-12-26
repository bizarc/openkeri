package io.github.bizarc.openkeri

import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive

/**
 * A party that keeps state: a controller, a witness, a watcher or a registrar.
 *
 * The library ties a party to the thread that opened it, so a Party has a thread of its own, and
 * any thread can use it. Its calls run one at a time. `beside` puts it on another party's thread,
 * which `party.poll` asks of the watchers it compares.
 *
 * Close each party: its thread goes on until every party on it is closed.
 */
public class Party
    @JvmOverloads
    constructor(arguments: JsonObject = JsonObject(emptyMap()), beside: Party? = null) : AutoCloseable {
        private val worker: Worker = beside?.worker ?: Worker()

        /** The number the library knows this party by, for an argument that names a party. */
        public val number: Int

        /** The party's identifier, where it has one. */
        public val pre: String?

        private var closed = false

        init {
            worker.hold()
            try {
                val opened = worker.add { OpenKeri.call("party.open", arguments) }.answer()
                number = opened.getValue("party").jsonPrimitive.int
                pre = opened["pre"]?.jsonPrimitive?.contentOrNull
            } catch (e: Throwable) {
                worker.release()
                throw e
            }
        }

        /**
         * Runs `party.<operation>` on this party, and blocks until it is done.
         *
         * @throws OpenKeriException where the operation is refused
         */
        @JvmOverloads
        public fun call(operation: String, arguments: JsonObject = JsonObject(emptyMap())): JsonObject =
            callAsync(operation, arguments).answer()

        /** Runs `party.<operation>` with the arguments that [arguments] puts. */
        public inline fun call(operation: String, arguments: JsonObjectBuilder.() -> Unit): JsonObject =
            call(operation, buildJsonObject(arguments))

        /** Runs `party.<operation>` on this party, and gives its answer when it is done. */
        @JvmOverloads
        public fun callAsync(
            operation: String,
            arguments: JsonObject = JsonObject(emptyMap()),
        ): CompletableFuture<JsonObject> {
            val given = JsonObject(arguments + ("party" to JsonPrimitive(number)))
            return try {
                worker.add { OpenKeri.call("party.$operation", given) }
            } catch (_: RejectedExecutionException) {
                // Every party on the thread is closed, and so this one.
                CompletableFuture<JsonObject>().apply {
                    completeExceptionally(OpenKeriException("no party $number is open"))
                }
            }
        }

        /** Forgets the party and what it holds. A party that is closed already stays so. */
        override fun close() {
            synchronized(this) {
                if (closed) return
                closed = true
            }
            try {
                call("close")
            } finally {
                worker.release()
            }
        }
    }

internal fun CompletableFuture<JsonObject>.answer(): JsonObject =
    try {
        join()
    } catch (e: CompletionException) {
        throw e.cause ?: e
    }

/** One thread for the parties, or the table, that hold it. It ends once none does. */
internal class Worker {
    private val thread: ExecutorService =
        Executors.newSingleThreadExecutor { work ->
            Thread(null, work, "openkeri-party", 8L shl 20).apply { isDaemon = true }
        }
    private var held = 0

    @Synchronized
    fun hold() {
        if (thread.isShutdown) throw OpenKeriException("the party beside is closed")
        held += 1
    }

    @Synchronized
    fun release() {
        held -= 1
        if (held == 0) thread.shutdown()
    }

    fun add(work: () -> JsonObject): CompletableFuture<JsonObject> = CompletableFuture.supplyAsync({ work() }, thread)
}
