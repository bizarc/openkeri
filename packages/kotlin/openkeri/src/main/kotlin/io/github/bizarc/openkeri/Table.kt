package io.github.bizarc.openkeri

import java.util.concurrent.CompletableFuture
import java.util.concurrent.RejectedExecutionException
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonPrimitive

/**
 * A table of relationships of the Trust Spanning Protocol, from `tsp.table.open` to
 * `tsp.table.close`.
 *
 * The library ties a table to the thread that opened it, as it does a party, so a Table has a
 * thread of its own, and any thread can use it. Its calls run one at a time. `records` is what
 * `export` gave of an earlier table, which this one goes on from.
 *
 * Close each table: its thread goes on until it is closed.
 */
public class Table
    @JvmOverloads
    constructor(records: JsonObject? = null) : AutoCloseable {
        private val worker = Worker()

        /** The number the library knows this table by. */
        public val number: Int

        private var closed = false

        init {
            worker.hold()
            try {
                val given = buildJsonObject { records?.let { put("records", it) } }
                val opened = worker.add { OpenKeri.call("tsp.table.open", given) }.answer()
                number = opened.getValue("table").jsonPrimitive.int
            } catch (e: Throwable) {
                worker.release()
                throw e
            }
        }

        /**
         * Runs `tsp.table.<operation>` on this table, and blocks until it is done.
         *
         * @throws OpenKeriException where the operation is refused
         */
        @JvmOverloads
        public fun call(operation: String, arguments: JsonObject = JsonObject(emptyMap())): JsonObject =
            callAsync(operation, arguments).answer()

        /** Runs `tsp.table.<operation>` with the arguments that [arguments] puts. */
        public inline fun call(operation: String, arguments: JsonObjectBuilder.() -> Unit): JsonObject =
            call(operation, buildJsonObject(arguments))

        /** Runs `tsp.table.<operation>` on this table, and gives its answer when it is done. */
        @JvmOverloads
        public fun callAsync(
            operation: String,
            arguments: JsonObject = JsonObject(emptyMap()),
        ): CompletableFuture<JsonObject> {
            val given = JsonObject(arguments + ("table" to JsonPrimitive(number)))
            return try {
                worker.add { OpenKeri.call("tsp.table.$operation", given) }
            } catch (_: RejectedExecutionException) {
                // The table is closed, and its thread with it.
                CompletableFuture<JsonObject>().apply {
                    completeExceptionally(OpenKeriException("no table $number is open"))
                }
            }
        }

        /** Forgets the table and what it holds. A table that is closed already stays so. */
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
