package io.github.bizarc.openkeri

import com.sun.jna.Native
import com.sun.jna.Pointer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** An operation was refused. The message says why. */
public class OpenKeriException(message: String) : RuntimeException(message)

/** The functions of openkeri.h. */
@Suppress("ktlint:standard:function-naming", "FunctionName")
internal interface Library : com.sun.jna.Library {
    fun openkeri_call(operation: ByteArray, arguments: ByteArray): Pointer

    fun openkeri_free(answer: Pointer)

    fun openkeri_version(): Pointer
}

private val library: Library by lazy { Native.load("openkeri_c", Library::class.java) }

/**
 * The one function of the library. The operations and their arguments are listed at
 * https://docs.rs/openkeri/latest/openkeri/api/.
 */
public object OpenKeri {
    /** The version of the native library in this package. */
    @JvmStatic
    public val libraryVersion: String get() = library.openkeri_version().getString(0, "UTF-8")

    /**
     * Runs one operation and gives what it answers, without `ok`.
     *
     * The order of the fields is kept, since a digest is taken over it.
     *
     * @throws OpenKeriException where the operation is refused
     */
    @JvmStatic
    @JvmOverloads
    public fun call(operation: String, arguments: JsonObject = JsonObject(emptyMap())): JsonObject {
        val answer = Json.parseToJsonElement(callJson(operation, arguments.toString())).jsonObject
        if (answer["ok"] != JsonPrimitive(true)) {
            throw OpenKeriException(answer["error"]?.jsonPrimitive?.content ?: "an answer with no reason")
        }
        return JsonObject(answer.filterKeys { it != "ok" })
    }

    /** Runs one operation with the arguments that [arguments] puts: `call("key") { put("seed", seed) }`. */
    public inline fun call(operation: String, arguments: JsonObjectBuilder.() -> Unit): JsonObject =
        call(operation, buildJsonObject(arguments))

    /** Runs one operation on JSON text and gives its answer as it came, refusals too. */
    @JvmStatic
    public fun callJson(operation: String, arguments: String): String {
        val name = ended(operation)
        val given = ended(arguments)
        try {
            val answer = library.openkeri_call(name, given)
            try {
                return answer.getString(0, "UTF-8")
            } finally {
                library.openkeri_free(answer)
            }
        } finally {
            given.fill(0)
        }
    }

    /** The text as C takes it: UTF-8 that ends with a NUL, and has no other. */
    private fun ended(text: String): ByteArray {
        require('\u0000' !in text) { "a NUL ends text in C: JSON writes one as \\u0000" }
        val bytes = text.toByteArray()
        return bytes.copyOf(bytes.size + 1).also { bytes.fill(0) }
    }
}
