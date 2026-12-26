package io.github.bizarc.openkeri

import java.util.concurrent.Callable
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

/** On the JVM, and on Android as they are. */
class OpenKeriTest {
    private val cases =
        Json.parseToJsonElement(
            checkNotNull(javaClass.classLoader?.getResource("cases.json")).readText(),
        ).jsonArray.map { it.jsonObject }

    private fun JsonObject.text(name: String) = getValue(name).jsonPrimitive.content

    private fun read(text: String) = Json.parseToJsonElement(text).jsonObject

    private fun answer(what: String) = read(cases.first { it.text("what") == what }.text("answer"))

    private val signed = answer("the signed message").text("message")
    private val pre = answer("an inception").text("pre")

    private fun watcher(beside: Party? = null): Party {
        val salt = OpenKeri.call("salt.new").text("salt")
        val key = OpenKeri.call("keep.key") { put("salt", salt); put("tier", "test") }
        val arguments = buildJsonObject { put("kind", "watcher"); put("seed", key.text("seed")) }
        return Party(arguments, beside)
    }

    @Test
    fun textAnswersAsTheLibraryDoes() {
        assertEquals(57, cases.size)
        for (one in cases) {
            val answer = OpenKeri.callJson(one.text("operation"), one.text("arguments"))
            assertEquals(one.text("answer"), answer, one.text("what"))
        }
    }

    @Test
    fun valuesAnswerAsTheLibraryDoes() {
        for (one in cases) {
            val arguments = read(one.text("arguments"))
            val expected = read(one.text("answer"))
            if (expected.getValue("ok").jsonPrimitive.boolean) {
                // As text, so that the order of the fields counts.
                val answer = OpenKeri.call(one.text("operation"), arguments).toString()
                assertEquals(JsonObject(expected - "ok").toString(), answer, one.text("what"))
            } else {
                val refused = assertFailsWith<OpenKeriException> { OpenKeri.call(one.text("operation"), arguments) }
                assertEquals(expected.text("error"), refused.message)
            }
        }
    }

    @Test
    fun aDidWebsIsResolvedFromItsTwoFiles() {
        val did = answer("a did:webs written").text("did")
        val files = answer("the two files of a did:webs")
        val got =
            OpenKeri.call("webs.resolve") {
                put("did", did)
                put("did_json", files.text("did_json"))
                put("keri_cesr", files.text("keri_cesr"))
            }
        assertTrue(got.getValue("resolved").jsonPrimitive.boolean)
        assertEquals(files.getValue("document"), got.getValue("resolution").jsonObject.getValue("didDocument"))
        val other =
            OpenKeri.call("webs.resolve") {
                put("did", did)
                put("did_json", files.text("did_json").replace("OKP", "EC"))
                put("keri_cesr", files.text("keri_cesr"))
            }
        assertFalse(other.getValue("resolved").jsonPrimitive.boolean)
    }

    @Test
    fun anHpkeCipherIsSealedAndOpened() {
        val keys = answer("the X25519 keys of a seed")
        fun seal() =
            OpenKeri.call("hpke.seal") {
                put("public", keys.text("public"))
                put("plain", "é 漢 🔑")
                put("info", "i")
                put("aad", "a")
            }.text("cipher")
        val cipher = seal()
        assertNotEquals(cipher, seal())
        val opened =
            OpenKeri.call("hpke.open") {
                put("cipher", cipher)
                put("private", keys.text("private"))
                put("info", "i")
                put("aad", "a")
            }
        assertEquals("é 漢 🔑", opened.text("plain"))
        val refused =
            assertFailsWith<OpenKeriException> {
                OpenKeri.call("hpke.open") {
                    put("cipher", cipher)
                    put("private", keys.text("private"))
                    put("info", "i")
                }
            }
        assertTrue(checkNotNull(refused.message).contains("does not open"))
    }

    /** A did:peer:4 from a seed: its keys, the same under its long form, and its holder's. */
    private fun tspIdentifier(seed: String, port: Int): Triple<JsonObject, JsonObject, JsonObject> {
        val x25519 = OpenKeri.call("hpke.key") { put("seed", seed) }
        val peer =
            OpenKeri.call("tsp.peer") {
                put("signing", OpenKeri.call("key") { put("seed", seed) }.text("key"))
                put("encryption", x25519.text("public"))
                put("endpoint", "tcp://127.0.0.1:$port")
            }
        val keys = OpenKeri.call("tsp.keys") { put("did", peer.text("did")) }.getValue("keys").jsonObject
        val ours =
            JsonObject(
                keys +
                    mapOf(
                        "seeds" to
                            buildJsonArray {
                                addJsonObject {
                                    put("index", 0)
                                    put("seed", seed)
                                }
                            },
                        "private" to x25519.getValue("private"),
                    ),
            )
        return Triple(keys, JsonObject(keys + ("vid" to peer.getValue("did"))), ours)
    }

    @Test
    fun aRelationshipIsFormedAndAMessageGoesOverIt() {
        val (a, aLong, aOurs) = tspIdentifier(answer("a key from a salt").text("seed"), 1337)
        val (b, _, bOurs) = tspIdentifier(answer("the key after it").text("seed"), 1338)
        val hello =
            buildJsonObject {
                put("sender", aOurs)
                put("receiver", b)
                put("body", "é 漢 🔑")
            }
        val pair =
            buildJsonObject {
                put("local", a.getValue("vid"))
                put("remote", b.getValue("vid"))
            }
        val alice = Table()
        val (records, state) =
            Table().use { bob ->
                val early = assertFailsWith<OpenKeriException> { alice.call("seal", hello) }
                assertTrue(checkNotNull(early.message).contains("starts with an invite"))
                // The invite introduces Alice by the long form of her identifier.
                val invite =
                    alice.call("invite") {
                        put("sender", JsonObject(aOurs + ("vid" to aLong.getValue("vid"))))
                        put("receiver", b)
                    }.getValue("message")
                val read = OpenKeri.call("tsp.read") { put("message", invite) }
                assertEquals(aLong.text("vid"), read.text("sender"))
                assertEquals("hpke", read.text("suite"))
                val invited =
                    bob.call("receive") {
                        put("message", invite)
                        put("sender", aLong)
                        put("local", bOurs)
                    }
                assertEquals("invited", invited.text("event"))
                val accept =
                    bob.call("accept") {
                        put("sender", bOurs)
                        put("receiver", a)
                    }.getValue("message")
                val accepted =
                    alice.call("receive") {
                        put("message", accept)
                        put("sender", b)
                        put("local", aOurs)
                    }
                assertEquals("accepted", accepted.text("event"))
                val taken =
                    bob.call("receive") {
                        put("message", alice.call("seal", hello).getValue("message"))
                        put("sender", a)
                        put("local", bOurs)
                    }
                assertEquals("application", taken.text("event"))
                assertEquals("é 漢 🔑", taken.text("body"))
                val now = alice.call("state", pair)
                assertEquals("both", now.text("state"))
                alice.call("export").getValue("records").jsonObject to now
            }
        alice.close()
        val refused = assertFailsWith<OpenKeriException> { alice.call("export") }
        assertEquals("no table ${alice.number} is open", refused.message)
        // A table that is read from the records goes on from them, on a thread of its own.
        Table(records).use { again ->
            assertEquals(state, again.call("state", pair))
            val elsewhere =
                assertFailsWith<OpenKeriException> {
                    OpenKeri.call("tsp.table.export") { put("table", again.number) }
                }
            assertEquals("no table ${again.number} is open", elsewhere.message)
        }
    }

    @Test
    fun aPartyTakesALogAndShowsIt() {
        val party = Party()
        party.use {
            it.call("take") { put("stream", signed) }
            val log = it.call("log") { put("pre", pre) }
            assertTrue(log.text("stream").startsWith(signed.take(80)))
        }
        val refused = assertFailsWith<OpenKeriException> { party.call("log") { put("pre", pre) } }
        assertEquals("no party ${party.number} is open", refused.message)
        party.close()
    }

    @Test
    fun aPartyIsUsedFromManyThreads() {
        val pool = Executors.newFixedThreadPool(8)
        Party().use { party ->
            val work =
                Callable {
                    party.call("take") { put("stream", signed) }
                    party.call("log") { put("pre", pre) }.toString()
                }
            val logs = pool.invokeAll(List(32) { work }).map { it.get() }
            assertEquals(1, logs.toSet().size)
        }
        pool.shutdown()
    }

    @Test
    fun aNumberNamesNoPartyOnAnotherThread() {
        Party().use { party ->
            val refused =
                assertFailsWith<OpenKeriException> {
                    OpenKeri.call("party.log") { put("party", party.number); put("pre", pre) }
                }
            assertEquals("no party ${party.number} is open", refused.message)
        }
    }

    @Test
    fun watchersOnOneThreadArePolledTogether() {
        val first = watcher()
        val second = watcher(beside = first)
        assertNotEquals(first.pre, second.pre)
        val poll = { party: Party ->
            party.call("poll") {
                putJsonArray("parties") { add(first.number); add(second.number) }
                put("pre", pre)
                put("quorum", 2)
            }
        }
        assertEquals(JsonObject(mapOf("agreement" to JsonPrimitive("unknown"))), poll(first))
        // The thread goes on for the second once the first is closed.
        first.close()
        assertFailsWith<OpenKeriException> { poll(second) }
        assertTrue("records" in second.call("export"))
        second.close()
    }

    @Test
    fun aThreadEndsWithItsLastParty() {
        fun running() = Thread.getAllStackTraces().keys.filter { it.name == "openkeri-party" }.toSet()
        val before = running()
        val party = Party()
        val thread = (running() - before).single()
        party.close()
        thread.join(10_000)
        assertFalse(thread.isAlive)
        assertFailsWith<OpenKeriException> { Party(beside = party) }
    }

    @Test
    fun aNulInACallIsRefused() {
        assertFailsWith<IllegalArgumentException> { OpenKeri.callJson("salt.new", "{}\u0000") }
    }

    @Test
    fun theVersionIsTheLibrarys() {
        assertTrue(Regex("""\d+\.\d+\.\d+""").matches(OpenKeri.libraryVersion))
    }
}
