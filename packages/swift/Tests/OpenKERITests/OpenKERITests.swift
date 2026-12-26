import Foundation
import Testing

@testable import OpenKERI

struct Case: Sendable, CustomTestStringConvertible {
    let what, operation, arguments, answer: String
    var testDescription: String { what }

    static let all: [Case] = {
        // packages/cases.json, from this file. A simulator reads the disk of its Mac.
        let here = URL(fileURLWithPath: #filePath)
        let url = (0..<4).reduce(here) { url, _ in url.deletingLastPathComponent() }
            .appendingPathComponent("cases.json")
        let text = try! String(contentsOf: url, encoding: .utf8)
        return try! JSON(parsing: text).array!.map {
            Case(
                what: $0["what"]!.string!, operation: $0["operation"]!.string!,
                arguments: $0["arguments"]!.string!, answer: $0["answer"]!.string!)
        }
    }()

    static func answer(_ what: String, _ field: String) -> String {
        try! JSON(parsing: all.first { $0.what == what }!.answer)[field]!.string!
    }
}

let signed = Case.answer("the signed message", "message")
let pre = Case.answer("an inception", "pre")

@Test(arguments: Case.all)
func textAnswersAsTheLibraryDoes(_ one: Case) throws {
    #expect(try OpenKERI.callJSON(one.operation, one.arguments) == one.answer)
}

@Test(arguments: Case.all)
func valuesAnswerAsTheLibraryDoes(_ one: Case) throws {
    let arguments = try JSON(parsing: one.arguments)
    // What was read is written back the same, byte for byte.
    #expect(arguments.text.utf8.elementsEqual(one.arguments.utf8))
    var expected = try JSON(parsing: one.answer)
    if expected["ok"] == true {
        expected["ok"] = nil
        #expect(try OpenKERI.call(one.operation, arguments) == expected)
    } else {
        #expect(throws: OpenKERIError(message: expected["error"]!.string!)) {
            try OpenKERI.call(one.operation, arguments)
        }
    }
}

@Test func aDidWebsIsResolvedFromItsTwoFiles() throws {
    let did = Case.answer("a did:webs written", "did")
    let files = try JSON(parsing: Case.all.first { $0.what == "the two files of a did:webs" }!.answer)
    let got = try OpenKERI.call(
        "webs.resolve",
        ["did": JSON(did), "did_json": files["did_json"]!, "keri_cesr": files["keri_cesr"]!])
    #expect(got["resolved"] == true)
    #expect(got["resolution"]?["didDocument"] == files["document"])
    let other = files["did_json"]!.string!.replacingOccurrences(of: "OKP", with: "EC")
    let failed = try OpenKERI.call(
        "webs.resolve", ["did": JSON(did), "did_json": JSON(other), "keri_cesr": files["keri_cesr"]!])
    #expect(failed["resolved"] == false)
}

@Test func anHPKECipherIsSealedAndOpened() throws {
    let keys = try JSON(parsing: Case.all.first { $0.what == "the X25519 keys of a seed" }!.answer)
    let seal: JSON = ["public": keys["public"]!, "plain": "é 漢 🔑", "info": "i", "aad": "a"]
    let first = try OpenKERI.call("hpke.seal", seal)
    let second = try OpenKERI.call("hpke.seal", seal)
    #expect(first["cipher"] != second["cipher"])
    let opened = try OpenKERI.call(
        "hpke.open",
        ["cipher": first["cipher"]!, "private": keys["private"]!, "info": "i", "aad": "a"])
    #expect(opened["plain"] == "é 漢 🔑")
    #expect(throws: OpenKERIError.self) {
        try OpenKERI.call(
            "hpke.open", ["cipher": first["cipher"]!, "private": keys["private"]!, "info": "i"])
    }
}

/// A did:peer:4 from a seed: its keys, the same under its long form, and its holder's.
func tspIdentifier(_ seed: JSON, _ port: Int) throws -> (keys: JSON, long: JSON, ours: JSON) {
    let x25519 = try OpenKERI.call("hpke.key", ["seed": seed])
    let signing = try OpenKERI.call("key", ["seed": seed])["key"]!
    let peer = try OpenKERI.call(
        "tsp.peer",
        [
            "signing": signing, "encryption": x25519["public"]!,
            "endpoint": JSON("tcp://127.0.0.1:\(port)"),
        ])
    let keys = try OpenKERI.call("tsp.keys", ["did": peer["did"]!])["keys"]!
    var ours = keys
    ours["seeds"] = [["index": 0, "seed": seed]]
    ours["private"] = x25519["private"]!
    var long = keys
    long["vid"] = peer["did"]!
    return (keys, long, ours)
}

@Test func aRelationshipIsFormedAndAMessageGoesOverIt() throws {
    let seeds = try ["a key from a salt", "the key after it"].map { what in
        try JSON(parsing: Case.all.first { $0.what == what }!.answer)["seed"]!
    }
    let a = try tspIdentifier(seeds[0], 1337)
    let b = try tspIdentifier(seeds[1], 1338)
    let alice = try Table()
    let bob = try Table()
    let hello: JSON = ["sender": a.ours, "receiver": b.keys, "body": "é 漢 🔑"]
    #expect(throws: OpenKERIError.self) { try alice.call("seal", hello) as JSON }
    // The invite introduces Alice by the long form of her identifier.
    var introduced = a.ours
    introduced["vid"] = a.long["vid"]!
    let invite = try alice.call("invite", ["sender": introduced, "receiver": b.keys])["message"]!
    let read = try OpenKERI.call("tsp.read", ["message": invite])
    #expect(read == ["sender": a.long["vid"]!, "receiver": b.keys["vid"]!, "suite": "hpke"])
    let invited = try bob.call("receive", ["message": invite, "sender": a.long, "local": b.ours])
    #expect(invited["event"] == "invited")
    let accept = try bob.call("accept", ["sender": b.ours, "receiver": a.keys])["message"]!
    let accepted = try alice.call("receive", ["message": accept, "sender": b.keys, "local": a.ours])
    #expect(accepted["event"] == "accepted")
    let message = try alice.call("seal", hello)["message"]!
    let taken = try bob.call("receive", ["message": message, "sender": a.keys, "local": b.ours])
    #expect(taken == ["event": "application", "body": "é 漢 🔑"])
    let records = try alice.call("export")["records"]!
    let pair: JSON = ["local": a.keys["vid"]!, "remote": b.keys["vid"]!]
    let state = try alice.call("state", pair) as JSON
    #expect(state["state"] == "both")
    try alice.close()
    #expect(throws: OpenKERIError(message: "no table \(alice.number) is open")) {
        try alice.call("export") as JSON
    }
    // A table that is read from the records goes on from them, on a thread of its own.
    let again = try Table(records: records)
    #expect(try again.call("state", pair) as JSON == state)
    #expect(throws: OpenKERIError(message: "no table \(again.number) is open")) {
        try OpenKERI.call("tsp.table.export", ["table": JSON(again.number)])
    }
}

@Test func aLiteralKeepsItsOrder() throws {
    let one: JSON = ["d": "", "zebra": 1, "apple": 2, "mango": ["z": 1, "a": 2]]
    #expect(one.text == #"{"d":"","zebra":1,"apple":2,"mango":{"z":1,"a":2}}"#)
}

@Test func whatIsNotJSONIsRefused() {
    let wrong = [
        "", "{", "[1,]", "{\"a\":1,}", "{\"a\" 1}", "01", "1.", "-", "+1", "1e", "nul", "[1] 2",
        "\"\\x\"", "\"\\ud800\"", "\"\\ud800\\u0041\"", "\"\\udc00\"", "\"a\nb\"", "\"open",
        "{\"a\":1,\"a\":2}", String(repeating: "[", count: 100_000),
    ]
    for text in wrong {
        #expect(throws: JSONError.self, "\(text.prefix(20))") { try JSON(parsing: text) }
    }
}

@Test func textIsComparedByItsBytes() throws {
    // One letter, and a letter with an accent put on it: Swift calls these equal.
    let (one, two) = ("\u{e9}", "e\u{301}")
    #expect(one == two)
    #expect(JSON(one) != JSON(two))
    let both = try JSON(parsing: "{\"\(one)\":1,\"\(two)\":2}")
    #expect(both[one] == 1)
    #expect(both[two] == 2)
    #expect(try JSON(parsing: #""\ud83d\udd11\u0000""#).string == "🔑\0")
}

@Test func aPartyTakesALogAndShowsIt() throws {
    let party = try Party()
    try party.call("take", ["stream": JSON(signed)])
    let log = try party.call("log", ["pre": JSON(pre)])
    #expect(log["stream"]!.string!.hasPrefix(signed.prefix(80)))
    try party.close()
    #expect(throws: OpenKERIError.self) { try party.call("log", ["pre": JSON(pre)]) }
    try party.close()
}

@Test func aPartyIsUsedFromManyTasks() async throws {
    let party = try Party()
    let logs = try await withThrowingTaskGroup(of: JSON.self) { group in
        for _ in 0..<32 {
            group.addTask {
                try await party.call("take", ["stream": JSON(signed)])
                return try await party.call("log", ["pre": JSON(pre)])
            }
        }
        return try await group.reduce(into: []) { $0.append($1) }
    }
    #expect(logs.count == 32)
    #expect(logs.allSatisfy { $0 == logs[0] })
}

@Test func aNumberNamesNoPartyOnAnotherThread() throws {
    let party = try Party()
    #expect(throws: OpenKERIError(message: "no party \(party.number) is open")) {
        try OpenKERI.call("party.log", ["party": JSON(party.number), "pre": JSON(pre)])
    }
}

func watcher(beside: Party? = nil) throws -> Party {
    let salt = try OpenKERI.call("salt.new")["salt"]!
    let seed = try OpenKERI.call("keep.key", ["salt": salt, "tier": "test"])["seed"]!
    return try Party(["kind": "watcher", "seed": seed], beside: beside)
}

func poll(_ first: Party, _ numbers: [Int]) throws -> JSON {
    let parties = JSON.array(numbers.map { JSON($0) })
    return try first.call("poll", ["parties": parties, "pre": JSON(pre), "quorum": 1])
}

@Test func watchersOnOneThreadArePolledTogether() throws {
    let first = try watcher()
    let second = try watcher(beside: first)
    #expect(first.pre != second.pre)
    #expect(try poll(first, [first.number, second.number]) == ["agreement": "unknown"])
}

@Test func aPartyThatNothingUsesIsForgotten() throws {
    let first = try watcher()
    // The second is gone after this line, and the thread they shared goes on.
    let number = try watcher(beside: first).number
    #expect(throws: OpenKERIError(message: "the party \(number) is not an open watcher")) {
        try poll(first, [number])
    }
}

/// A thread that is not the main one has a stack of 512 KB on Apple systems.
@Test func theCasesRunOnASmallStack() async throws {
    let answers = await withCheckedContinuation { waiting in
        let thread = Thread {
            waiting.resume(
                returning: Case.all.map { try? OpenKERI.callJSON($0.operation, $0.arguments) })
        }
        thread.stackSize = 512 << 10
        thread.start()
    }
    #expect(answers == Case.all.map(\.answer))
}

@Test func aNULInACallIsRefused() {
    #expect(throws: OpenKERIError.self) { try OpenKERI.callJSON("salt.new", "{}\0") }
}
