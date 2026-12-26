import COpenKERI
import Foundation

/// An operation was refused. The message says why.
public struct OpenKERIError: Error, Equatable, LocalizedError, CustomStringConvertible {
    public let message: String
    public var description: String { message }
    public var errorDescription: String? { message }
}

/// The one function of the library. The operations and their arguments are listed at
/// https://docs.rs/openkeri/latest/openkeri/api/.
public enum OpenKERI {
    /// The version of the native library in this package.
    public static var libraryVersion: String { String(cString: openkeri_version()) }

    /// Runs one operation and gives what it answers, without `ok`.
    @discardableResult
    public static func call(_ operation: String, _ arguments: JSON = [:]) throws -> JSON {
        var answer = try JSON(parsing: callJSON(operation, arguments.text))
        guard answer["ok"]?.bool == true else {
            throw OpenKERIError(message: answer["error"]?.string ?? "an answer with no reason")
        }
        answer["ok"] = nil
        return answer
    }

    /// Runs one operation on JSON text and gives its answer as it came, refusals too.
    public static func callJSON(_ operation: String, _ arguments: String) throws -> String {
        // C ends a text at a NUL. JSON writes one as \u0000.
        guard !operation.utf8.contains(0), !arguments.utf8.contains(0) else {
            throw OpenKERIError(message: "a NUL in the text of a call")
        }
        guard let answer = openkeri_call(operation, arguments) else {
            throw OpenKERIError(message: "the library gave no answer")
        }
        defer { openkeri_free(answer) }
        return String(cString: answer)
    }
}

/// A party that keeps state: a controller, a witness, a watcher or a registrar.
///
/// The library ties a party to the thread that opened it, so a `Party` has a thread of its own, and
/// any thread or task can use it. Its calls run one at a time. `beside` puts it on another party's
/// thread, which `party.poll` asks of the watchers it compares.
public final class Party: Sendable {
    /// The number the library knows this party by, for an argument that names a party.
    public let number: Int
    /// The party's identifier, where it has one.
    public let pre: String?
    private let worker: Worker

    /// Opens a party, as `party.open` does.
    public init(_ arguments: JSON = [:], beside: Party? = nil) throws {
        worker = beside?.worker ?? Worker()
        let opened = try worker.wait { try OpenKERI.call("party.open", arguments) }
        guard let number = opened["party"]?.int else {
            throw OpenKERIError(message: "the library gave no party")
        }
        self.number = number
        pre = opened["pre"]?.string
    }

    /// The library forgets a party that nothing uses any more.
    deinit {
        let given: JSON = ["party": JSON(number)]
        worker.add { _ = try? OpenKERI.call("party.close", given) }
    }

    /// Runs `party.<operation>` on this party, and blocks until it is done.
    @discardableResult
    public func call(_ operation: String, _ arguments: JSON = [:]) throws -> JSON {
        let given = with(arguments)
        return try worker.wait { try OpenKERI.call("party.\(operation)", given) }
    }

    /// Runs `party.<operation>` on this party, and lets other tasks run until it is done.
    @discardableResult
    public func call(_ operation: String, _ arguments: JSON = [:]) async throws -> JSON {
        let given = with(arguments)
        return try await withCheckedThrowingContinuation { waiting in
            worker.add {
                waiting.resume(with: Result { try OpenKERI.call("party.\(operation)", given) })
            }
        }
    }

    /// Forgets the party and what it holds. A party that is closed already stays so.
    public func close() throws {
        let _: JSON = try call("close")
    }

    private func with(_ arguments: JSON) -> JSON {
        var given = arguments
        given["party"] = JSON(number)
        return given
    }
}

/// A table of relationships of the Trust Spanning Protocol, from `tsp.table.open` to
/// `tsp.table.close`.
///
/// The library ties a table to the thread that opened it, as it does a party, so a `Table` has a
/// thread of its own, and any thread or task can use it. Its calls run one at a time.
public final class Table: Sendable {
    /// The number the library knows this table by.
    public let number: Int
    private let worker = Worker()

    /// Opens a table: an empty one, or one that goes on from the `records` that `export` gave.
    public init(records: JSON? = nil) throws {
        let given: JSON = records.map { ["records": $0] } ?? [:]
        let opened = try worker.wait { try OpenKERI.call("tsp.table.open", given) }
        guard let number = opened["table"]?.int else {
            throw OpenKERIError(message: "the library gave no table")
        }
        self.number = number
    }

    /// The library forgets a table that nothing uses any more.
    deinit {
        let given: JSON = ["table": JSON(number)]
        worker.add { _ = try? OpenKERI.call("tsp.table.close", given) }
    }

    /// Runs `tsp.table.<operation>` on this table, and blocks until it is done.
    @discardableResult
    public func call(_ operation: String, _ arguments: JSON = [:]) throws -> JSON {
        let given = with(arguments)
        return try worker.wait { try OpenKERI.call("tsp.table.\(operation)", given) }
    }

    /// Runs `tsp.table.<operation>` on this table, and lets other tasks run until it is done.
    @discardableResult
    public func call(_ operation: String, _ arguments: JSON = [:]) async throws -> JSON {
        let given = with(arguments)
        return try await withCheckedThrowingContinuation { waiting in
            worker.add {
                waiting.resume(with: Result { try OpenKERI.call("tsp.table.\(operation)", given) })
            }
        }
    }

    /// Forgets the table and what it holds. A table that is closed already stays so.
    public func close() throws {
        let _: JSON = try call("close")
    }

    private func with(_ arguments: JSON) -> JSON {
        var given = arguments
        given["table"] = JSON(number)
        return given
    }
}

/// One thread that does work in the order it was added. It ends once nothing holds the worker.
private final class Worker: Sendable {
    private final class Queue: @unchecked Sendable {
        private let condition = NSCondition()
        private var work: [@Sendable () -> Void] = []
        private var ended = false

        func add(_ one: @escaping @Sendable () -> Void) {
            condition.withLock { work.append(one) }
            condition.signal()
        }

        func end() {
            condition.withLock { ended = true }
            condition.signal()
        }

        /// The next work, or nil where there is none left and none will come.
        func next() -> (@Sendable () -> Void)? {
            condition.lock()
            defer { condition.unlock() }
            while work.isEmpty {
                if ended { return nil }
                condition.wait()
            }
            return work.removeFirst()
        }
    }

    private let queue = Queue()

    init() {
        // The thread holds the queue and not the worker, or neither would end.
        let thread = Thread { [queue] in
            while let work = queue.next() { work() }
        }
        thread.name = "openkeri-party"
        thread.stackSize = 8 << 20
        thread.start()
    }

    deinit { queue.end() }

    func add(_ work: @escaping @Sendable () -> Void) { queue.add(work) }

    func wait(_ work: @escaping @Sendable () throws -> JSON) throws -> JSON {
        let done = DispatchSemaphore(value: 0)
        // Written before the signal and read after the wait.
        nonisolated(unsafe) var result: Result<JSON, any Error>?
        queue.add {
            result = Result { try work() }
            done.signal()
        }
        done.wait()
        return try result!.get()
    }
}
