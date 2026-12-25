/// A JSON value that keeps the order of its fields.
///
/// A digest is taken over the fields of a value in their order, and a Swift dictionary has none. A
/// value is written as a literal, `["d": "", "name": "Ada", "n": 1]`, whose order is kept.
public enum JSON: Sendable {
    case null
    case bool(Bool)
    /// A number as JSON writes it, so that none loses a digit.
    case number(String)
    case string(String)
    case array([JSON])
    case object([Field])

    public struct Field: Sendable {
        public var name: String
        public var value: JSON

        public init(_ name: String, _ value: JSON) {
            self.name = name
            self.value = value
        }
    }
}

// MARK: Making one

extension JSON: ExpressibleByStringInterpolation, ExpressibleByBooleanLiteral,
    ExpressibleByIntegerLiteral, ExpressibleByNilLiteral, ExpressibleByArrayLiteral,
    ExpressibleByDictionaryLiteral
{
    public init(stringLiteral value: String) { self = .string(value) }
    public init(booleanLiteral value: Bool) { self = .bool(value) }
    public init(integerLiteral value: Int) { self = .number(String(value)) }
    public init(nilLiteral: ()) { self = .null }
    public init(arrayLiteral elements: JSON...) { self = .array(elements) }
    public init(dictionaryLiteral elements: (String, JSON)...) {
        self = .object(elements.map { Field($0.0, $0.1) })
    }

    public init(_ value: String) { self = .string(value) }
    public init(_ value: Bool) { self = .bool(value) }
    public init(_ value: Int) { self = .number(String(value)) }
    public init(_ value: [String]) { self = .array(value.map(JSON.string)) }
}

// MARK: Reading one

extension JSON {
    public var string: String? {
        if case .string(let value) = self { value } else { nil }
    }
    public var bool: Bool? {
        if case .bool(let value) = self { value } else { nil }
    }
    public var int: Int? {
        if case .number(let value) = self { Int(value) } else { nil }
    }
    public var array: [JSON]? {
        if case .array(let value) = self { value } else { nil }
    }
    public var fields: [Field]? {
        if case .object(let value) = self { value } else { nil }
    }

    /// The value of a field, where this is an object that has it. Setting one keeps its place, or
    /// adds it at the end; nil removes it.
    public subscript(name: String) -> JSON? {
        get { fields?.first { same($0.name, name) }?.value }
        set {
            guard var fields else { return }
            let place = fields.firstIndex { same($0.name, name) }
            switch (place, newValue) {
            case (let place?, let value?): fields[place].value = value
            case (let place?, nil): fields.remove(at: place)
            case (nil, let value?): fields.append(Field(name, value))
            case (nil, nil): break
            }
            self = .object(fields)
        }
    }

    /// An element, where this is an array that has it.
    public subscript(index: Int) -> JSON? {
        guard let array, array.indices.contains(index) else { return nil }
        return array[index]
    }
}

/// Swift calls two texts equal where they show the same characters. Here their bytes count.
private func same(_ one: String, _ other: String) -> Bool { one.utf8.elementsEqual(other.utf8) }

extension JSON: Equatable {
    /// Equal where their text is: the order of the fields counts.
    public static func == (one: JSON, other: JSON) -> Bool { same(one.text, other.text) }
}

// MARK: Text

extension JSON: CustomStringConvertible {
    public var description: String { text }

    /// This value as JSON text, with no spaces.
    public var text: String {
        var out = ""
        write(to: &out)
        return out
    }

    private func write(to out: inout String) {
        switch self {
        case .null: out += "null"
        case .bool(let value): out += value ? "true" : "false"
        case .number(let value): out += value
        case .string(let value): JSON.quote(value, to: &out)
        case .array(let values):
            out += "["
            for (place, value) in values.enumerated() {
                if place > 0 { out += "," }
                value.write(to: &out)
            }
            out += "]"
        case .object(let fields):
            out += "{"
            for (place, field) in fields.enumerated() {
                if place > 0 { out += "," }
                JSON.quote(field.name, to: &out)
                out += ":"
                field.value.write(to: &out)
            }
            out += "}"
        }
    }

    private static func quote(_ value: String, to out: inout String) {
        out += "\""
        for scalar in value.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{8}": out += "\\b"
            case "\u{c}": out += "\\f"
            case _ where scalar.value < 0x20:
                let hex = String(scalar.value, radix: 16)
                out += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
            default: out.unicodeScalars.append(scalar)
            }
        }
        out += "\""
    }

    /// Reads JSON text.
    public init(parsing text: String) throws {
        var reader = Reader(bytes: Array(text.utf8))
        self = try reader.document()
    }
}

/// Text that is not JSON.
public struct JSONError: Error, Equatable, CustomStringConvertible {
    /// The place in the text, in bytes.
    public let place: Int
    public var description: String { "not JSON at byte \(place)" }
}

private struct Reader {
    let bytes: [UInt8]
    var at = 0

    /// As many levels as the library reads.
    static let deepest = 128

    mutating func document() throws -> JSON {
        let value = try value(depth: 0)
        space()
        guard at == bytes.count else { throw wrong }
        return value
    }

    var wrong: JSONError { JSONError(place: at) }
    var next: UInt8? { at < bytes.count ? bytes[at] : nil }

    mutating func space() {
        while let byte = next, [0x20, 0x09, 0x0a, 0x0d].contains(byte) { at += 1 }
    }

    mutating func take(_ character: Unicode.Scalar) -> Bool {
        guard next == UInt8(ascii: character) else { return false }
        at += 1
        return true
    }

    mutating func word(_ word: StaticString, _ value: JSON) throws -> JSON {
        for index in 0..<word.utf8CodeUnitCount {
            guard next == word.utf8Start[index] else { throw wrong }
            at += 1
        }
        return value
    }

    mutating func value(depth: Int) throws -> JSON {
        guard depth < Reader.deepest else { throw wrong }
        space()
        switch next {
        case UInt8(ascii: "{"): return try object(depth: depth)
        case UInt8(ascii: "["): return try array(depth: depth)
        case UInt8(ascii: "\""): return .string(try string())
        case UInt8(ascii: "t"): return try word("true", true)
        case UInt8(ascii: "f"): return try word("false", false)
        case UInt8(ascii: "n"): return try word("null", .null)
        default: return try number()
        }
    }

    mutating func object(depth: Int) throws -> JSON {
        at += 1
        var fields: [JSON.Field] = []
        var names: Set<[UInt8]> = []
        space()
        if take("}") { return .object(fields) }
        repeat {
            space()
            guard next == UInt8(ascii: "\"") else { throw wrong }
            let start = at
            let name = try string()
            space()
            guard take(":") else { throw wrong }
            let value = try value(depth: depth + 1)
            // Two readers of a name given twice could each take another value.
            guard names.insert(Array(name.utf8)).inserted else { throw JSONError(place: start) }
            fields.append(JSON.Field(name, value))
            space()
        } while take(",")
        guard take("}") else { throw wrong }
        return .object(fields)
    }

    mutating func array(depth: Int) throws -> JSON {
        at += 1
        var values: [JSON] = []
        space()
        if take("]") { return .array(values) }
        repeat {
            values.append(try value(depth: depth + 1))
            space()
        } while take(",")
        guard take("]") else { throw wrong }
        return .array(values)
    }

    mutating func digits() throws {
        let start = at
        while let byte = next, (0x30...0x39).contains(byte) { at += 1 }
        guard at > start else { throw wrong }
    }

    mutating func number() throws -> JSON {
        let start = at
        _ = take("-")
        if !take("0") { try digits() }
        if take(".") { try digits() }
        if take("e") || take("E") {
            if !take("+") { _ = take("-") }
            try digits()
        }
        return .number(String(decoding: bytes[start..<at], as: UTF8.self))
    }

    mutating func hex() throws -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = next, let digit = Character(Unicode.Scalar(byte)).hexDigitValue else {
                throw wrong
            }
            value = value << 4 | UInt32(digit)
            at += 1
        }
        return value
    }

    mutating func string() throws -> String {
        at += 1
        var out: [UInt8] = []
        while let byte = next {
            switch byte {
            case UInt8(ascii: "\""):
                at += 1
                return String(decoding: out, as: UTF8.self)
            case UInt8(ascii: "\\"):
                at += 1
                out += Array(String(Character(try escaped())).utf8)
            case 0..<0x20:
                throw wrong
            default:
                out.append(byte)
                at += 1
            }
        }
        throw wrong
    }

    mutating func escaped() throws -> Unicode.Scalar {
        guard let byte = next else { throw wrong }
        at += 1
        switch byte {
        case UInt8(ascii: "\""): return "\""
        case UInt8(ascii: "\\"): return "\\"
        case UInt8(ascii: "/"): return "/"
        case UInt8(ascii: "b"): return "\u{8}"
        case UInt8(ascii: "f"): return "\u{c}"
        case UInt8(ascii: "n"): return "\n"
        case UInt8(ascii: "r"): return "\r"
        case UInt8(ascii: "t"): return "\t"
        case UInt8(ascii: "u"):
            var value = try hex()
            if (0xd800..<0xdc00).contains(value) {
                guard take("\\"), take("u") else { throw wrong }
                let low = try hex()
                guard (0xdc00..<0xe000).contains(low) else { throw wrong }
                value = 0x10000 + (value - 0xd800) << 10 + (low - 0xdc00)
            }
            guard let scalar = Unicode.Scalar(value) else { throw wrong }
            return scalar
        default: throw wrong
        }
    }
}
