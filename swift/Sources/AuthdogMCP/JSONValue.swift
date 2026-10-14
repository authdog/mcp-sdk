import Foundation

/// A decoded JSON value. Used for token claims and JWKS entries.
public enum JSONValue: Codable, Equatable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let v = try? c.decode(Bool.self) { self = .bool(v) }
        else if let v = try? c.decode(Double.self) { self = .number(v) }
        else if let v = try? c.decode(String.self) { self = .string(v) }
        else if let v = try? c.decode([JSONValue].self) { self = .array(v) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let v): try c.encode(v)
        case .number(let v): try c.encode(v)
        case .string(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        }
    }

    public var stringValue: String? { if case .string(let s) = self { return s }; return nil }
    public var numberValue: Double? { if case .number(let n) = self { return n }; return nil }
    public var objectValue: [String: JSONValue]? { if case .object(let o) = self { return o }; return nil }
    public var arrayValue: [JSONValue]? { if case .array(let a) = self { return a }; return nil }

    static func parse(_ data: Data) -> JSONValue? {
        try? JSONDecoder().decode(JSONValue.self, from: data)
    }
}

/// Non-empty string claim, else nil.
func nonEmptyString(_ value: JSONValue?) -> String? {
    if let s = value?.stringValue, !s.isEmpty { return s }
    return nil
}

/// Scopes from `scope` (space separated string or array) or `scp`.
func scopesFromClaims(_ claims: [String: JSONValue]) -> [String] {
    guard let raw = claims["scope"] ?? claims["scp"] else { return [] }
    switch raw {
    case .string(let s):
        return s.split(whereSeparator: { $0.isWhitespace }).map(String.init)
    case .array(let items):
        return items.compactMap { $0.stringValue }.filter { !$0.isEmpty }
    default:
        return []
    }
}
