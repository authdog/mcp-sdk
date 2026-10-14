import Foundation

// The userinfo contract only requires `user.id`; every other field may be
// absent. These decoders default missing fields so a minimal valid payload is
// not rejected, while the verifier still fails closed on a missing id.

extension Meta {
    enum CodingKeys: String, CodingKey { case code, message }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            code: try c.decodeIfPresent(Int.self, forKey: .code) ?? 0,
            message: try c.decodeIfPresent(String.self, forKey: .message) ?? ""
        )
    }
}

extension Session {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(remainingSeconds: try c.decodeIfPresent(Int.self, forKey: .remainingSeconds) ?? 0)
    }
}

extension Names {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decodeIfPresent(String.self, forKey: .id) ?? "",
            formatted: try c.decodeIfPresent(String.self, forKey: .formatted),
            familyName: try c.decodeIfPresent(String.self, forKey: .familyName) ?? "",
            givenName: try c.decodeIfPresent(String.self, forKey: .givenName) ?? "",
            middleName: try c.decodeIfPresent(String.self, forKey: .middleName),
            honorificPrefix: try c.decodeIfPresent(String.self, forKey: .honorificPrefix),
            honorificSuffix: try c.decodeIfPresent(String.self, forKey: .honorificSuffix)
        )
    }
}

extension Photo {
    enum CodingKeys: String, CodingKey { case id, value, type }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decodeIfPresent(String.self, forKey: .id) ?? "",
            value: try c.decodeIfPresent(String.self, forKey: .value) ?? "",
            type: try c.decodeIfPresent(String.self, forKey: .type) ?? ""
        )
    }
}

extension Email {
    enum CodingKeys: String, CodingKey { case id, value, type }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decodeIfPresent(String.self, forKey: .id) ?? "",
            value: try c.decodeIfPresent(String.self, forKey: .value) ?? "",
            type: try c.decodeIfPresent(String.self, forKey: .type)
        )
    }
}

extension Verification {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decodeIfPresent(String.self, forKey: .id) ?? "",
            email: try c.decodeIfPresent(String.self, forKey: .email) ?? "",
            verified: try c.decodeIfPresent(Bool.self, forKey: .verified) ?? false,
            createdAt: try c.decodeIfPresent(String.self, forKey: .createdAt) ?? "",
            updatedAt: try c.decodeIfPresent(String.self, forKey: .updatedAt) ?? ""
        )
    }
}

extension User {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            id: try c.decodeIfPresent(String.self, forKey: .id) ?? "",
            externalId: try c.decodeIfPresent(String.self, forKey: .externalId) ?? "",
            userName: try c.decodeIfPresent(String.self, forKey: .userName) ?? "",
            displayName: try c.decodeIfPresent(String.self, forKey: .displayName) ?? "",
            nickName: try c.decodeIfPresent(String.self, forKey: .nickName),
            profileUrl: try c.decodeIfPresent(String.self, forKey: .profileUrl),
            title: try c.decodeIfPresent(String.self, forKey: .title),
            userType: try c.decodeIfPresent(String.self, forKey: .userType),
            preferredLanguage: try c.decodeIfPresent(String.self, forKey: .preferredLanguage),
            locale: try c.decodeIfPresent(String.self, forKey: .locale) ?? "",
            timezone: try c.decodeIfPresent(String.self, forKey: .timezone),
            active: try c.decodeIfPresent(Bool.self, forKey: .active) ?? false,
            names: try c.decodeIfPresent(Names.self, forKey: .names)
                ?? Names(id: "", formatted: nil, familyName: "", givenName: "",
                         middleName: nil, honorificPrefix: nil, honorificSuffix: nil),
            photos: try c.decodeIfPresent([Photo].self, forKey: .photos) ?? [],
            phoneNumbers: (try? c.decodeIfPresent([String].self, forKey: .phoneNumbers)) ?? [],
            addresses: (try? c.decodeIfPresent([String].self, forKey: .addresses)) ?? [],
            emails: try c.decodeIfPresent([Email].self, forKey: .emails) ?? [],
            verifications: try c.decodeIfPresent([Verification].self, forKey: .verifications) ?? [],
            provider: try c.decodeIfPresent(String.self, forKey: .provider) ?? "",
            createdAt: try c.decodeIfPresent(String.self, forKey: .createdAt) ?? "",
            updatedAt: try c.decodeIfPresent(String.self, forKey: .updatedAt) ?? "",
            environmentId: try c.decodeIfPresent(String.self, forKey: .environmentId) ?? ""
        )
    }
}

extension UserInfoResponse {
    enum CodingKeys: String, CodingKey { case meta, session, user }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            meta: try c.decodeIfPresent(Meta.self, forKey: .meta) ?? Meta(code: 0, message: ""),
            session: try c.decodeIfPresent(Session.self, forKey: .session) ?? Session(remainingSeconds: 0),
            user: try c.decode(User.self, forKey: .user)
        )
    }
}
