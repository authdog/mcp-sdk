/// Authdog bearer-token verifier for Model Context Protocol (MCP) servers.
///
/// Validates incoming MCP access tokens (locally as JWTs, by RFC 7662
/// introspection, or against an Authdog userinfo endpoint) and resolves them
/// to a verified identity ([AuthInfo]). Also provides scope checks, RFC 6750
/// challenges and RFC 9728 protected resource metadata helpers.
library;

export 'src/challenge.dart';
export 'src/exceptions.dart';
export 'src/metadata.dart';
export 'src/scopes.dart';
export 'src/types.dart';
export 'src/verifier.dart';
