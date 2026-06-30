/// Authdog bearer-token verifier for Model Context Protocol (MCP) servers.
///
/// Validates incoming MCP access tokens against an Authdog userinfo endpoint
/// and resolves them to a verified identity ([AuthInfo]).
library;

export 'src/exceptions.dart';
export 'src/types.dart';
export 'src/verifier.dart';
