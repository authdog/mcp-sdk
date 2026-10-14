/// Builds the RFC 9728 protected resource metadata document.
///
/// Key order is part of the contract: `resource`, `authorization_servers`,
/// `scopes_supported`, `bearer_methods_supported`, `resource_name`. Empty
/// lists and a blank [resourceName] are omitted. Throws [ArgumentError] when
/// [resource] is blank.
Map<String, Object> buildProtectedResourceMetadata({
  required String resource,
  List<String>? authorizationServers,
  List<String>? scopesSupported,
  String? resourceName,
}) {
  if (resource.trim().isEmpty) {
    throw ArgumentError.value(resource, 'resource', 'resource is required');
  }
  final doc = <String, Object>{'resource': resource};
  if (authorizationServers != null && authorizationServers.isNotEmpty) {
    doc['authorization_servers'] = List<String>.of(authorizationServers);
  }
  if (scopesSupported != null && scopesSupported.isNotEmpty) {
    doc['scopes_supported'] = List<String>.of(scopesSupported);
  }
  doc['bearer_methods_supported'] = <String>['header'];
  if (resourceName != null && resourceName.isNotEmpty) {
    doc['resource_name'] = resourceName;
  }
  return doc;
}
