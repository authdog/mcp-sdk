"""RFC 9728 protected resource metadata."""

from typing import Any, Dict, List, Optional


def build_protected_resource_metadata(
    resource: str,
    authorization_servers: Optional[List[str]] = None,
    scopes_supported: Optional[List[str]] = None,
    resource_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the metadata document with the contract's stable key order.

    Empty lists are omitted. A blank ``resource`` raises :class:`ValueError`.
    """
    if not resource or not resource.strip():
        raise ValueError("resource is required")
    doc: Dict[str, Any] = {"resource": resource}
    if authorization_servers:
        doc["authorization_servers"] = list(authorization_servers)
    if scopes_supported:
        doc["scopes_supported"] = list(scopes_supported)
    doc["bearer_methods_supported"] = ["header"]
    if resource_name:
        doc["resource_name"] = resource_name
    return doc
