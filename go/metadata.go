package authdogmcp

import (
	"errors"
	"strings"
)

// ProtectedResourceMetadata is the RFC 9728 document. Field order is the JSON
// key order and is part of the contract.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name,omitempty"`
}

// BuildProtectedResourceMetadata builds the RFC 9728 protected resource
// metadata document. Empty lists and a blank name are omitted. A blank
// resource is an error.
func BuildProtectedResourceMetadata(resource string, authorizationServers, scopesSupported []string, resourceName string) (*ProtectedResourceMetadata, error) {
	if strings.TrimSpace(resource) == "" {
		return nil, errors.New("resource is required")
	}
	return &ProtectedResourceMetadata{
		Resource:               resource,
		AuthorizationServers:   authorizationServers,
		ScopesSupported:        scopesSupported,
		BearerMethodsSupported: []string{"header"},
		ResourceName:           resourceName,
	}, nil
}
