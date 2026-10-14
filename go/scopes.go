package authdogmcp

import "strings"

// RequireScopes returns an *InsufficientScopeError unless every scope in
// required is present in granted. Comparison is exact and case sensitive; a
// longer scope never satisfies a shorter one. Duplicates in required are
// reported once, in required order.
func RequireScopes(granted []string, required []string) error {
	have := make(map[string]struct{}, len(granted))
	for _, s := range granted {
		have[s] = struct{}{}
	}
	seen := make(map[string]struct{}, len(required))
	wanted := make([]string, 0, len(required))
	missing := make([]string, 0)
	for _, s := range required {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		wanted = append(wanted, s)
		if _, ok := have[s]; !ok {
			missing = append(missing, s)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return &InsufficientScopeError{
		Message:        "Insufficient scope: missing " + strings.Join(missing, " "),
		MissingScopes:  missing,
		RequiredScopes: wanted,
	}
}
