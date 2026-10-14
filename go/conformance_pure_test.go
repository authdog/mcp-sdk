package authdogmcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Runs the pure-function vectors in ../conformance/pure.

type pureVector struct {
	ID          string          `json:"id"`
	Description string          `json:"description"`
	Op          string          `json:"op"`
	Input       json.RawMessage `json:"input"`
	Expect      struct {
		OK       bool            `json:"ok"`
		Error    string          `json:"error"`
		Missing  []string        `json:"missing"`
		Status   int             `json:"status"`
		Header   string          `json:"header"`
		Document json.RawMessage `json:"document"`
	} `json:"expect"`
}

// topLevelKeys returns the keys of a JSON object in document order.
func topLevelKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k.(string))
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func TestConformancePure(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "conformance", "pure", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no pure vectors found: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Vectors []pureVector `json:"vectors"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, v := range doc.Vectors {
			v := v
			t.Run(v.ID, func(t *testing.T) {
				switch v.Op {
				case "requireScopes":
					var in struct{ Granted, Required []string }
					if err := json.Unmarshal(v.Input, &in); err != nil {
						t.Fatal(err)
					}
					err := RequireScopes(in.Granted, in.Required)
					if v.Expect.Error == "insufficient_scope" {
						var se *InsufficientScopeError
						if !errors.As(err, &se) {
							t.Fatalf("want InsufficientScopeError, got %v", err)
						}
						if !reflect.DeepEqual(se.MissingScopes, v.Expect.Missing) {
							t.Errorf("missing = %v, want %v", se.MissingScopes, v.Expect.Missing)
						}
					} else if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
				case "challenge":
					var in struct {
						Kind                string   `json:"kind"`
						Scopes              []string `json:"scopes"`
						ResourceMetadataURL string   `json:"resourceMetadataUrl"`
					}
					if err := json.Unmarshal(v.Input, &in); err != nil {
						t.Fatal(err)
					}
					c, err := BuildChallenge(ChallengeKind(in.Kind), in.Scopes, in.ResourceMetadataURL)
					if v.Expect.Error == "invalid_argument" {
						if err == nil {
							t.Fatal("want error")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if c.Status != v.Expect.Status || c.Header != v.Expect.Header {
						t.Errorf("got %d %q, want %d %q", c.Status, c.Header, v.Expect.Status, v.Expect.Header)
					}
				case "resourceMetadata":
					var in struct {
						Resource             string   `json:"resource"`
						AuthorizationServers []string `json:"authorizationServers"`
						ScopesSupported      []string `json:"scopesSupported"`
						ResourceName         string   `json:"resourceName"`
					}
					if err := json.Unmarshal(v.Input, &in); err != nil {
						t.Fatal(err)
					}
					m, err := BuildProtectedResourceMetadata(in.Resource, in.AuthorizationServers, in.ScopesSupported, in.ResourceName)
					if v.Expect.Error == "invalid_argument" {
						if err == nil {
							t.Fatal("want error")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					got, err := json.Marshal(m)
					if err != nil {
						t.Fatal(err)
					}
					var gotV, wantV any
					_ = json.Unmarshal(got, &gotV)
					_ = json.Unmarshal(v.Expect.Document, &wantV)
					if !reflect.DeepEqual(gotV, wantV) {
						t.Errorf("document = %s, want %s", got, v.Expect.Document)
					}
					if !reflect.DeepEqual(topLevelKeys(t, got), topLevelKeys(t, v.Expect.Document)) {
						t.Errorf("key order = %v, want %v", topLevelKeys(t, got), topLevelKeys(t, v.Expect.Document))
					}
				default:
					t.Fatalf("unknown op %q", v.Op)
				}
			})
		}
	}
}
