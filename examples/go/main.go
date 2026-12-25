// An MCP server whose tools need a valid Authdog access token.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"

	authdogmcp "github.com/authdog/mcp-sdk/go"
	"github.com/authdog/mcp-sdk/go/mcpadapter"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	metadataPath = "/.well-known/oauth-protected-resource"
	scope        = "mcp:tools"
)

func main() {
	port := cmp.Or(os.Getenv("PORT"), "8080")
	resource := cmp.Or(os.Getenv("MCP_RESOURCE"), "http://localhost:"+port)
	issuer := os.Getenv("AUTHDOG_OIDC_ISSUER")
	if issuer == "" {
		log.Fatal("Set AUTHDOG_OIDC_ISSUER to your environment's issuer URL")
	}

	verifier, err := authdogmcp.New(authdogmcp.VerifierConfig{
		BaseURL:  "https://api.authdog.com",
		Mode:     authdogmcp.ModeJWT,
		Issuer:   issuer,
		Audience: resource,
	})
	if err != nil {
		log.Fatal(err)
	}
	metadata, err := authdogmcp.BuildProtectedResourceMetadata(resource, []string{issuer}, []string{scope}, "")
	if err != nil {
		log.Fatal(err)
	}

	server := mcp.NewServer(&mcp.Implementation{Name: "authdog-example", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "whoami", Description: "Return the caller's subject"},
		func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{
				Content: []mcp.Content{&mcp.TextContent{Text: req.Extra.TokenInfo.UserID}},
			}, nil, nil
		})
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)

	// Tells MCP clients where to log in.
	http.HandleFunc("GET "+metadataPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metadata)
	})
	http.Handle("/mcp", mcpadapter.RequireBearerToken(verifier, mcpadapter.Options{
		Resource:            resource,
		ResourceMetadataURL: resource + metadataPath,
		Scopes:              []string{scope},
	})(handler))

	log.Printf("MCP server on %s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
