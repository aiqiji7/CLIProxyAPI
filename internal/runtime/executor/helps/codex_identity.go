package helps

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
	cliproxysession "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/session"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// CodexIdentitySession supplies a session only when no final Codex session header exists.
func CodexIdentitySession(ctx context.Context, headers http.Header, body []byte, metadataSets ...map[string]any) string {
	for _, path := range []string{"client_metadata.session_id", "client_metadata.thread_id", "prompt_cache_key"} {
		if value := gjson.GetBytes(body, path); value.Type == gjson.String && strings.TrimSpace(value.String()) != "" {
			return strings.TrimSpace(value.String())
		}
	}
	if value := ProviderSessionUUID("codex", metadataSets...); value != "" {
		return value
	}
	for _, key := range []string{"X-Session-ID", "X-Session-Affinity"} {
		for header, values := range headers {
			if !strings.EqualFold(header, key) {
				continue
			}
			for _, value := range values {
				value = strings.TrimSpace(value)
				if value == "" {
					continue
				}
				scope := ""
				for _, metadata := range metadataSets {
					if scope = metadataString(metadata, cliproxyexecutor.CallerScopeMetadataKey); scope != "" {
						break
					}
				}
				if scope == "" && ctx != nil {
					scope = cliproxysession.CallerScope(APIKeyFromContext(ctx))
				}
				return stableProviderSessionUUID("codex", "client-session", scope+"\x00"+value)
			}
		}
	}
	return uuid.NewString()
}

// CompleteCodexIdentityMetadata changes only the three basic identity fields.
func CompleteCodexIdentityMetadata(body []byte, sessionID, threadID, windowID string) ([]byte, error) {
	if !gjson.ValidBytes(body) || !gjson.ParseBytes(body).IsObject() {
		return nil, cliproxyauth.NewRequestScopedError("codex identity envelope: request body must be a JSON object", http.StatusBadRequest)
	}
	metadata := gjson.GetBytes(body, "client_metadata")
	if metadata.Exists() && !metadata.IsObject() {
		return nil, cliproxyauth.NewRequestScopedError("codex identity envelope: client_metadata must be a JSON object", http.StatusBadRequest)
	}
	values := []struct{ key, value string }{{"session_id", sessionID}, {"thread_id", threadID}, {"x-codex-window-id", windowID}}
	for _, item := range values {
		current := metadata.Get(item.key)
		if current.Type == gjson.String && current.String() == item.value {
			continue
		}
		var err error
		body, err = sjson.SetBytes(body, "client_metadata."+item.key, item.value)
		if err != nil {
			return nil, cliproxyauth.NewRequestScopedError(fmt.Sprintf("codex identity envelope: set client_metadata.%s: %v", item.key, err), http.StatusBadRequest)
		}
	}
	return body, nil
}

// ReplaceCodexIdentityRequestBody keeps the transport and replay body in sync.
func ReplaceCodexIdentityRequestBody(req *http.Request, body []byte) {
	req.Body = http.NoBody
	if len(body) != 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	req.ContentLength = int64(len(body))
}
