package helps

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
)

func TestCodexIdentitySession(t *testing.T) {
	ctx := context.Background()
	metadata := map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: "execution-a", cliproxyexecutor.CallerScopeMetadataKey: "caller-a"}
	for _, tt := range []struct{ body, want string }{
		{`{"client_metadata":{"session_id":"body-session","thread_id":"body-thread"},"prompt_cache_key":"cache"}`, "body-session"},
		{`{"client_metadata":{"thread_id":"body-thread"},"prompt_cache_key":"cache"}`, "body-thread"},
		{`{"prompt_cache_key":"cache"}`, "cache"},
		{`{}`, ProviderSessionUUID("codex", metadata)},
	} {
		if got := CodexIdentitySession(ctx, nil, []byte(tt.body), metadata); got != tt.want {
			t.Fatalf("session = %q, want %q", got, tt.want)
		}
	}
	a := CodexIdentitySession(ctx, http.Header{"x-session-id": {"session-a"}}, []byte(`{}`), map[string]any{cliproxyexecutor.CallerScopeMetadataKey: "caller-a"})
	b := CodexIdentitySession(ctx, http.Header{"X-SESSION-AFFINITY": {"session-a"}}, []byte(`{}`), map[string]any{cliproxyexecutor.CallerScopeMetadataKey: "caller-a"})
	c := CodexIdentitySession(ctx, http.Header{"X-Session-Id": {"session-a"}}, []byte(`{}`), map[string]any{cliproxyexecutor.CallerScopeMetadataKey: "caller-b"})
	if a != b || a == c || a == "session-a" {
		t.Fatalf("scoped sessions = %q %q %q", a, b, c)
	}
	if _, err := uuid.Parse(a); err != nil {
		t.Fatal(err)
	}
	first := CodexIdentitySession(ctx, http.Header{"X-Client-Request-Id": {"not-a-session"}}, []byte(`{}`))
	second := CodexIdentitySession(ctx, http.Header{"X-Client-Request-Id": {"not-a-session"}}, []byte(`{}`))
	if first == second {
		t.Fatal("request ID must not stabilize a session")
	}
	ginCtx, _ := gin.CreateTestContext(nil)
	ginCtx.Set("userApiKey", "private-downstream-key")
	keyCtx := context.WithValue(ctx, "gin", ginCtx)
	clientHeaders := http.Header{"X-Session-Id": {"client-session"}}
	keySession := CodexIdentitySession(keyCtx, clientHeaders, []byte(`{}`))
	if keySession != CodexIdentitySession(keyCtx, clientHeaders, []byte(`{}`)) || strings.Contains(keySession, "private-downstream-key") {
		t.Fatalf("credential-scoped identity must be stable and opaque: %q", keySession)
	}
	ginCtx.Set("userApiKey", "different-downstream-key")
	if keySession == CodexIdentitySession(keyCtx, clientHeaders, []byte(`{}`)) {
		t.Fatal("different caller credentials must isolate identical client session IDs")
	}
}

func TestCompleteCodexIdentityMetadata(t *testing.T) {
	for _, raw := range []string{`{"client_metadata":null}`, `{"client_metadata":[]}`, `{"client_metadata":"bad"}`, `[]`, `invalid`} {
		t.Run(raw, func(t *testing.T) {
			_, err := CompleteCodexIdentityMetadata([]byte(raw), "s", "t", "w")
			var requestErr cliproxyexecutor.RequestScopedError
			if !errors.As(err, &requestErr) || !requestErr.IsRequestScoped() {
				t.Fatalf("expected request-scoped error, got %T: %v", err, err)
			}
			var statusErr interface{ StatusCode() int }
			if !errors.As(err, &statusErr) || statusErr.StatusCode() != http.StatusBadRequest {
				t.Fatalf("expected HTTP 400, got %T: %v", err, err)
			}
		})
	}
	body := []byte(`{ "input":"keep", "client_metadata":{"session_id":"s","thread_id":"t","x-codex-window-id":"w","other":{"keep":true}}}`)
	got, err := CompleteCodexIdentityMetadata(body, "s", "t", "w")
	if err != nil || !bytes.Equal(body, got) {
		t.Fatalf("matching metadata should remain byte-identical: %s %v", got, err)
	}
	got, err = CompleteCodexIdentityMetadata(body, "new-s", "new-t", "new-w")
	if err != nil || !strings.Contains(string(got), `"other":{"keep":true}`) || !strings.Contains(string(got), `"input":"keep"`) {
		t.Fatalf("unrelated content changed: %s %v", got, err)
	}
}

func TestReplaceCodexIdentityRequestBody(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "http://example.test/responses", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte(`{"client_metadata":{"session_id":"session"}}`)
	ReplaceCodexIdentityRequestBody(req, want)
	actual, err := io.ReadAll(req.Body)
	if err != nil || !bytes.Equal(actual, want) || req.ContentLength != int64(len(want)) {
		t.Fatalf("transport body mismatch: %s %d %v", actual, req.ContentLength, err)
	}
	replay, err := req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replay.Close() }()
	actual, err = io.ReadAll(replay)
	if err != nil || !bytes.Equal(actual, want) {
		t.Fatalf("replay body mismatch: %s %v", actual, err)
	}
}
