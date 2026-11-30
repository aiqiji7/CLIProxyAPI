package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v7/sdk/translator"
	"github.com/tidwall/gjson"
)

func TestCodexIdentityEnvelopeHTTP(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "Execute"
		if stream {
			name = "ExecuteStream"
		}
		t.Run(name, func(t *testing.T) {
			type captured struct {
				headers http.Header
				body    []byte
			}
			requests := make(chan captured, 8)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				requests <- captured{r.Header.Clone(), body}
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n")
			}))
			defer server.Close()
			exec := NewCodexExecutor(&config.Config{})
			auth := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "upstream-test-key", "base_url": server.URL}}
			call := func(sessionHeader, sessionID string) captured {
				t.Helper()
				headers := http.Header{"User-Agent": {"opencode/1.0"}}
				if sessionHeader != "" {
					headers.Set(sessionHeader, sessionID)
				}
				req := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(`{"model":"gpt-5.4","input":"hello identity","client_metadata":{"keep":"untouched"}}`), Metadata: map[string]any{cliproxyexecutor.CallerScopeMetadataKey: "caller-a"}}
				opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Headers: headers, Stream: stream}
				if stream {
					result, err := exec.ExecuteStream(context.Background(), auth, req, opts)
					if err != nil {
						t.Fatal(err)
					}
					for chunk := range result.Chunks {
						if chunk.Err != nil {
							t.Fatal(chunk.Err)
						}
					}
				} else if _, err := exec.Execute(context.Background(), auth, req, opts); err != nil {
					t.Fatal(err)
				}
				got := <-requests
				assertCodexIdentityEnvelope(t, got.headers, got.body)
				if got.headers.Get("Authorization") != "Bearer upstream-test-key" || gjson.GetBytes(got.body, "model").String() != "gpt-5.4" || gjson.GetBytes(got.body, "client_metadata.keep").String() != "untouched" {
					t.Fatalf("request content changed: headers=%v body=%s", got.headers, got.body)
				}
				if !strings.Contains(gjson.GetBytes(got.body, "input").Raw, "hello identity") || gjson.GetBytes(got.body, "prompt_cache_key").Exists() {
					t.Fatalf("input missing or identity created a prompt cache key: %s", got.body)
				}
				return got
			}
			for _, header := range []string{"X-Session-ID", "X-Session-Affinity"} {
				a, b, other := call(header, "session-a"), call(header, "session-a"), call(header, "session-b")
				if codexSessionHeaderValue(a.headers) != codexSessionHeaderValue(b.headers) || codexSessionHeaderValue(a.headers) == codexSessionHeaderValue(other.headers) {
					t.Fatalf("session stability/isolation failed: %v %v %v", a.headers, b.headers, other.headers)
				}
				if a.headers.Get("X-Client-Request-Id") == b.headers.Get("X-Client-Request-Id") {
					t.Fatal("request IDs must differ between requests")
				}
			}
			a, b := call("", ""), call("", "")
			if codexSessionHeaderValue(a.headers) == codexSessionHeaderValue(b.headers) {
				t.Fatal("requests without stable identity must not share a session")
			}
		})
	}
}

func TestCodexIdentityEnvelopeHTTPPrecedenceAndBoundaries(t *testing.T) {
	reg := registry.GetGlobalRegistry()
	const model = "test-codex-identity-override"
	reg.RegisterClient(model, "codex", []*registry.ModelInfo{{ID: model, Config: &registry.ModelConfig{OverrideHeader: map[string]string{
		"Session-Id": "model-session", "Thread-Id": "model-thread", "X-Codex-Window-Id": "model-window", "X-Client-Request-Id": "model-request", "User-Agent": "explicit-model-agent",
	}}}})
	t.Cleanup(func() { reg.UnregisterClient(model) })
	for _, tt := range []struct {
		name, model, wantSession, wantThread, wantWindow, wantRequest string
		cfg                                                           *config.Config
		oauth, mixedOAuth, explicit, authOverrides, confuse, excluded bool
	}{
		{name: "explicit", cfg: &config.Config{}, explicit: true, wantSession: "client-session", wantThread: "client-thread", wantWindow: "client-window", wantRequest: "client-request"},
		{name: "auth", cfg: &config.Config{}, explicit: true, authOverrides: true, wantSession: "auth-session", wantThread: "auth-thread", wantWindow: "auth-window", wantRequest: "auth-request"},
		{name: "model", model: model, cfg: &config.Config{}, explicit: true, authOverrides: true, wantSession: "model-session", wantThread: "model-thread", wantWindow: "model-window", wantRequest: "model-request"},
		{name: "confuse", cfg: &config.Config{Codex: config.CodexConfig{IdentityConfuse: true}, Routing: config.RoutingConfig{SessionAffinity: true}}, explicit: true, confuse: true},
		{name: "disabled", cfg: &config.Config{Codex: config.CodexConfig{DisableCodexCloaking: true}}, excluded: true},
		{name: "nil-config", excluded: true},
		{name: "oauth", cfg: &config.Config{}, oauth: true, excluded: true},
		{name: "explicit-oauth-with-api-key", cfg: &config.Config{}, mixedOAuth: true, excluded: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var gotHeaders http.Header
			var gotBody []byte
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHeaders = r.Header.Clone()
				gotBody, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n")
			}))
			defer server.Close()
			auth := &cliproxyauth.Auth{ID: "identity-auth", Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
			if tt.oauth {
				delete(auth.Attributes, "api_key")
				auth.Metadata = map[string]any{"access_token": "oauth-test"}
			}
			if tt.mixedOAuth {
				auth.Attributes[cliproxyauth.AttributeAuthKind] = cliproxyauth.AuthKindOAuth
				auth.Metadata = map[string]any{"access_token": "oauth-test"}
			}
			if tt.authOverrides {
				for k, v := range map[string]string{"Session-Id": "auth-session", "Thread-Id": "auth-thread", "X-Codex-Window-Id": "auth-window", "X-Client-Request-Id": "auth-request"} {
					auth.Attributes["header:"+k] = v
				}
			}
			headers := http.Header{"User-Agent": {"opencode/1.0"}, "X-Session-Id": {"opencode-session"}}
			if tt.explicit {
				for k, v := range map[string]string{"Session-Id": "client-session", "Thread-Id": "client-thread", "X-Codex-Window-Id": "client-window", "X-Client-Request-Id": "client-request"} {
					headers.Set(k, v)
				}
			}
			payload := []byte(`{"input":"hello","client_metadata":{"keep":"value","session_id":"raw-body-session","thread_id":"raw-body-thread","x-codex-window-id":"raw-window"}}`)
			if tt.confuse {
				payload = []byte(`{"input":"hello","prompt_cache_key":"raw-cache","client_metadata":{"keep":"value","session_id":"raw-body-session","thread_id":"raw-body-thread","x-codex-window-id":"raw-window"}}`)
			}
			modelName := tt.model
			if modelName == "" {
				modelName = "gpt-5.4"
			}
			_, err := NewCodexExecutor(tt.cfg).Execute(context.Background(), auth, cliproxyexecutor.Request{Model: modelName, Payload: payload}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Headers: headers})
			if err != nil {
				t.Fatal(err)
			}
			if tt.excluded {
				for _, key := range []string{"Session-Id", "Thread-Id", "X-Codex-Window-Id", "X-Client-Request-Id"} {
					if gotHeaders.Get(key) != "" {
						t.Fatalf("excluded request gained %s: %v", key, gotHeaders)
					}
				}
				if gjson.GetBytes(gotBody, "client_metadata.session_id").String() != "raw-body-session" {
					t.Fatalf("excluded body changed: %s", gotBody)
				}
				return
			}
			assertCodexIdentityEnvelope(t, gotHeaders, gotBody)
			if tt.confuse {
				want := codexIdentityConfuseUUID(auth.ID, "prompt-cache", "raw-cache")
				if codexSessionHeaderValue(gotHeaders) != want || strings.Contains(string(gotBody), "raw-body-") || strings.Contains(string(gotBody), "raw-window") {
					t.Fatalf("confused envelope leaked body identities: %v %s", gotHeaders, gotBody)
				}
			} else if codexSessionHeaderValue(gotHeaders) != tt.wantSession || gotHeaders.Get("Thread-Id") != tt.wantThread || gotHeaders.Get("X-Codex-Window-Id") != tt.wantWindow || gotHeaders.Get("X-Client-Request-Id") != tt.wantRequest {
				t.Fatalf("final overrides lost: %v", gotHeaders)
			}
			if tt.model != "" && gotHeaders.Get("User-Agent") != "explicit-model-agent" {
				t.Fatalf("model user agent override lost: %v", gotHeaders)
			}
			if gjson.GetBytes(gotBody, "client_metadata.keep").String() != "value" {
				t.Fatalf("metadata lost: %s", gotBody)
			}
		})
	}
}

func TestCodexIdentityEnvelopeWebsocketPipeline(t *testing.T) {
	cfg := &config.Config{}
	auth := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "key"}}
	for _, key := range []string{"sEsSiOn-Id", "SeSsIoN_Id"} {
		source := http.Header{key: {"explicit-session"}, "tHrEaD-iD": {"explicit-thread"}, "x-CoDeX-WiNdOw-Id": {"explicit-window"}, "x-client-request-id": {"explicit-request"}}
		opts := cliproxyexecutor.Options{Headers: source}
		headers := applyCodexWebsocketHeaders(context.Background(), nil, auth, "key", cfg, source)
		body, err := completeCodexIdentityEnvelope(context.Background(), cfg, auth, headers, []byte(`{"input":"keep"}`), cliproxyexecutor.Request{}, opts, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		assertCodexIdentityEnvelope(t, headers, buildCodexWebsocketRequestBody(body))
		if headers["session_id"][0] != "explicit-session" || headerValueCaseInsensitive(headers, "Thread-Id") != "explicit-thread" || headerValueCaseInsensitive(headers, "X-Codex-Window-Id") != "explicit-window" {
			t.Fatalf("explicit websocket IDs lost: %v", headers)
		}
	}
	opts := cliproxyexecutor.Options{Headers: http.Header{"User-Agent": {"opencode Mac OS"}}, Metadata: map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: "ws-execution"}}
	for range 2 {
		headers := applyCodexWebsocketHeaders(context.Background(), nil, auth, "key", cfg, opts.Headers)
		body, err := completeCodexIdentityEnvelope(context.Background(), cfg, auth, headers, []byte(`{"input":"keep","client_metadata":{"session_id":"per-frame-session"}}`), cliproxyexecutor.Request{}, opts, nil, true)
		if err != nil {
			t.Fatal(err)
		}
		assertCodexIdentityEnvelope(t, headers, body)
		if codexSessionHeaderValue(headers) != helps.ProviderSessionUUID("codex", opts.Metadata) {
			t.Fatalf("execution metadata did not stabilize WS identity: %v", headers)
		}
	}
	opts.Metadata[cliproxyexecutor.ExecutionSessionMetadataKey] = []byte("ws-execution")
	headers := applyCodexWebsocketHeaders(context.Background(), nil, auth, "key", cfg, opts.Headers)
	body, err := completeCodexIdentityEnvelope(context.Background(), cfg, auth, headers, []byte(`{}`), cliproxyexecutor.Request{}, opts, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	assertCodexIdentityEnvelope(t, headers, body)
	if codexSessionHeaderValue(headers) != helps.ProviderSessionUUID("codex", map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: "ws-execution"}) {
		t.Fatalf("byte execution session was not normalized: %v", headers)
	}
}

func TestCodexIdentityEnvelopeHTTPInvalidMetadata(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, metadata := range []string{`[]`, `null`, `"bad"`} {
			t.Run(fmt.Sprintf("stream=%v/metadata=%s", stream, metadata), func(t *testing.T) {
				calls := make(chan struct{}, 1)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls <- struct{}{}
					w.WriteHeader(http.StatusInternalServerError)
				}))
				auth := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
				req := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(`{"input":"hello","client_metadata":` + metadata + `}`)}
				opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Stream: stream}
				exec := NewCodexExecutor(&config.Config{})
				var err error
				if stream {
					_, err = exec.ExecuteStream(context.Background(), auth, req, opts)
				} else {
					_, err = exec.Execute(context.Background(), auth, req, opts)
				}
				server.Close()
				if err == nil || !strings.Contains(err.Error(), "client_metadata must be a JSON object") || len(calls) != 0 {
					t.Fatalf("stream=%v: invalid metadata should fail before transport: err=%v calls=%d", stream, err, len(calls))
				}
				assertCodexIdentityRequestError(t, err)
			})
		}
	}
}

func assertCodexIdentityRequestError(t *testing.T, err error) {
	t.Helper()
	var requestErr cliproxyexecutor.RequestScopedError
	if !errors.As(err, &requestErr) || !requestErr.IsRequestScoped() {
		t.Fatalf("expected request-scoped error, got %T: %v", err, err)
	}
	var statusErr interface{ StatusCode() int }
	if !errors.As(err, &statusErr) || statusErr.StatusCode() != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400, got %T: %v", err, err)
	}
}

func TestCodexIdentityEnvelopeHTTPPromptCacheSessionAliases(t *testing.T) {
	const model = "identity-cache-alias-override"
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(model, "codex", []*registry.ModelInfo{{ID: model, Config: &registry.ModelConfig{OverrideHeader: map[string]string{"Session_id": "model-session"}}}})
	t.Cleanup(func() { reg.UnregisterClient(model) })
	for _, stream := range []bool{false, true} {
		for _, alias := range []string{"Session-Id", "Session_id", "sEsSiOn_Id"} {
			for _, override := range []string{"client", "auth", "model", "confuse"} {
				t.Run(fmt.Sprintf("stream=%v/%s/%s", stream, alias, override), func(t *testing.T) {
					var headers http.Header
					var body []byte
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						headers = r.Header.Clone()
						body, _ = io.ReadAll(r.Body)
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n")
					}))
					defer server.Close()
					auth := &cliproxyauth.Auth{ID: "alias-auth", Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
					cfg := &config.Config{}
					modelName, want := "gpt-5.4", "client-a"
					if override != "client" {
						auth.Attributes["header:Session_id"] = "auth-session"
						want = "auth-session"
					}
					if override == "model" || override == "confuse" {
						modelName, want = model, "model-session"
					}
					if override == "confuse" {
						cfg.Codex.IdentityConfuse = true
						cfg.Routing.SessionAffinity = true
						want = codexIdentityConfuseUUID(auth.ID, "prompt-cache", "cache-a")
					}
					req := cliproxyexecutor.Request{Model: modelName, Payload: []byte(`{"input":"hello","prompt_cache_key":"cache-a"}`)}
					opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Headers: http.Header{alias: {"client-a"}}, Stream: stream}
					exec := NewCodexExecutor(cfg)
					if stream {
						result, err := exec.ExecuteStream(context.Background(), auth, req, opts)
						if err != nil {
							t.Fatal(err)
						}
						for chunk := range result.Chunks {
							if chunk.Err != nil {
								t.Fatal(chunk.Err)
							}
						}
					} else if _, err := exec.Execute(context.Background(), auth, req, opts); err != nil {
						t.Fatal(err)
					}
					assertCodexIdentityEnvelope(t, headers, body)
					if got := codexSessionHeaderValue(headers); got != want {
						t.Fatalf("final session = %q, want %q", got, want)
					}
				})
			}
		}
	}
}

func TestCodexIdentityEnvelopeHTTPHeaderAliases(t *testing.T) {
	auth := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "key"}}
	for _, key := range []string{"sEsSiOn-Id", "sEsSiOn_Id"} {
		source := http.Header{key: {"client-session"}, "tHrEaD-iD": {"client-thread"}, "x-CoDeX-WiNdOw-Id": {"client-window"}, "x-client-request-id": {"client-request"}}
		req, err := http.NewRequest(http.MethodPost, "http://example.test/responses", nil)
		if err != nil {
			t.Fatal(err)
		}
		applyCodexHeaders(req, auth, "key", true, &config.Config{}, source)
		body, err := completeCodexIdentityEnvelope(context.Background(), &config.Config{}, auth, req.Header, []byte(`{}`), cliproxyexecutor.Request{}, cliproxyexecutor.Options{Headers: source}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		assertCodexIdentityEnvelope(t, req.Header, body)
		if codexSessionHeaderValue(req.Header) != "client-session" || headerValueCaseInsensitive(req.Header, "Thread-Id") != "client-thread" || headerValueCaseInsensitive(req.Header, "X-Client-Request-Id") != "client-request" {
			t.Fatalf("case-insensitive aliases not preserved: %v", req.Header)
		}
	}
}

func TestCodexIdentityEnvelopeModelOverrideKeepsStableSession(t *testing.T) {
	const model = "identity-model-without-session-override"
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(model, "codex", []*registry.ModelInfo{{ID: model, Config: &registry.ModelConfig{OverrideHeader: map[string]string{"X-Test-Model": "keep"}}}})
	t.Cleanup(func() { reg.UnregisterClient(model) })
	requests := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- codexSessionHeaderValue(r.Header)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"output\":[]}}\n\n")
	}))
	defer server.Close()
	auth := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
	for range 2 {
		_, err := NewCodexExecutor(&config.Config{}).Execute(context.Background(), auth, cliproxyexecutor.Request{Model: model, Payload: []byte(`{"input":"hello"}`)}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Headers: http.Header{"X-Session-Id": {"same-session"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if a, b := <-requests, <-requests; a != b {
		t.Fatalf("unrelated model override randomized session: %q != %q", a, b)
	}
}

func TestCodexIdentityEnvelopeSessionOverrideAliases(t *testing.T) {
	const model = "identity-underscore-session-override"
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(model, "codex", []*registry.ModelInfo{{ID: model, Config: &registry.ModelConfig{OverrideHeader: map[string]string{"Session_id": "model-session"}}}})
	t.Cleanup(func() { reg.UnregisterClient(model) })
	auth := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "key", "header:Session_id": "auth-session"}}
	req, err := http.NewRequest(http.MethodPost, "http://example.test/responses", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Session-Id", "cache-session")
	applyCodexHeaders(req, auth, "key", true, &config.Config{})
	applyCodexIdentityAuthSession(context.Background(), &config.Config{}, auth, req.Header, nil)
	if got := codexSessionHeaderValue(req.Header); got != "auth-session" {
		t.Fatalf("auth session override lost to cache alias: %q", got)
	}
	applyModelHeaderOverrides(req.Header, model, true)
	if got := codexSessionHeaderValue(req.Header); got != "model-session" {
		t.Fatalf("model session override lost to existing alias: %q", got)
	}
}

func TestCodexIdentityEnvelopeWebsocketReuse(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "Execute"
		if stream {
			name = "ExecuteStream"
		}
		t.Run(name, func(t *testing.T) {
			type captured struct {
				headers http.Header
				body    []byte
			}
			requests := make(chan captured, 2)
			handshakes := make(chan struct{}, 2)
			upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					t.Error(err)
					return
				}
				defer func() { _ = conn.Close() }()
				handshakes <- struct{}{}
				for {
					_, body, errRead := conn.ReadMessage()
					if errRead != nil {
						return
					}
					requests <- captured{r.Header.Clone(), body}
					if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_ws","status":"completed","output":[]}}`)); errWrite != nil {
						t.Error(errWrite)
						return
					}
				}
			}))
			defer server.Close()
			exec := NewCodexWebsocketsExecutor(&config.Config{})
			const executionID = "identity-envelope-ws-reuse"
			defer exec.CloseExecutionSession(executionID)
			auth := &cliproxyauth.Auth{ID: "ws-identity-auth", Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Stream: stream, Headers: http.Header{"User-Agent": {"opencode Mac OS"}}, Metadata: map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: []byte(executionID)}}
			for range 2 {
				req := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(`{"input":"keep input","client_metadata":{"other":true}}`)}
				if stream {
					result, err := exec.ExecuteStream(context.Background(), auth, req, opts)
					if err != nil {
						t.Fatal(err)
					}
					for chunk := range result.Chunks {
						if chunk.Err != nil {
							t.Fatal(chunk.Err)
						}
					}
				} else if _, err := exec.Execute(context.Background(), auth, req, opts); err != nil {
					t.Fatal(err)
				}
				got := <-requests
				assertCodexIdentityEnvelope(t, got.headers, got.body)
				want := helps.ProviderSessionUUID("codex", map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: executionID})
				if codexSessionHeaderValue(got.headers) != want || gjson.GetBytes(got.body, "type").String() != "response.create" || !gjson.GetBytes(got.body, "client_metadata.other").Bool() {
					t.Fatalf("reused websocket envelope mismatch: %v %s", got.headers, got.body)
				}
			}
			if len(handshakes) != 1 {
				t.Fatalf("handshake count = %d, want 1", len(handshakes))
			}
		})
	}
}

func TestCodexIdentityEnvelopeWebsocketIdentityBoundary(t *testing.T) {
	const threadModel = "identity-ws-thread-override"
	const windowModel = "identity-ws-window-override"
	reg := registry.GetGlobalRegistry()
	for model, headers := range map[string]map[string]string{
		threadModel: {"Thread-Id": "changed-thread"},
		windowModel: {"X-Codex-Window-Id": "changed-window"},
	} {
		reg.RegisterClient(model, "codex", []*registry.ModelInfo{{ID: model, Config: &registry.ModelConfig{OverrideHeader: headers}}})
		t.Cleanup(func() { reg.UnregisterClient(model) })
	}
	for _, stream := range []bool{false, true} {
		for _, required := range []bool{false, true} {
			for _, change := range []string{"cache", "thread", "window"} {
				t.Run(fmt.Sprintf("stream=%v/required=%v/%s", stream, required, change), func(t *testing.T) {
					type captured struct {
						headers http.Header
						body    []byte
					}
					requests := make(chan captured, 4)
					handshakes := make(chan struct{}, 4)
					upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						conn, err := upgrader.Upgrade(w, r, nil)
						if err != nil {
							t.Error(err)
							return
						}
						defer func() { _ = conn.Close() }()
						handshakes <- struct{}{}
						for {
							_, body, errRead := conn.ReadMessage()
							if errRead != nil {
								return
							}
							requests <- captured{r.Header.Clone(), body}
							if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_ws","status":"completed","output":[]}}`)); errWrite != nil {
								t.Error(errWrite)
								return
							}
						}
					}))
					defer server.Close()
					exec := NewCodexWebsocketsExecutor(&config.Config{})
					executionID := t.Name()
					defer exec.CloseExecutionSession(executionID)
					defer exec.CloseExecutionSession(executionID + "-new")
					auth := &cliproxyauth.Auth{ID: "identity-boundary-auth", Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
					opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Stream: stream, Headers: http.Header{"X-Client-Request-Id": {"request-a"}}, Metadata: map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: executionID}}
					call := func(ctx context.Context, req cliproxyexecutor.Request) error {
						if !stream {
							_, err := exec.Execute(ctx, auth, req, opts)
							return err
						}
						result, err := exec.ExecuteStream(ctx, auth, req, opts)
						if err != nil {
							return err
						}
						for chunk := range result.Chunks {
							if chunk.Err != nil {
								return chunk.Err
							}
						}
						return nil
					}
					first := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(`{"input":"first","prompt_cache_key":"cache-a"}`)}
					if err := call(context.Background(), first); err != nil {
						t.Fatal(err)
					}
					got := <-requests
					assertCodexIdentityEnvelope(t, got.headers, got.body)
					changed := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(`{"previous_response_id":"resp_ws","input":"incremental","prompt_cache_key":"cache-a"}`)}
					switch change {
					case "cache":
						changed.Payload = []byte(`{"previous_response_id":"resp_ws","input":"incremental","prompt_cache_key":"cache-b"}`)
					case "thread":
						changed.Model = threadModel
					case "window":
						changed.Model = windowModel
					}
					ctx := cliproxyexecutor.WithUpstreamAttemptTracker(context.Background())
					if required {
						ctx = cliproxyexecutor.WithRequiredUpstreamWebsocket(ctx)
					}
					assertCodexIdentityRequestError(t, call(ctx, changed))
					if cliproxyexecutor.UpstreamAttempted(ctx) {
						t.Fatal("identity mismatch marked an upstream attempt")
					}
					if len(requests) != 0 || len(handshakes) != 1 {
						t.Fatalf("identity change reached upstream: frames=%d handshakes=%d", len(requests), len(handshakes))
					}
					corrected := changed
					corrected.Model = first.Model
					corrected.Payload = []byte(`{"previous_response_id":"resp_ws","input":"incremental","prompt_cache_key":"cache-a"}`)
					opts.Headers.Set("X-Client-Request-Id", "request-b")
					if err := call(ctx, corrected); err != nil {
						t.Fatal(err)
					}
					got = <-requests
					assertCodexIdentityEnvelope(t, got.headers, got.body)
					if gjson.GetBytes(got.body, "previous_response_id").String() != "resp_ws" || len(handshakes) != 1 {
						t.Fatalf("corrected incremental request did not reuse connection: %s", got.body)
					}
					opts.Metadata[cliproxyexecutor.ExecutionSessionMetadataKey] = executionID + "-new"
					changed.Payload = []byte(`{"input":"new conversation","prompt_cache_key":"cache-b"}`)
					if err := call(context.Background(), changed); err != nil {
						t.Fatal(err)
					}
					got = <-requests
					assertCodexIdentityEnvelope(t, got.headers, got.body)
					if codexSessionHeaderValue(got.headers) != "cache-b" || len(handshakes) != 2 {
						t.Fatalf("new execution did not establish changed identity: %v", got.headers)
					}
					if change == "thread" && got.headers.Get("Thread-Id") != "changed-thread" {
						t.Fatal("thread override lost")
					}
					if change == "window" && got.headers.Get("X-Codex-Window-Id") != "changed-window" {
						t.Fatal("window override lost")
					}
				})
			}
		}
	}
}

func TestCodexIdentityEnvelopeWebsocketExcludedAndLegacySessions(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, mode := range []string{"disabled", "oauth", "nil-config", "legacy-session"} {
			t.Run(fmt.Sprintf("stream=%v/%s", stream, mode), func(t *testing.T) {
				type captured struct {
					headers http.Header
					body    []byte
				}
				requests := make(chan captured, 2)
				handshakes := make(chan struct{}, 2)
				upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					conn, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						t.Error(err)
						return
					}
					defer func() { _ = conn.Close() }()
					handshakes <- struct{}{}
					for {
						_, body, errRead := conn.ReadMessage()
						if errRead != nil {
							return
						}
						requests <- captured{r.Header.Clone(), body}
						if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"response.completed","response":{"id":"resp_ws","status":"completed","output":[]}}`)); errWrite != nil {
							t.Error(errWrite)
							return
						}
					}
				}))
				defer server.Close()
				cfg := &config.Config{Codex: config.CodexConfig{DisableCodexCloaking: true}}
				auth := &cliproxyauth.Auth{ID: "excluded-ws-auth", Provider: "codex", Attributes: map[string]string{"api_key": "key", "base_url": server.URL}}
				switch mode {
				case "nil-config":
					cfg = nil
				case "oauth":
					cfg.Codex.DisableCodexCloaking = false
					auth.Attributes[cliproxyauth.AttributeAuthKind] = cliproxyauth.AuthKindOAuth
				}
				exec := NewCodexWebsocketsExecutor(cfg)
				defer exec.CloseExecutionSession(t.Name())
				opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Stream: stream, Metadata: map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: t.Name()}}
				for i, cacheKey := range []string{"cache-a", "cache-b"} {
					if mode == "legacy-session" && i == 1 {
						cfg.Codex.DisableCodexCloaking = false
					}
					req := cliproxyexecutor.Request{Model: "gpt-5.4", Payload: []byte(fmt.Sprintf(`{"input":"hello","prompt_cache_key":%q}`, cacheKey))}
					if stream {
						result, err := exec.ExecuteStream(context.Background(), auth, req, opts)
						if err != nil {
							t.Fatal(err)
						}
						for chunk := range result.Chunks {
							if chunk.Err != nil {
								t.Fatal(chunk.Err)
							}
						}
					} else if _, err := exec.Execute(context.Background(), auth, req, opts); err != nil {
						t.Fatal(err)
					}
					got := <-requests
					if gjson.GetBytes(got.body, "prompt_cache_key").String() != cacheKey {
						t.Fatalf("cache key changed: %s", got.body)
					}
					if mode != "legacy-session" && gjson.GetBytes(got.body, "client_metadata").Exists() {
						t.Fatalf("excluded request gained metadata: %s", got.body)
					}
					if codexSessionHeaderValue(got.headers) != "cache-a" || len(handshakes) != 1 {
						t.Fatalf("excluded/legacy connection was not reused: %v", got.headers)
					}
				}
			})
		}
	}
}

func assertCodexIdentityEnvelope(t *testing.T, headers http.Header, body []byte) {
	t.Helper()
	for path, value := range map[string]string{
		"session_id":        codexSessionHeaderValue(headers),
		"thread_id":         headers.Get("Thread-Id"),
		"x-codex-window-id": headers.Get("X-Codex-Window-Id"),
	} {
		if value == "" || gjson.GetBytes(body, "client_metadata."+path).String() != value {
			t.Fatalf("identity %s is missing/inconsistent: headers=%v body=%s", path, headers, body)
		}
	}
	if headers.Get("X-Client-Request-Id") == "" {
		t.Fatal("missing request ID")
	}
}
