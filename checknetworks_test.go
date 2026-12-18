// Runs in the release build (#5709), against a stand-in for the API on a
// local port: nothing here reaches Check Networks. `go test ./...`.
package checknetworks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type standIn struct {
	mu     sync.Mutex
	tokens int
	writes map[string]int
}

func (s *standIn) handler(w http.ResponseWriter, r *http.Request) {
	send := func(status int, body any, headers map[string]string) {
		w.Header().Set("Content-Type", "application/json")
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)

	s.mu.Lock()
	defer s.mu.Unlock()

	if r.Method == http.MethodPost && r.URL.Path == "/v2/oauth/token" {
		if body["grant_type"] != "client_credentials" || body["client_id"] != "test-client" || body["client_secret"] != "cn_test_secret" {
			send(401, map[string]string{"error": "invalid_client", "error_description": "Client authentication failed"}, nil)
			return
		}
		s.tokens++
		scope, _ := body["scope"].(string)
		send(200, map[string]any{"token_type": "Bearer", "expires_in": 3600, "access_token": fmt.Sprintf("tok-%d", s.tokens), "scope": scope}, nil)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer tok-") {
		send(401, map[string]string{"code": "unauthenticated", "reason": "No valid access token.", "messageId": "m-1"}, nil)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v2/ping" {
		send(200, map[string]any{"result": map[string]any{
			"keyId": "key-1", "name": "Test key", "scopes": []string{"account:read"}, "accountId": "acc-1",
			"ip": "127.0.0.1", "ipAllowlistActive": false, "environment": "sandbox", "tokenExpiresAt": "2030-01-01T00:00:00Z",
			// A field this client does not know yet: ignored, as the API's versioning promises.
			"addedLater": true,
		}}, nil)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v2/test/write" {
		key := r.Header.Get("Idempotency-Key")
		count := s.writes[key]
		s.writes[key] = count + 1
		if key != "" && count == 0 {
			send(429, map[string]string{"code": "rate_limited", "reason": "Too many requests.", "messageId": "m-2"}, map[string]string{"Retry-After": "0"})
			return
		}
		send(201, map[string]any{"result": map[string]any{"idempotencyKey": key, "attempts": count + 1, "body": string(raw)}}, nil)
		return
	}
	send(404, map[string]string{"code": "not_found", "reason": "No such path.", "messageId": "m-3"}, nil)
}

func start(t *testing.T) (*standIn, string) {
	t.Helper()
	s := &standIn{writes: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(server.Close)
	return s, server.URL + "/v2"
}

func client(t *testing.T, baseURL, secret string) *Client {
	t.Helper()
	cn, err := NewClient(Options{ClientID: "test-client", ClientSecret: secret, Scope: []string{"account:read"}, BaseURL: baseURL})
	if err != nil {
		t.Fatal(err)
	}
	return cn
}

func TestFetchesATokenAndCallsPingWithIt(t *testing.T) {
	s, baseURL := start(t)
	cn := client(t, baseURL, "cn_test_secret")

	ping, resp, err := cn.AuthenticationAPI.Ping(context.Background()).Execute()

	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || ping.Result.AccountId != "acc-1" || ping.Result.Environment != "sandbox" {
		t.Fatalf("unexpected ping: %d %+v", resp.StatusCode, ping.Result)
	}
	if got := cn.Tokens.Scopes(); len(got) != 1 || got[0] != "account:read" {
		t.Fatalf("scopes = %v", got)
	}
	if s.tokens != 1 {
		t.Fatalf("tokens fetched = %d, want 1", s.tokens)
	}
}

func TestKeepsOneTokenAcrossCallsUntilItIsDue(t *testing.T) {
	s, baseURL := start(t)
	cn := client(t, baseURL, "cn_test_secret")

	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = cn.AuthenticationAPI.Ping(context.Background()).Execute()
		}()
	}
	wg.Wait()
	_, _, _ = cn.AuthenticationAPI.Ping(context.Background()).Execute()

	if s.tokens != 1 {
		t.Fatalf("tokens fetched = %d, want 1", s.tokens)
	}
}

func TestKeysAWriteAndRetriesItAfterRetryAfterWithTheSameKey(t *testing.T) {
	_, baseURL := start(t)
	cn := client(t, baseURL, "cn_test_secret")

	req, _ := http.NewRequest(http.MethodPost, baseURL+"/test/write", strings.NewReader(`{"x":1}`))
	resp, err := cn.GetConfig().HTTPClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var data struct {
		Result struct {
			IdempotencyKey string `json:"idempotencyKey"`
			Attempts       int    `json:"attempts"`
			Body           string `json:"body"`
		} `json:"result"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&data)

	if resp.StatusCode != 201 || data.Result.Attempts != 2 || data.Result.Body != `{"x":1}` {
		t.Fatalf("unexpected write: %d %+v", resp.StatusCode, data.Result)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(data.Result.IdempotencyKey) {
		t.Fatalf("idempotency key = %q", data.Result.IdempotencyKey)
	}
}

func TestFetchesANewTokenOnceAfterA401(t *testing.T) {
	s, baseURL := start(t)
	cn := client(t, baseURL, "cn_test_secret")
	if _, err := cn.Tokens.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A token the server no longer takes.
	cn.Tokens.mu.Lock()
	cn.Tokens.token = "revoked"
	cn.Tokens.mu.Unlock()

	_, resp, err := cn.AuthenticationAPI.Ping(context.Background()).Execute()

	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("ping after a 401: %v %v", resp, err)
	}
	if s.tokens != 2 {
		t.Fatalf("tokens fetched = %d, want 2", s.tokens)
	}
}

func TestSaysWhyATokenWasRefused(t *testing.T) {
	_, baseURL := start(t)

	_, err := client(t, baseURL, "cn_test_wrong").Tokens.Token(context.Background())

	var authErr *AuthError
	if !errors.As(err, &authErr) || authErr.Status != 401 || !strings.Contains(authErr.Error(), "invalid_client") {
		t.Fatalf("err = %v", err)
	}
}

func TestPicksTheBaseURLFromTheSecret(t *testing.T) {
	for secret, want := range map[string]string{"cn_test_x": SandboxBaseURL, "cn_live_x": ProductionBaseURL} {
		cn, err := NewClient(Options{ClientID: "id", ClientSecret: secret})
		if err != nil {
			t.Fatal(err)
		}
		if cn.Tokens.TokenURL != want+"/oauth/token" || cn.GetConfig().Servers[0].URL != want {
			t.Fatalf("%s: token URL %s, server %s", secret, cn.Tokens.TokenURL, cn.GetConfig().Servers[0].URL)
		}
	}
	if _, err := NewClient(Options{ClientID: "id", ClientSecret: "other"}); err == nil {
		t.Fatal("a secret that names no environment needs BaseURL")
	}
}

func TestReadsRetryAfterAsSecondsOrADate(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := map[string]time.Duration{
		"5":                             5 * time.Second,
		"Tue, 01 Jan 2030 00:00:30 GMT": 30 * time.Second,
		"Mon, 31 Dec 2029 23:00:00 GMT": 0,
	}
	for value, want := range cases {
		got, ok := RetryAfter(&http.Response{Header: http.Header{"Retry-After": {value}}}, now)
		if !ok || got != want {
			t.Fatalf("%q: %v %v, want %v", value, got, ok, want)
		}
	}
	if _, ok := RetryAfter(&http.Response{Header: http.Header{"Retry-After": {"soon"}}}, now); ok {
		t.Fatal("an unreadable Retry-After is not waited")
	}
}

// The API adds values and fields within v2 (#5715). An enum value this client
// does not list is kept as the string it is, and a oneOf whose answer gained
// a field still finds its schema.
func TestAnEnumValueAddedLaterIsKept(t *testing.T) {
	var req PatchWebhookRequest
	if err := json.Unmarshal([]byte(`{"events":["ticket.created","added.later"]}`), &req); err != nil {
		t.Fatal(err)
	}
	if len(req.Events) != 2 || req.Events[1] != "added.later" {
		t.Fatalf("events = %v", req.Events)
	}
}

// OpticommCarrierError has no required field, so it takes any answer too; the
// oneOf keeps the schema that knew the most of it. Booking an appointment's 400
// is such a oneOf (the static IP call's was, until #5774 stopped it reaching
// Opticomm).
func TestAOneOfFindsItsSchemaWithOrWithoutAFieldAddedLater(t *testing.T) {
	for _, body := range []string{
		`{"error":{"status":400,"code":"validation_failed","reason":"The given data was invalid.","messageId":"m-1"}}`,
		`{"error":{"status":400,"code":"validation_failed","reason":"The given data was invalid.","messageId":"m-1"},"addedLater":true}`,
	} {
		var got PostOpticommAppointments400Response
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if got.Error == nil || got.Error.Error.Code != "validation_failed" || got.OpticommCarrierError != nil {
			t.Fatalf("%s: decoded as %+v", body, got.GetActualInstance())
		}
	}
}
