// The official Go client for the Check Networks API.
//
//	cn, err := checknetworks.NewClient(checknetworks.Options{
//		ClientID:     os.Getenv("CN_CLIENT_ID"),
//		ClientSecret: os.Getenv("CN_CLIENT_SECRET"),
//		Scope:        []string{"account:read"},
//	})
//	ping, _, err := cn.AuthenticationAPI.Ping(ctx).Execute()
//
// Hand-written. The API services and models beside it are generated from the
// OpenAPI document by openapi-generator; this file signs every call in, keys
// every write and waits out a Retry-After.
package checknetworks

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ProductionBaseURL is the API in production: every call runs against your real account.
	ProductionBaseURL = "https://api.checknetworks.tools/v2"
	// SandboxBaseURL is the sandbox, where nothing reaches a carrier.
	SandboxBaseURL = "https://api.checknetworks.dev/v2"
)

// Options configures NewClient. Only ClientID and ClientSecret are required.
type Options struct {
	ClientID     string
	ClientSecret string
	// Scope is the scopes the token needs; it carries no others.
	Scope []string
	// BaseURL defaults from the secret: cn_test_ is the sandbox, cn_live_ production.
	BaseURL string
	// MaxRetries is how many times one call waits out a Retry-After. Zero is
	// the default, 2; a negative number is none.
	MaxRetries int
	// MaxRetryWait is the longest Retry-After worth waiting; a longer one
	// returns the response to you. Zero is the default, 60 seconds.
	MaxRetryWait time.Duration
	// RefreshMargin is how long before expiry a new token is fetched. Zero is
	// the default, 60 seconds.
	RefreshMargin time.Duration
	// HTTPClient makes the calls; http.DefaultClient's transport when nil.
	HTTPClient *http.Client
}

// Client is the generated API client, every call of which goes through Transport.
type Client struct {
	*APIClient
	// Tokens holds the current access token.
	Tokens *TokenProvider
}

// NewClient returns a client whose every call is signed in, keyed and retried.
func NewClient(opts Options) (*Client, error) {
	if opts.ClientID == "" || opts.ClientSecret == "" {
		return nil, errors.New("checknetworks: ClientID and ClientSecret are required")
	}
	baseURL := strings.TrimRight(opts.BaseURL, "/")
	if baseURL == "" {
		switch {
		case strings.HasPrefix(opts.ClientSecret, "cn_test_"):
			baseURL = SandboxBaseURL
		case strings.HasPrefix(opts.ClientSecret, "cn_live_"):
			baseURL = ProductionBaseURL
		default:
			return nil, errors.New("checknetworks: set BaseURL: the secret starts with neither cn_test_ (sandbox) nor cn_live_ (production)")
		}
	}

	inner := http.DefaultTransport
	if opts.HTTPClient != nil && opts.HTTPClient.Transport != nil {
		inner = opts.HTTPClient.Transport
	}
	tokens := &TokenProvider{
		TokenURL:      baseURL + "/oauth/token",
		ClientID:      opts.ClientID,
		ClientSecret:  opts.ClientSecret,
		Scope:         strings.Join(opts.Scope, " "),
		RefreshMargin: opts.RefreshMargin,
		HTTPClient:    &http.Client{Transport: inner},
	}

	httpClient := &http.Client{Transport: &Transport{
		Tokens:       tokens,
		Base:         inner,
		MaxRetries:   opts.MaxRetries,
		MaxRetryWait: opts.MaxRetryWait,
	}}
	if opts.HTTPClient != nil {
		httpClient.Timeout = opts.HTTPClient.Timeout
		httpClient.Jar = opts.HTTPClient.Jar
		httpClient.CheckRedirect = opts.HTTPClient.CheckRedirect
	}

	cfg := NewConfiguration()
	cfg.Servers = ServerConfigurations{{URL: baseURL}}
	cfg.HTTPClient = httpClient
	return &Client{APIClient: NewAPIClient(cfg), Tokens: tokens}, nil
}

// AuthError is POST /oauth/token refusing the credentials. Body is the OAuth2
// error (invalid_client, unsupported_grant_type) or, for a 403 such as
// ip_not_allowed, the API's own error body.
type AuthError struct {
	Status int
	Body   string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("Check Networks refused the token request (%d): %s", e.Status, e.Body)
}

// TokenProvider holds the current access token, and fetches a new one when it
// is due. A token lasts an hour; asking for one per call would run into POST
// /oauth/token's own limit of 30 a minute.
type TokenProvider struct {
	TokenURL      string
	ClientID      string
	ClientSecret  string
	Scope         string
	RefreshMargin time.Duration
	HTTPClient    *http.Client

	mu        sync.Mutex
	token     string
	expiresAt time.Time
	scopes    []string
}

// Token is the current token, fetching a new one when it is missing or about
// to expire. One fetch however many calls are waiting on it.
func (p *TokenProvider) Token(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	margin := p.RefreshMargin
	if margin == 0 {
		margin = 60 * time.Second
	}
	if p.token != "" && time.Now().Before(p.expiresAt.Add(-margin)) {
		return p.token, nil
	}
	return p.fetch(ctx)
}

// Scopes is the scopes the current token carries. It can be narrower than
// asked for: check it first when a call answers 403.
func (p *TokenProvider) Scopes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.scopes...)
}

// Invalidate drops the token, so the next call fetches a new one (after a 401).
func (p *TokenProvider) Invalidate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.token = ""
	p.expiresAt = time.Time{}
}

func (p *TokenProvider) fetch(ctx context.Context) (string, error) {
	body := map[string]string{
		"grant_type":    "client_credentials",
		"client_id":     p.ClientID,
		"client_secret": p.ClientSecret,
	}
	if p.Scope != "" {
		body["scope"] = p.Scope
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := p.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	var data struct {
		AccessToken *string  `json:"access_token"`
		ExpiresIn   *float64 `json:"expires_in"`
		Scope       *string  `json:"scope"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &data) != nil || data.AccessToken == nil {
		return "", &AuthError{Status: resp.StatusCode, Body: string(raw)}
	}
	expiresIn := 3600.0
	if data.ExpiresIn != nil {
		expiresIn = *data.ExpiresIn
	}
	p.token = *data.AccessToken
	p.expiresAt = time.Now().Add(time.Duration(expiresIn * float64(time.Second)))
	p.scopes = nil
	if data.Scope != nil {
		p.scopes = strings.Fields(*data.Scope)
	}
	return p.token, nil
}

// Transport is an http.RoundTripper that, for each request: adds an
// Idempotency-Key to a write that has none, so every retry reuses it; sends
// the current token; fetches a new token once on a 401; and waits out a 429,
// 503 or 409 with a Retry-After, up to MaxRetries times, unless it asks for
// more than MaxRetryWait, when the response comes back to you instead.
type Transport struct {
	Tokens *TokenProvider
	// Base makes the calls; http.DefaultTransport when nil.
	Base http.RoundTripper
	// MaxRetries: zero is the default, 2; a negative number is none.
	MaxRetries int
	// MaxRetryWait: zero is the default, 60 seconds.
	MaxRetryWait time.Duration
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	maxRetries := t.MaxRetries
	if maxRetries == 0 {
		maxRetries = 2
	} else if maxRetries < 0 {
		maxRetries = 0
	}
	maxWait := t.MaxRetryWait
	if maxWait == 0 {
		maxWait = 60 * time.Second
	}

	// The body is read once, so each attempt can send it again.
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
	}

	idempotencyKey := req.Header.Get("Idempotency-Key")
	if idempotencyKey == "" && isWrite(req.Method) {
		key, err := newUUID()
		if err != nil {
			return nil, err
		}
		idempotencyKey = key
	}

	ctx := req.Context()
	refreshed := false
	for attempt := 0; ; {
		token, err := t.Tokens.Token(ctx)
		if err != nil {
			return nil, err
		}
		// A RoundTripper must not change the request it is given.
		r := req.Clone(ctx)
		if body != nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		if idempotencyKey != "" {
			r.Header.Set("Idempotency-Key", idempotencyKey)
		}
		r.Header.Set("Authorization", "Bearer "+token)

		resp, err := base.RoundTrip(r)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode == http.StatusUnauthorized && !refreshed {
			refreshed = true
			drain(resp)
			t.Tokens.Invalidate()
			continue
		}
		if !retryStatus(resp.StatusCode) || attempt >= maxRetries {
			return resp, nil
		}
		wait, ok := RetryAfter(resp, time.Now())
		if !ok || wait > maxWait {
			return resp, nil
		}

		drain(resp)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		attempt++
	}
}

// RetryAfter is the response's Retry-After, as seconds or an HTTP date; false
// when it is absent or unreadable.
func RetryAfter(resp *http.Response, now time.Time) (time.Duration, bool) {
	value := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second, true
	}
	at, err := http.ParseTime(value)
	if err != nil {
		return 0, false
	}
	if wait := at.Sub(now); wait > 0 {
		return wait, true
	}
	return 0, true
}

// The writes that take an Idempotency-Key.
func isWrite(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// The statuses worth waiting out: 429 (a rate limit), 503 (busy) and 409
// idempotency_in_progress. A 409 for anything else carries no Retry-After,
// and is returned as it is.
func retryStatus(status int) bool {
	return status == http.StatusConflict || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
}

// A random (version 4) UUID.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// unknownFieldCount is how many fields a decoded model did not know: what it
// kept in its AdditionalProperties. A generated oneOf calls it to choose
// between schemas that all took the data (clients/templates/go, #5715).
func unknownFieldCount(model any) int {
	v := reflect.ValueOf(model)
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return 0
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0
	}
	f := v.FieldByName("AdditionalProperties")
	if !f.IsValid() || f.Kind() != reflect.Map {
		return 0
	}
	return f.Len()
}
