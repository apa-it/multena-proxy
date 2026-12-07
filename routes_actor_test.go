package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const actorAlertTokenHeader = "X-Multena-Alert"

func actorTestToken() OAuthToken {
	return OAuthToken{
		PreferredUsername: "user",
		Email:             "user@example.com",
	}
}

const actorTokenIdentityB64 = "dXNlcnVzZXJAZXhhbXBsZS5jb20=" // base64("useruser@example.com")

// alertApp enables the alert feature so that alert-token requests are
// recognised by isAlertTokenRequest.
func alertApp(app *App) *App {
	app.Cfg.Alert = AlertConfig{Enabled: true, TokenHeader: actorAlertTokenHeader}
	return app
}

// alertRequest returns a request arriving via the alert-token path
// (no Authorization header, alert token header present).
func alertRequest() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(actorAlertTokenHeader, "alert-token")
	return req
}

// interactiveRequest returns a request arriving via the normal OAuth
// Authorization-Bearer path, which must never use header-derived identities.
func interactiveRequest() *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer some-oauth-token")
	return req
}

func decodeActor(t *testing.T, v string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(v)
	require.NoError(t, err)
	return string(b)
}

func TestSetActorHeaderLogQL_RuleUidOverridesTokenIdentity(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "abc123")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))

	got := req.Header.Get("X-Loki-Actor-Path")
	assert.NotEqual(t, actorTokenIdentityB64, got)
	assert.Equal(t, "abc123", decodeActor(t, got))
}

func TestSetActorHeaderLogQL_NoSourceHeaderFallsBackToToken(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid", "X-Dashboard-Uid"},
	}}})
	req := alertRequest()

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Equal(t, actorTokenIdentityB64, req.Header.Get("X-Loki-Actor-Path"))
}

func TestSetActorHeaderLogQL_NoSourcesConfiguredKeepsLegacyBehavior(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{ActorHeader: "X-Loki-Actor-Path"}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "abc123")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Equal(t, actorTokenIdentityB64, req.Header.Get("X-Loki-Actor-Path"))
}

func TestSetActorHeaderLogQL_FirstSourceInPriorityOrderWins(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid", "X-Dashboard-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Dashboard-Uid", "dash")
	req.Header.Set("X-Rule-Uid", "rule")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Equal(t, "rule", decodeActor(t, req.Header.Get("X-Loki-Actor-Path")))
}

func TestSetActorHeaderLogQL_EmptyOrUnusableSourceIsSkipped(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid", "X-Dashboard-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "|||\r\n")
	req.Header.Set("X-Dashboard-Uid", "dash")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Equal(t, "dash", decodeActor(t, req.Header.Get("X-Loki-Actor-Path")))
}

func TestSetActorHeaderLogQL_ManipulatedValueIsSanitized(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "evil|extra-level\r\nX-Injected: 1\x00")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	got := decodeActor(t, req.Header.Get("X-Loki-Actor-Path"))
	assert.Equal(t, "evilextra-levelX-Injected: 1", got)
	assert.NotContains(t, got, "|")
	assert.NotContains(t, got, "\r")
	assert.NotContains(t, got, "\n")
}

func TestSetActorHeaderLogQL_OversizedValueIsTruncated(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", strings.Repeat("a", 500))

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	got := decodeActor(t, req.Header.Get("X-Loki-Actor-Path"))
	assert.Len(t, got, actorValueMaxLen)
}

func TestSetActorHeaderPromQL_RuleUidOverridesTokenIdentity(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Thanos: ThanosConfig{
		ActorHeader:        "X-Actor",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "promrule")

	require.NoError(t, setActorHeaderPromQL(req, actorTestToken(), app))
	got := req.Header.Get("X-Actor")
	assert.NotEqual(t, actorTokenIdentityB64, got)
	assert.Equal(t, "promrule", decodeActor(t, got))
}

func TestSetActorHeaderPromQL_NoSourceHeaderFallsBackToToken(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Thanos: ThanosConfig{
		ActorHeader:        "X-Actor",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()

	require.NoError(t, setActorHeaderPromQL(req, actorTestToken(), app))
	assert.Equal(t, actorTokenIdentityB64, req.Header.Get("X-Actor"))
}

func TestSetActorHeaderPromQL_ManipulatedValueIsSanitized(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Thanos: ThanosConfig{
		ActorHeader:        "X-Actor",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "a|b\nc")

	require.NoError(t, setActorHeaderPromQL(req, actorTestToken(), app))
	assert.Equal(t, "abc", decodeActor(t, req.Header.Get("X-Actor")))
}

// Regression: an interactive user with a Bearer token must not be able to
// pick a fairness bucket by sending a source header (bucket hijack).
func TestSetActorHeaderLogQL_InteractiveTokenIgnoresSourceHeaders(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := interactiveRequest()
	req.Header.Set("X-Rule-Uid", "foreign-bucket")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Equal(t, actorTokenIdentityB64, req.Header.Get("X-Loki-Actor-Path"))
}

func TestSetActorHeaderPromQL_InteractiveTokenIgnoresSourceHeaders(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Thanos: ThanosConfig{
		ActorHeader:        "X-Actor",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := interactiveRequest()
	req.Header.Set("X-Rule-Uid", "foreign-bucket")

	require.NoError(t, setActorHeaderPromQL(req, actorTestToken(), app))
	assert.Equal(t, actorTokenIdentityB64, req.Header.Get("X-Actor"))
}

// Regression: an Authorization header takes precedence over the alert token
// header, so such a request is not an alert-path request even if the alert
// header is also present.
func TestSetActorHeaderLogQL_AuthorizationWithAlertHeaderIsInteractive(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeader:        "X-Loki-Actor-Path",
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := interactiveRequest()
	req.Header.Set(actorAlertTokenHeader, "alert-token")
	req.Header.Set("X-Rule-Uid", "foreign-bucket")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Equal(t, actorTokenIdentityB64, req.Header.Get("X-Loki-Actor-Path"))
}

func TestSetActorHeader_NoHeaderConfiguredDoesNothing(t *testing.T) {
	app := alertApp(&App{Cfg: &Config{Loki: LokiConfig{
		ActorHeaderSources: []string{"X-Rule-Uid"},
	}}})
	req := alertRequest()
	req.Header.Set("X-Rule-Uid", "abc")

	require.NoError(t, setActorHeaderLogQL(req, actorTestToken(), app))
	assert.Empty(t, req.Header.Get("X-Loki-Actor-Path"))
}

func TestIsAlertTokenRequest(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		setAuth bool
		setTok  bool
		want    bool
	}{
		{"alert header only, enabled", true, false, true, true},
		{"alert header but feature disabled", false, false, true, false},
		{"no alert header", true, false, false, false},
		{"alert header plus Authorization", true, true, true, false},
		{"Authorization only", true, true, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			app := &App{Cfg: &Config{Alert: AlertConfig{Enabled: tc.enabled, TokenHeader: actorAlertTokenHeader}}}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.setAuth {
				req.Header.Set("Authorization", "Bearer x")
			}
			if tc.setTok {
				req.Header.Set(actorAlertTokenHeader, "alert-token")
			}
			assert.Equal(t, tc.want, isAlertTokenRequest(req, app))
		})
	}
}

func TestSanitizeActorValue(t *testing.T) {
	assert.Equal(t, "", sanitizeActorValue(""))
	assert.Equal(t, "", sanitizeActorValue(" | \t\r\n "))
	assert.Equal(t, "rule-uid_1", sanitizeActorValue(" rule-uid_1 "))

	// Multi-byte runes must not be cut in the middle.
	long := strings.Repeat("ä", 100) // 200 bytes
	got := sanitizeActorValue(long)
	assert.LessOrEqual(t, len(got), actorValueMaxLen)
	assert.True(t, utf8.ValidString(got))
}
