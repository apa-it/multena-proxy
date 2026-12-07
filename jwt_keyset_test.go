package main

import (
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUserKid  = "keycloak-kid"
	testAlertKid = "alert-kid"
	// legacyAlertIssuer is the iss value of the current static alert tokens (not a URL).
	legacyAlertIssuer = "APA-IT Hosting Linux - Multena JWT"
)

// jwksDocument renders pub as a single-key JWKS with the given kid and alg.
func jwksDocument(kid, alg string, pub *rsa.PublicKey) string {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	return fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"%s","alg":"%s","use":"sig","n":"%s","e":"%s"}]}`, kid, alg, n, e)
}

func serveJWKS(t *testing.T, doc string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, doc)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// newKeysetApp builds an App with two separate keysets: the user keyset serves
// userKey (kid testUserKid, RS256); the alert keyset serves alertKey (kid
// testAlertKid, alertAlg). Audience/issuer expectations are cleared.
func newKeysetApp(t *testing.T, userKey, alertKey *rsa.PrivateKey, alertAlg string) *App {
	t.Helper()
	app := &App{}
	app.WithConfig()
	app.Cfg.Web.JwksCertURL = serveJWKS(t, jwksDocument(testUserKid, "RS256", &userKey.PublicKey))
	app.Cfg.Web.ExpectedAudience = nil
	app.Cfg.Web.ExpectedIssuer = nil
	app.Cfg.Alert.Enabled = true
	app.Cfg.Alert.TokenHeader = "X-Multena-Alert"
	app.Cfg.Alert.CertURL = serveJWKS(t, jwksDocument(testAlertKid, alertAlg, &alertKey.PublicKey))
	app.Cfg.Alert.Cert = ""
	app.Cfg.Alert.ExpectedAudience = nil
	app.Cfg.Alert.ExpectedIssuer = nil
	app.WithJWKS()
	return app
}

// --- keyset separation: cross-path rejection --------------------------------

func TestKeyset_AlertTokenRejectedOnUserPath(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "RS256")

	tok := signTestToken(t, jwt.SigningMethodRS256, alertKey, validClaims(nil, legacyAlertIssuer), testAlertKid)
	_, _, err := parseJwtToken(tok, app)
	assert.Error(t, err, "a token signed by the alert key must not validate on the user path")
}

func TestKeyset_UserTokenRejectedOnAlertPath(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "RS256")

	tok := signTestToken(t, jwt.SigningMethodRS256, userKey, validClaims(testAudience, testIssuer), testUserKid)
	_, _, err := parseJwtTokenForPath(tok, app, alertPath)
	assert.Error(t, err, "a Keycloak-signed token must not validate on the alert path")
}

func TestKeyset_UserTokenAcceptedOnUserPath(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "RS256")

	tok := signTestToken(t, jwt.SigningMethodRS256, userKey, validClaims(testAudience, testIssuer), testUserKid)
	oauth, _, err := parseJwtToken(tok, app)
	require.NoError(t, err)
	assert.Equal(t, "user", oauth.PreferredUsername)
}

// Regression for the alert path: Vault-style RS256 alert tokens keep working.
func TestKeyset_AlertRS256Accepted(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "RS256")

	tok := signTestToken(t, jwt.SigningMethodRS256, alertKey, validClaims(nil, legacyAlertIssuer), testAlertKid)
	_, _, err := parseJwtTokenForPath(tok, app, alertPath)
	assert.NoError(t, err)
}

// Regression for the alert path: the static PS256 alert key keeps working
// during the transition (valid until 23.12./29.12.2026).
func TestKeyset_AlertPS256Accepted(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "PS256")

	tok := signTestToken(t, jwt.SigningMethodPS256, alertKey, validClaims(nil, legacyAlertIssuer), testAlertKid)
	_, _, err := parseJwtTokenForPath(tok, app, alertPath)
	assert.NoError(t, err)
}

// Transition setup: URL keyset (RS256, Vault) and static cert (PS256) are both
// on the alert path; each key validates with its own algorithm.
func TestKeyset_AlertStaticCertAndURLBothAccepted(t *testing.T) {
	userKey, vaultKey, staticKey := newRSAKeyForTest(t), newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, vaultKey, "RS256")
	app.Cfg.Alert.Cert = fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"hosting-multena","alg":"PS256","use":"sig","n":"%s","e":"%s"}]}`,
		base64.RawURLEncoding.EncodeToString(staticKey.N.Bytes()),
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(staticKey.E)).Bytes()))
	app.WithJWKS()

	vaultTok := signTestToken(t, jwt.SigningMethodRS256, vaultKey, validClaims(nil, legacyAlertIssuer), testAlertKid)
	_, _, err := parseJwtTokenForPath(vaultTok, app, alertPath)
	assert.NoError(t, err, "Vault RS256 token must be accepted via the alert URL keyset")

	staticTok := signTestToken(t, jwt.SigningMethodPS256, staticKey, validClaims(nil, legacyAlertIssuer), "hosting-multena")
	_, _, err = parseJwtTokenForPath(staticTok, app, alertPath)
	assert.NoError(t, err, "static PS256 alert token must be accepted via the static cert")

	// The static cert must not leak into the user path.
	_, _, err = parseJwtToken(staticTok, app)
	assert.Error(t, err, "static alert cert must not validate user-path tokens")
}

// Static alert cert without alert_cert_url (no URL keyset) must work on its own.
func TestKeyset_AlertStaticCertOnly_Accepted(t *testing.T) {
	userKey, staticKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, staticKey, "RS256")
	app.Cfg.Alert.CertURL = ""
	app.Cfg.Alert.Cert = fmt.Sprintf(`{"keys":[{"kty":"RSA","kid":"hosting-multena","alg":"PS256","use":"sig","n":"%s","e":"%s"}]}`,
		base64.RawURLEncoding.EncodeToString(staticKey.N.Bytes()),
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(staticKey.E)).Bytes()))
	app.WithJWKS()
	require.NotNil(t, app.AlertJwks)

	tok := signTestToken(t, jwt.SigningMethodPS256, staticKey, validClaims(nil, legacyAlertIssuer), "hosting-multena")
	_, _, err := parseJwtTokenForPath(tok, app, alertPath)
	assert.NoError(t, err)
}

// --- fail-closed: no alert keyset -------------------------------------------

func TestKeyset_AlertPathWithoutAlertKeyset_Rejected(t *testing.T) {
	userKey := newRSAKeyForTest(t)
	app := newJWTTestApp(t, &userKey.PublicKey, nil, nil) // alert disabled, AlertJwks nil
	require.Nil(t, app.AlertJwks)

	tok := signTestToken(t, jwt.SigningMethodRS256, userKey, validClaims(nil, legacyAlertIssuer), "testKid")
	_, _, err := parseJwtTokenForPath(tok, app, alertPath)
	assert.Error(t, err, "alert path must fail closed when no alert keyset exists")
}

// --- end-to-end through getToken --------------------------------------------

func TestGetToken_CrossPathRequestsRejected(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "RS256")

	userTok := signTestToken(t, jwt.SigningMethodRS256, userKey, validClaims(testAudience, testIssuer), testUserKid)
	alertTok := signTestToken(t, jwt.SigningMethodRS256, alertKey, validClaims(nil, legacyAlertIssuer), testAlertKid)

	// Alert token presented as Keycloak token.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+alertTok)
	_, err := getToken(r, app)
	assert.Error(t, err)

	// Keycloak token presented in the alert header.
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Multena-Alert", "Bearer "+userTok)
	_, err = getToken(r, app)
	assert.Error(t, err)

	// Valid alert token in the alert header is accepted.
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Multena-Alert", "Bearer "+alertTok)
	_, err = getToken(r, app)
	assert.NoError(t, err)
}

// --- path selection ---------------------------------------------------------

func TestSelectAuthPath(t *testing.T) {
	app := &App{}
	app.WithConfig()
	app.Cfg.Alert.TokenHeader = "X-Multena-Alert"

	cases := []struct {
		name      string
		enabled   bool
		authz     string
		alert     string
		wantPath  authPath
		wantError bool
	}{
		{"authorization_only", true, "Bearer a", "", userPath, false},
		{"alert_only", true, "", "Bearer b", alertPath, false},
		{"alert_only_disabled", false, "", "Bearer b", userPath, true},
		{"both_headers_rejected", true, "Bearer a", "Bearer b", userPath, true},
		{"both_headers_alert_disabled_uses_user", false, "Bearer a", "Bearer b", userPath, false},
		{"none", true, "", "", userPath, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app.Cfg.Alert.Enabled = tc.enabled
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.authz != "" {
				r.Header.Set("Authorization", tc.authz)
			}
			if tc.alert != "" {
				r.Header.Set("X-Multena-Alert", tc.alert)
			}
			path, _, err := selectAuthPath(r, app)
			if tc.wantError {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantPath, path)
		})
	}
}

// --- alert path expectations are independent of the user path --------------

func TestAlertPath_ExpectedAudience(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "RS256")
	app.Cfg.Alert.ExpectedAudience = []string{"multena-alert"}

	ok := signTestToken(t, jwt.SigningMethodRS256, alertKey, validClaims("multena-alert", legacyAlertIssuer), testAlertKid)
	_, _, err := parseJwtTokenForPath(ok, app, alertPath)
	assert.NoError(t, err, "alert token with the expected audience must be accepted")

	noAud := signTestToken(t, jwt.SigningMethodRS256, alertKey, validClaims(nil, legacyAlertIssuer), testAlertKid)
	_, _, err = parseJwtTokenForPath(noAud, app, alertPath)
	assert.Error(t, err, "alert token without aud must be rejected once alert.expected_audience is set")

	// Keycloak audience config must not apply to the alert path.
	app.Cfg.Web.ExpectedAudience = []string{testAudience}
	_, _, err = parseJwtTokenForPath(ok, app, alertPath)
	assert.NoError(t, err)
}

// Transition behaviour with the defaults: current alert tokens carry no aud and
// a non-URL iss, and must keep working while the expectations are empty.
func TestAlertPath_TransitionDefaults_AcceptLegacyAlertToken(t *testing.T) {
	userKey, alertKey := newRSAKeyForTest(t), newRSAKeyForTest(t)
	app := newKeysetApp(t, userKey, alertKey, "PS256")

	tok := signTestToken(t, jwt.SigningMethodPS256, alertKey, jwt.MapClaims{
		"preferred_username": "alert",
		"email":              "alert@example.com",
		"exp":                time.Now().Add(time.Hour).Unix(),
		"iss":                legacyAlertIssuer,
	}, testAlertKid)
	_, _, err := parseJwtTokenForPath(tok, app, alertPath)
	assert.NoError(t, err, "legacy alert token shape (no aud, non-URL iss) must remain valid with empty expectations")
}
