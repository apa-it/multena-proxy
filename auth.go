package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"golang.org/x/exp/maps"

	"github.com/golang-jwt/jwt/v5"
)

// OAuthToken represents the structure of an OAuth token.
// It holds user-related information extracted from the token.
type OAuthToken struct {
	Groups            []string `json:"-"`
	PreferredUsername string   `json:"preferred_username"`
	Email             string   `json:"email"`
	jwt.RegisteredClaims
}

// getToken retrieves the OAuth token from the incoming HTTP request.
// It extracts, parses, and validates the token from the Authorization header.
func getToken(r *http.Request, a *App) (OAuthToken, error) {
	path, authToken, err := selectAuthPath(r, a)
	if err != nil {
		return OAuthToken{}, err
	}
	// Never log the token value itself; it is a credential and must not depend on log level.
	splitToken := strings.Split(authToken, "Bearer")
	log.Trace().Int("parts", len(splitToken)).Str("path", path.String()).Msg("SplitToken")
	if len(splitToken) != 2 {
		return OAuthToken{}, errors.New("invalid Authorization header")
	}

	oauthToken, token, err := parseJwtTokenForPath(strings.TrimSpace(splitToken[1]), a, path)
	if err != nil {
		return OAuthToken{}, fmt.Errorf("error parsing token")
	}
	if !token.Valid {
		return OAuthToken{}, fmt.Errorf("invalid token")
	}
	return oauthToken, nil
}

// authPath identifies which keyset and expectations apply to a request.
type authPath int

const (
	// userPath: Keycloak tokens (Authorization header), validated against a.Jwks.
	userPath authPath = iota
	// alertPath: alert tokens (alert.token_header), validated against a.AlertJwks.
	alertPath
)

func (p authPath) String() string {
	if p == alertPath {
		return "alert"
	}
	return "user"
}

// Algorithm allowlists per path, fixed in code and not derived from the JWK
// "alg" field. Keycloak signs RS256. Alert tokens: Vault/OpenBao identity tokens
// are RS256; the static alert certificate (kid hosting-multena) is PS256 and
// stays valid until its expiry, so both are accepted on the alert path only.
var (
	userJWTAlgorithms  = []string{"RS256"}
	alertJWTAlgorithms = []string{"RS256", "PS256"}
)

// selectAuthPath decides the path from the request, never from the token.
// Fail-closed: a request carrying both an Authorization header and the alert
// token header is rejected instead of silently preferring one of them.
// The alert header only counts when alerting is enabled.
func selectAuthPath(r *http.Request, a *App) (authPath, string, error) {
	authHeader := r.Header.Get("Authorization")
	alertHeader := ""
	if a.Cfg.Alert.Enabled && a.Cfg.Alert.TokenHeader != "" {
		alertHeader = r.Header.Get(a.Cfg.Alert.TokenHeader)
	}
	switch {
	case authHeader != "" && alertHeader != "":
		return userPath, "", errors.New("ambiguous credentials: Authorization and alert token header are both set")
	case authHeader != "":
		return userPath, authHeader, nil
	case alertHeader != "":
		return alertPath, alertHeader, nil
	default:
		return userPath, "", errors.New("no Authorization header found")
	}
}

// requireKid rejects tokens without a "kid" header before any key lookup.
// Without it, keyfunc would try every key in the keyset of the path.
func requireKid(kf jwt.Keyfunc) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) {
		if kid, _ := t.Header["kid"].(string); kid == "" {
			return nil, errors.New("token header has no kid")
		}
		return kf(t)
	}
}

// verifyIssuer enforces the expected issuer list. An empty list disables the
// check. When the check is active, a missing or non-matching iss fails closed.
func verifyIssuer(claims jwt.MapClaims, expected []string) error {
	if len(expected) == 0 {
		return nil
	}
	iss, err := claims.GetIssuer()
	if err != nil || iss == "" {
		return errors.New("token has no iss claim but an issuer is expected")
	}
	if !slices.Contains(expected, iss) {
		return errors.New("token issuer is not in web.expected_issuer")
	}
	return nil
}

// logJWTValidation states at startup which token checks are active, so a
// disabled audience/issuer check is visible in the logs.
func (a *App) logJWTValidation() {
	a.logPathValidation(userPath, userJWTAlgorithms, a.Cfg.Web.ExpectedAudience, a.Cfg.Web.ExpectedIssuer)
	if a.Cfg.Alert.Enabled {
		a.logPathValidation(alertPath, alertJWTAlgorithms, a.Cfg.Alert.ExpectedAudience, a.Cfg.Alert.ExpectedIssuer)
	}
}

// logPathValidation states at startup which token checks are active on one path.
func (a *App) logPathValidation(path authPath, algorithms []string, aud, iss []string) {
	audState, issState := "disabled", "disabled"
	if len(aud) > 0 {
		audState = "enabled"
	}
	if len(iss) > 0 {
		issState = "enabled"
	}

	log.Info().
		Str("path", path.String()).
		Strs("jwt_algorithms", algorithms).
		Str("jwt_audience_check", audState).
		Strs("expected_audience", aud).
		Str("jwt_issuer_check", issState).
		Strs("expected_issuer", iss).
		Msg("JWT validation settings")
	if audState == "disabled" {
		log.Warn().Str("path", path.String()).Msg("JWT audience check is DISABLED (expected_audience is empty): tokens issued for other clients of the realm are accepted")
	}
	if issState == "disabled" {
		log.Warn().Str("path", path.String()).Msg("JWT issuer check is DISABLED (expected_issuer is empty)")
	}
}

// parseJwtToken validates a user/MCP-path token (Keycloak keyset). Kept as the
// entry point for the user path; alert tokens go through parseJwtTokenForPath.
func parseJwtToken(tokenString string, a *App) (OAuthToken, *jwt.Token, error) {
	return parseJwtTokenForPath(tokenString, a, userPath)
}

// parseJwtTokenForPath parses the JWT token string and constructs an OAuthToken from the parsed claims.
// It returns the constructed OAuthToken, the parsed jwt.Token, and any error that occurred during parsing.
//
// The keyset, the algorithm allowlist and the expected aud/iss all depend on path;
// a token is only ever checked against the keyset of its own path.
//
// Always enforced: allowed signing algorithms, a kid header and an exp claim.
// Enforced only when configured: expected_audience and expected_issuer of the path.
func parseJwtTokenForPath(tokenString string, a *App, path authPath) (OAuthToken, *jwt.Token, error) {
	var oAuthToken OAuthToken
	var claimsMap jwt.MapClaims

	var keyset jwt.Keyfunc
	var algorithms, aud, iss []string
	switch path {
	case userPath:
		if a.Jwks == nil {
			return oAuthToken, nil, errors.New("user keyset not initialised")
		}
		keyset = a.Jwks.Keyfunc
		algorithms, aud, iss = userJWTAlgorithms, a.Cfg.Web.ExpectedAudience, a.Cfg.Web.ExpectedIssuer
	case alertPath:
		if a.AlertJwks == nil {
			// Fail closed: alert tokens are rejected when no alert keyset exists.
			return oAuthToken, nil, errors.New("alert path is not enabled")
		}
		keyset = a.AlertJwks.Keyfunc
		algorithms, aud, iss = alertJWTAlgorithms, a.Cfg.Alert.ExpectedAudience, a.Cfg.Alert.ExpectedIssuer
	default:
		return oAuthToken, nil, errors.New("unknown auth path")
	}

	token, err := jwt.ParseWithClaims(tokenString, &claimsMap, requireKid(keyset),
		jwt.WithValidMethods(algorithms),
		jwt.WithExpirationRequired(),
		jwt.WithAudience(aud...), // no-op when empty
	)
	if err != nil {
		log.Error().Err(err).Str("path", path.String()).Msg("Error parsing token")
		return oAuthToken, nil, err
	}

	if !token.Valid {
		log.Trace().Msg("Token is invalid")
	}

	if err := verifyIssuer(claimsMap, iss); err != nil {
		log.Error().Err(err).Msg("Error validating token issuer")
		return oAuthToken, nil, err
	}

	if v, ok := claimsMap["preferred_username"].(string); ok {
		oAuthToken.PreferredUsername = v
		log.Trace().Str("preferred_username", v).Msg("PreferredUsername")
	}

	if v, ok := claimsMap["email"].(string); ok {
		if !strings.Contains(v, "@") {
			log.Warn().Str("email", v).Msg("Email does not contain '@', therefore not an email. Could be sus")
		}
		log.Trace().Str("email", v).Msg("Email")
		oAuthToken.Email = v
	}

	if v, ok := claimsMap[a.Cfg.Web.OAuthGroupName].([]interface{}); ok {
		for _, item := range v {
			if s, ok := item.(string); ok {
				log.Trace().Str("group", s).Msg("Group")
				oAuthToken.Groups = append(oAuthToken.Groups, s)
			}
		}
	}

	return oAuthToken, token, err
}

// validateLabels validates the labels in the OAuth token.
// It checks if the user is an admin and skips label enforcement if true.
// Returns a map representing valid labels, a boolean indicating whether label enforcement should be skipped,
// and any error that occurred during validation.
func validateLabels(ctx context.Context, token OAuthToken, a *App) (map[string]bool, bool, error) {
	// Defense in depth: an empty/zero-value token means authentication never
	// succeeded (e.g. getToken failed upstream). Reject unconditionally here
	// instead of relying solely on the later `len(tenantLabels) < 1` check,
	// which depends on the configured LabelStore returning no labels for an
	// anonymous identity and can be bypassed by a permissive or misconfigured
	// LabelStore.
	if token.PreferredUsername == "" && token.Email == "" && len(token.Groups) == 0 {
		return nil, false, fmt.Errorf("empty identity: authentication required")
	}

	if isAdmin(token, a) {
		log.Debug().Str("user", token.PreferredUsername).Bool("Admin", true).Msg("Skipping label enforcement")
		return nil, true, nil
	}

	tenantLabels, skip, err := a.LabelStore.GetLabels(ctx, token)
	if err != nil {
		return nil, false, fmt.Errorf("error retrieving labels: %w", err)
	}
	if skip {
		log.Debug().Str("user", token.PreferredUsername).Bool("Admin", false).Msg("Skipping label enforcement")
		return nil, true, nil
	}
	log.Debug().Str("user", token.PreferredUsername).Strs("labels", maps.Keys(tenantLabels)).Msg("")

	if len(tenantLabels) < 1 {
		return nil, false, fmt.Errorf("no tenant labels found")
	}
	return tenantLabels, false, nil
}

func isAdmin(token OAuthToken, a *App) bool {
	return ContainsIgnoreCase(token.Groups, a.Cfg.Admin.Group) && a.Cfg.Admin.Bypass
}
