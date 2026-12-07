package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/http/pprof"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rs/zerolog/log"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Route struct {
	Url       string
	MatchWord string
}

// WithHealthz sets up and adds health check endpoints (/healthz and /debug/pprof/)
// and metrics endpoint (/metrics) to a new router
func (a *App) WithHealthz() *App {
	i := mux.NewRouter()
	a.healthy = true
	i.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if a.healthy {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Ok"))
		} else {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Not Ok"))
		}
	})
	i.HandleFunc("/debug/pprof/", pprof.Index)
	i.Handle("/metrics", promhttp.Handler())
	a.i = i
	return a
}

// WithRoutes initializes a new router, sets up logging middleware, and assigns
// the router to the App's router field, returning the updated App.
func (a *App) WithRoutes() *App {
	e := mux.NewRouter()
	e.Use(a.loggingMiddleware)
	e.SkipClean(true)
	a.e = e
	a.WithLoki()
	a.WithThanos()
	return a
}

// WithLoki configures and adds a set of Loki API routes to the App's router,
// logging warnings if the Loki URL is not set, and returns the updated App.
func (a *App) WithLoki() *App {
	if a.Cfg.Loki.URL == "" {
		log.Warn().Msg("Loki URL not set, skipping Loki routes")
		return a
	}
	routes := []Route{
		{Url: "/api/v1/query", MatchWord: "query"},
		{Url: "/api/v1/query_range", MatchWord: "query"},
		{Url: "/api/v1/series", MatchWord: "match[]"},
		{Url: "/api/v1/tail", MatchWord: "query"},
		{Url: "/api/v1/index/stats", MatchWord: "query"},
		{Url: "/api/v1/format_query", MatchWord: "query"},
		{Url: "/api/v1/labels", MatchWord: "query"},
		{Url: "/api/v1/label/{label}/values", MatchWord: "query"},
		{Url: "/api/v1/query_exemplars", MatchWord: "query"},
		{Url: "/api/v1/status/buildinfo", MatchWord: "query"},
	}
	lokiRouter := a.e.PathPrefix("/loki").Subrouter()
	for _, route := range routes {
		log.Trace().Any("route", route).Msg("Loki route")
		lokiRouter.HandleFunc(route.Url, handler(route.MatchWord,
			LogQLEnforcer(struct{}{}),
			a.Cfg.Loki.TenantLabel,
			a.Cfg.Loki.URL,
			a.Cfg.Loki.UseMutualTLS,
			a.Cfg.Loki.Headers,
			a)).Name(route.Url)
	}
	return a
}

// WithThanos configures and adds a set of Thanos API routes to the App's router,
// logging warnings if the Thanos URL is not set, and returns the updated App.
func (a *App) WithThanos() *App {
	if a.Cfg.Thanos.URL == "" {
		log.Warn().Msg("Thanos URL not set, skipping Thanos routes")
		return a
	}
	routes := []Route{
		{Url: "/api/v1/query", MatchWord: "query"},
		{Url: "/api/v1/query_range", MatchWord: "query"},
		{Url: "/api/v1/series", MatchWord: "match[]"},
		{Url: "/api/v1/tail", MatchWord: "query"},
		{Url: "/api/v1/index/stats", MatchWord: "query"},
		{Url: "/api/v1/format_query", MatchWord: "query"},
		{Url: "/api/v1/labels", MatchWord: "match[]"},
		{Url: "/api/v1/label/{label}/values", MatchWord: "match[]"},
		{Url: "/api/v1/query_exemplars", MatchWord: "query"},
		{Url: "/api/v1/status/buildinfo", MatchWord: "query"},
		{Url: "/api/v1/metadata", MatchWord: "query"},
	}
	thanosRouter := a.e.PathPrefix("").Subrouter()
	for _, route := range routes {
		log.Trace().Any("route", route).Msg("Thanos route")
		thanosRouter.HandleFunc(route.Url,
			handler(route.MatchWord,
				PromQLEnforcer(struct{}{}),
				a.Cfg.Thanos.TenantLabel,
				a.Cfg.Thanos.URL,
				a.Cfg.Thanos.UseMutualTLS,
				a.Cfg.Thanos.Headers,
				a)).Name(route.Url)

	}
	return a
}

// handler function orchestrates the request flow through the proxy, comprising
// authentication, conditional enforcement, and forwarding to the upstream server.
//
// Initially, it retrieves the OAuth token and validates it.
//
// Subsequently, it validates labels retrieved from the token and determines whether
// enforcement should be skipped based on them. If an error occurs during label
// validation, it is logged and a forbidden status response is dispatched. If enforcement
// is opted to be skipped, the request is streamed directly to the upstream server without
// further checks.
//
// If the flow doesn’t skip enforcement, the function enforces the request based on the
// provided labels and other relevant parameters. Should any enforcement error arise, it is
// logged and a forbidden status is sent to the client.
//
// Finally, if all checks and possible enforcement pass successfully, the request is
// streamed to the upstream server.
func handler(matchWord string, enforcer EnforceQL, tl string, dsURL string, tls bool, headers map[string]string, a *App) func(http.ResponseWriter, *http.Request) {
	upstreamURL, err := url.Parse(dsURL)
	if err != nil {
		log.Fatal().Err(err).Str("url", dsURL).Msg("Error parsing URL")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		oauthToken, err := getToken(r, a)
		if err != nil {
			logAndWriteError(w, http.StatusForbidden, err, "")
			return
		}

		labels, skip, err := validateLabels(r.Context(), oauthToken, a)
		if err != nil {
			logAndWriteError(w, http.StatusForbidden, err, "")
			return
		}
		if skip {
			streamUp(w, r, upstreamURL, tls, headers, a)
			return
		}

		err = enforceRequest(r, enforcer, labels, tl, matchWord)
		if err != nil {
			logAndWriteError(w, http.StatusForbidden, err, "")
			return
		}

		if _, ok := enforcer.(LogQLEnforcer); ok {
			err := setActorHeaderLogQL(r, oauthToken, a)
			if err != nil {
				logAndWriteError(w, http.StatusForbidden, err, "")
				return
			}
		}
		if _, ok := enforcer.(PromQLEnforcer); ok {
			err := setActorHeaderPromQL(r, oauthToken, a)
			if err != nil {
				logAndWriteError(w, http.StatusForbidden, err, "")
				return
			}
		}

		streamUp(w, r, upstreamURL, tls, headers, a)
	}
}

func setActorHeaderLogQL(r *http.Request, token OAuthToken, a *App) error {
	if a.Cfg.Loki.ActorHeader != "" {
		setActorHeader(r, a.Cfg.Loki.ActorHeader, actorSourcesFor(r, a, a.Cfg.Loki.ActorHeaderSources), token)
	}
	return nil
}

func setActorHeaderPromQL(r *http.Request, token OAuthToken, a *App) error {
	if a.Cfg.Thanos.ActorHeader != "" {
		setActorHeader(r, a.Cfg.Thanos.ActorHeader, actorSourcesFor(r, a, a.Cfg.Thanos.ActorHeaderSources), token)
	}
	return nil
}

// actorSourcesFor returns the configured source headers only for alert-token
// requests. Interactive (Authorization-Bearer) requests get no sources, so a
// client cannot pick its own fairness bucket via e.g. X-Rule-Uid; they always
// use the token identity.
func actorSourcesFor(r *http.Request, a *App, sources []string) []string {
	if !isAlertTokenRequest(r, a) {
		return nil
	}
	return sources
}

// setActorHeader sets the base64-encoded actor identity on the given header.
// The identity is the first non-empty sanitized value of the given sources
// (checked in order); if none yields a value, it falls back to the OAuth token
// identity (PreferredUsername + Email). Callers pass nil sources for requests
// that must not use header-derived identities (see actorSourcesFor).
func setActorHeader(r *http.Request, header string, sources []string, token OAuthToken) {
	data, ok := actorFromSources(r, sources)
	if !ok {
		data = fmt.Sprintf("%s%s", token.PreferredUsername, token.Email)
	}
	r.Header.Set(header, base64.StdEncoding.EncodeToString([]byte(data)))
}

// actorFromSources returns the sanitized value of the first configured source
// header that yields a non-empty value after sanitizing.
func actorFromSources(r *http.Request, sources []string) (string, bool) {
	for _, src := range sources {
		if v := sanitizeActorValue(r.Header.Get(src)); v != "" {
			return v, true
		}
	}
	return "", false
}

// actorValueMaxLen bounds the length of a header-derived actor identity,
// analogous to Grafana's sanitizeHeaderValueMaxLen.
const actorValueMaxLen = 128

// sanitizeActorValue makes an inbound header value safe to embed in the Loki
// query fairness actor path. It removes '|' (Loki's queue hierarchy separator)
// and all control characters (incl. CR/LF), trims surrounding whitespace and
// truncates to actorValueMaxLen bytes on a UTF-8 boundary.
func sanitizeActorValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if r == '|' || unicode.IsControl(r) {
			return -1
		}
		return r
	}, v)
	v = strings.TrimSpace(v)
	if len(v) > actorValueMaxLen {
		v = v[:actorValueMaxLen]
		for !utf8.ValidString(v) {
			v = v[:len(v)-1]
		}
	}
	return v
}

// streamUp forwards the provided HTTP request to the specified upstream URL using
// a reverse proxy.It serves the upstream content back to the original client.
func streamUp(w http.ResponseWriter, r *http.Request, upstreamURL *url.URL, tls bool, headers map[string]string, a *App) {
	setHeaders(r, tls, headers, a.ServiceAccountToken)
	proxy := httputil.NewSingleHostReverseProxy(upstreamURL)
	proxy.ServeHTTP(w, r)
}

// setHeaders modifies the HTTP request headers to set the Authorization and
// other headers based on the provided arguments.
func setHeaders(r *http.Request, tls bool, header map[string]string, sat string) {
	if !tls {
		r.Header.Set("Authorization", fmt.Sprintf("Bearer %s", sat))
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
}
