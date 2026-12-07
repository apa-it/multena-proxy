package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/fsnotify/fsnotify"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type LogConfig struct {
	Level     int  `mapstructure:"level"`
	LogTokens bool `mapstructure:"log_tokens"`
}

type WebConfig struct {
	ProxyPort           int    `mapstructure:"proxy_port"`
	MetricsPort         int    `mapstructure:"metrics_port"`
	Host                string `mapstructure:"host"`
	TLSVerifySkip       bool   `mapstructure:"tls_verify_skip"`
	TrustedRootCaPath   string `mapstructure:"trusted_root_ca_path"`
	LabelStoreKind      string `mapstructure:"label_store_kind"`
	JwksCertURL         string `mapstructure:"jwks_cert_url"`
	OAuthGroupName      string `mapstructure:"oauth_group_name"`
	ServiceAccountToken string `mapstructure:"service_account_token"`
	// ExpectedAudience: a token must carry at least one of these in its aud
	// claim. Empty = audience check disabled (backwards compatible).
	ExpectedAudience []string `mapstructure:"expected_audience"`
	// ExpectedIssuer: a token's iss claim must equal one of these. Empty =
	// issuer check disabled (backwards compatible).
	ExpectedIssuer []string `mapstructure:"expected_issuer"`
}

type AdminConfig struct {
	Bypass bool   `mapstructure:"bypass"`
	Group  string `mapstructure:"group"`
}

type AlertConfig struct {
	Enabled     bool   `mapstructure:"enabled"`
	TokenHeader string `mapstructure:"token_header"`
	// CertURL is the JWKS URL of the alert keyset (e.g. Vault/OpenBao
	// identity/oidc/.well-known/keys). Only used on the alert path.
	CertURL string `mapstructure:"alert_cert_url"`
	// Cert is an optional static JWKS (transition: the PS256 key with kid
	// hosting-multena). It is merged into the alert keyset only.
	Cert string `mapstructure:"alert_cert"`
	// ExpectedAudience / ExpectedIssuer are checked on alert tokens only.
	// Empty = check disabled (transition: current alert tokens carry no aud and
	// an issuer string that is not a URL).
	ExpectedAudience []string `mapstructure:"expected_audience"`
	ExpectedIssuer   []string `mapstructure:"expected_issuer"`
}

type DevConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	Username string `mapstructure:"username"`
}

type DbConfig struct {
	Enabled      bool   `mapstructure:"enabled"`
	User         string `mapstructure:"user"`
	PasswordPath string `mapstructure:"password_path"`
	Host         string `mapstructure:"host"`
	Port         int    `mapstructure:"port"`
	DbName       string `mapstructure:"dbName"`
	Query        string `mapstructure:"query"`
	TokenKey     string `mapstructure:"token_key"`
}

type ThanosConfig struct {
	URL          string            `mapstructure:"url"`
	TenantLabel  string            `mapstructure:"tenant_label"`
	UseMutualTLS bool              `mapstructure:"use_mutual_tls"`
	Cert         string            `mapstructure:"cert"`
	Key          string            `mapstructure:"key"`
	Headers      map[string]string `mapstructure:"headers"`
	ActorHeader  string            `mapstructure:"actor_header"`
}

type LokiConfig struct {
	URL          string            `mapstructure:"url"`
	TenantLabel  string            `mapstructure:"tenant_label"`
	UseMutualTLS bool              `mapstructure:"use_mutual_tls"`
	Cert         string            `mapstructure:"cert"`
	Key          string            `mapstructure:"key"`
	Headers      map[string]string `mapstructure:"headers"`
	ActorHeader  string            `mapstructure:"actor_header"`
}

// LabelStoreCacheConfig configures the optional TTL cache sitting in front
// of Labelstore.GetLabels. It is enabled by default with an in-memory
// backend; set Backend to "redis" to opt into cross-instance cache sharing.
type LabelStoreCacheConfig struct {
	Enabled bool          `mapstructure:"enabled"`
	TTL     time.Duration `mapstructure:"ttl"`
	Backend string        `mapstructure:"backend"`
	Redis   RedisConfig   `mapstructure:"redis"`
}

type Config struct {
	Log             LogConfig             `mapstructure:"log"`
	Web             WebConfig             `mapstructure:"web"`
	Admin           AdminConfig           `mapstructure:"admin"`
	Alert           AlertConfig           `mapstructure:"alert"`
	Dev             DevConfig             `mapstructure:"dev"`
	Db              DbConfig              `mapstructure:"db"`
	Thanos          ThanosConfig          `mapstructure:"thanos"`
	Loki            LokiConfig            `mapstructure:"loki"`
	LabelStoreCache LabelStoreCacheConfig `mapstructure:"labelstore_cache"`
}

func (a *App) WithConfig() *App {
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	v.SetConfigName("config")
	v.SetConfigType("yaml")
	v.AddConfigPath("/etc/config/config/")
	v.AddConfigPath("./configs")
	v.SetDefault("labelstore_cache::enabled", true)
	v.SetDefault("labelstore_cache::ttl", "5m")
	v.SetDefault("labelstore_cache::backend", "memory")
	err := v.MergeInConfig()
	if err != nil {
		log.Fatal().Err(err).Msg("Error no config found")
		return nil
	}
	a.Cfg = &Config{}
	err = v.Unmarshal(a.Cfg)
	if err != nil {
		log.Fatal().Err(err).Msg("Error while unmarshalling config file")
	}
	v.OnConfigChange(func(e fsnotify.Event) {
		log.Info().Str("file", e.Name).Msg("Config file changed")
		err := v.Unmarshal(a.Cfg)
		if err != nil {
			log.Error().Err(err).Msg("Error while unmarshalling config file")
			a.healthy = false
		}
		zerolog.SetGlobalLevel(zerolog.Level(a.Cfg.Log.Level))
	})
	v.WatchConfig()
	zerolog.SetGlobalLevel(zerolog.Level(a.Cfg.Log.Level))
	log.Debug().
		Str("label_store_kind", a.Cfg.Web.LabelStoreKind).
		Bool("admin_bypass", a.Cfg.Admin.Bypass).
		Bool("alert_enabled", a.Cfg.Alert.Enabled).
		Bool("db_enabled", a.Cfg.Db.Enabled).
		Bool("dev_enabled", a.Cfg.Dev.Enabled).
		Bool("log_tokens", a.Cfg.Log.LogTokens).
		Msg("Config loaded (redacted summary)")
	return a
}

func (a *App) WithSAT() *App {
	if a.Cfg.Dev.Enabled {
		a.ServiceAccountToken = a.Cfg.Web.ServiceAccountToken
		return a
	}
	sa, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		log.Fatal().Err(err).Msg("Error while reading service account token")
	}
	a.ServiceAccountToken = string(sa)
	return a
}

func (a *App) WithTLSConfig() *App {
	caCert, err := os.ReadFile("/etc/ssl/ca/ca-certificates.crt")
	if err != nil {
		log.Fatal().Err(err).Msg("Error while reading CA certificate")
	}
	log.Debug().Int("caCertBytes", len(caCert)).Msg("Loaded CA certificate")

	rootCAs := x509.NewCertPool()
	if ok := rootCAs.AppendCertsFromPEM(caCert); !ok {
		log.Fatal().Msg("Failed to append CA certificate")
	}
	log.Debug().Any("rootCAs", rootCAs).Msg("")

	if a.Cfg.Web.TrustedRootCaPath != "" {
		err := filepath.Walk(a.Cfg.Web.TrustedRootCaPath, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || strings.Contains(info.Name(), "..") {
				return nil
			}

			certs, err := os.ReadFile(path)
			if err != nil {
				log.Error().Err(err).Msg("Error while reading trusted CA")
				return err
			}
			log.Debug().Str("path", path).Msg("Adding trusted CA")
			certs = append(certs, []byte("\n")...)
			rootCAs.AppendCertsFromPEM(certs)

			return nil
		})
		if err != nil {
			log.Error().Err(err).Msg("Error while traversing directory")
		}
	}

	var certificates []tls.Certificate

	lokiCert, err := tls.LoadX509KeyPair(a.Cfg.Loki.Cert, a.Cfg.Loki.Key)
	if err != nil {
		log.Error().Err(err).Msg("Error while loading loki certificate")
	} else {
		log.Debug().Str("path", a.Cfg.Loki.Cert).Msg("Adding Loki certificate")
		certificates = append(certificates, lokiCert)
	}

	thanosCert, err := tls.LoadX509KeyPair(a.Cfg.Thanos.Cert, a.Cfg.Thanos.Key)
	if err != nil {
		log.Error().Err(err).Msg("Error while loading thanos certificate")
	} else {
		log.Debug().Str("path", a.Cfg.Thanos.Cert).Msg("Adding Thanos certificate")
		certificates = append(certificates, thanosCert)
	}

	config := &tls.Config{
		InsecureSkipVerify: a.Cfg.Web.TLSVerifySkip,
		RootCAs:            rootCAs,
		Certificates:       certificates,
	}

	http.DefaultTransport.(*http.Transport).TLSClientConfig = config
	return a
}

// WithJWKS builds two separate keysets so that a token signed for one path can
// never validate on the other:
//   - a.Jwks: user/MCP path, Keycloak JWKS (web.jwks_cert_url) only.
//   - a.AlertJwks: alert path, alert JWKS (alert.alert_cert_url and/or the
//     static alert.alert_cert). nil when alerting is disabled.
//
// The path itself is chosen from the request (see selectAuthPath), never from
// the token content.
func (a *App) WithJWKS() *App {
	log.Info().Msg("Init JWKS config")

	userJwks, err := NewCombinedJwks(context.Background(), []string{a.Cfg.Web.JwksCertURL}, nil)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create the user keyfunc from the Keycloak JWKS URL")
	}
	a.Jwks = userJwks
	log.Info().Str("path", "user").Str("url", a.Cfg.Web.JwksCertURL).Msg("JWKS URL")

	a.AlertJwks = nil
	if a.Cfg.Alert.Enabled {
		var staticCert json.RawMessage
		if a.Cfg.Alert.Cert != "" {
			staticCert = json.RawMessage(a.Cfg.Alert.Cert)
		}
		var urls []string
		if a.Cfg.Alert.CertURL != "" {
			urls = []string{a.Cfg.Alert.CertURL}
		}
		if len(urls) == 0 && staticCert == nil {
			log.Fatal().Msg("alert is enabled but neither alert.alert_cert_url nor alert.alert_cert is set; refusing to start without an alert keyset")
		}
		alertJwks, err := NewCombinedJwks(context.Background(), urls, staticCert)
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to create the alert keyfunc")
		}
		a.AlertJwks = alertJwks
		log.Info().Str("path", "alert").Str("url", a.Cfg.Alert.CertURL).Bool("static_cert", staticCert != nil).Msg("JWKS URL")
	}

	a.logJWTValidation()
	return a
}
