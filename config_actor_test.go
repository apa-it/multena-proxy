package main

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unmarshalTestConfig parses a YAML config the same way WithConfig does
// (viper with "::" key delimiter), so the mapstructure tags are exercised.
func unmarshalTestConfig(t *testing.T, yaml string) *Config {
	t.Helper()
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(yaml)))
	cfg := &Config{}
	require.NoError(t, v.Unmarshal(cfg))
	return cfg
}

func TestConfig_ActorHeaderSourcesParsed(t *testing.T) {
	cfg := unmarshalTestConfig(t, `
loki:
  actor_header: "X-Loki-Actor-Path"
  actor_header_sources:
    - "X-Rule-Uid"
    - "X-Dashboard-Uid"
thanos:
  actor_header: "X-Actor"
  actor_header_sources:
    - "X-Rule-Uid"
`)
	assert.Equal(t, []string{"X-Rule-Uid", "X-Dashboard-Uid"}, cfg.Loki.ActorHeaderSources)
	assert.Equal(t, []string{"X-Rule-Uid"}, cfg.Thanos.ActorHeaderSources)
}

func TestConfig_ActorHeaderSourcesOptional(t *testing.T) {
	cfg := unmarshalTestConfig(t, `
loki:
  actor_header: "X-Loki-Actor-Path"
thanos:
  actor_header: "X-Actor"
`)
	assert.Empty(t, cfg.Loki.ActorHeaderSources)
	assert.Empty(t, cfg.Thanos.ActorHeaderSources)
	assert.Equal(t, "X-Loki-Actor-Path", cfg.Loki.ActorHeader)
	assert.Equal(t, "X-Actor", cfg.Thanos.ActorHeader)
}
