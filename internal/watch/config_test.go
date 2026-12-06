package watch

import (
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestConfigDefaults(t *testing.T) {
	cfg, err := ConfigFromEnv(env(nil))
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.Interval != time.Hour || cfg.SummaryHour != 8 ||
		cfg.ShutdownTimeout != 10*time.Second || cfg.MaxDeliveries != 100 {
		t.Fatalf("defaults = %+v", cfg)
	}
}

func TestConfigEnvValida(t *testing.T) {
	cfg, err := ConfigFromEnv(env(map[string]string{
		"WATCH_INTERVAL":         "30m",
		"WATCH_SUMMARY_HOUR":     "7",
		"WATCH_SHUTDOWN_TIMEOUT": "5s",
		"WATCH_MAX_DELIVERIES":   "20",
		"WATCH_WEBHOOK_URL":      "http://127.0.0.1:9000/hook",
		"WATCH_WEBHOOK_TOKEN":    "s3creto",
		"WATCH_SYSLOG_ADDR":      "udp://127.0.0.1:5514",
	}))
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.Interval != 30*time.Minute || cfg.SummaryHour != 7 ||
		cfg.ShutdownTimeout != 5*time.Second || cfg.MaxDeliveries != 20 {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.WebhookURL == "" || cfg.SyslogAddr == "" {
		t.Fatalf("canales = %+v", cfg)
	}
}

func TestConfigEnvInvalida(t *testing.T) {
	cases := map[string]map[string]string{
		"WATCH_INTERVAL":         {"WATCH_INTERVAL": "cada rato"},
		"WATCH_INTERVAL cero":    {"WATCH_INTERVAL": "0s"},
		"WATCH_SUMMARY_HOUR":     {"WATCH_SUMMARY_HOUR": "24"},
		"WATCH_SUMMARY_HOUR int": {"WATCH_SUMMARY_HOUR": "ocho"},
		"WATCH_SHUTDOWN_TIMEOUT": {"WATCH_SHUTDOWN_TIMEOUT": "-1s"},
		"WATCH_MAX_DELIVERIES":   {"WATCH_MAX_DELIVERIES": "0"},
		"WATCH_WEBHOOK_URL":      {"WATCH_WEBHOOK_URL": "ftp://example.com"},
		"WATCH_SYSLOG_ADDR":      {"WATCH_SYSLOG_ADDR": "127.0.0.1:514"},
	}
	for name, values := range cases {
		_, err := ConfigFromEnv(env(values))
		if err == nil {
			t.Fatalf("%s: esperaba error", name)
		}
		key := strings.Split(name, " ")[0]
		if !strings.Contains(err.Error(), key) {
			t.Fatalf("%s: error = %v, quiero que nombre %s", name, err, key)
		}
	}
}

func TestConfigValidateSinCanal(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err == nil {
		t.Fatal("esperaba error sin canales")
	}
}

func TestConfigValidateConCanales(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WebhookURL = "https://wazuh.local/integration"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}
