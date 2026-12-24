package config

import (
	"strings"
	"testing"
	"time"
)

func setBaseEnv(t *testing.T) {
	t.Helper()
	values := map[string]string{
		"DATABASE_URL":        "postgresql://user:pass@127.0.0.1:5432/test?sslmode=disable",
		"SERVER_PORT":         "8080",
		"SERVER_BIND":         "127.0.0.1",
		"API_KEY":             "test-key",
		"HN_MAX_ITEMS":        "50",
		"HN_WORKERS":          "8",
		"HN_RPS":              "5",
		"SYNC_INTERVAL":       "1h",
		"NVD_API_KEY":         "",
		"CVE_SYNC_INTERVAL":   "6h",
		"CVE_SYNC_DAYS":       "7",
		"SHUTDOWN_TIMEOUT":    "10s",
		"LOG_LEVEL":           "info",
		"LOG_DIR":             "logs",
		"PANEL_ENABLED":       "false",
		"PANEL_COOKIE_SECURE": "false",
		"PANEL_SINCE":         "",
		"TZ":                  "",
		"HOST_STALE_AFTER":    "",
	}
	for key, value := range values {
		t.Setenv(key, value)
	}
}

func TestLoadValido(t *testing.T) {
	setBaseEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.ServerPort != "8080" || cfg.HNWorkers != 8 || cfg.HNRPS != 5 {
		t.Fatalf("config inesperada: %+v", cfg)
	}
	if cfg.SyncInterval != "1h" || cfg.CVESyncInterval != "6h" || cfg.CVESyncDays != 7 {
		t.Fatalf("intervalos inesperados: %+v", cfg)
	}
}

func TestLoadRechazaValoresInvalidos(t *testing.T) {
	casos := []struct {
		nombre string
		clave  string
		valor  string
	}{
		{"puerto no numérico", "SERVER_PORT", "abc"},
		{"puerto cero", "SERVER_PORT", "0"},
		{"puerto fuera de rango", "SERVER_PORT", "70000"},
		{"max items cero", "HN_MAX_ITEMS", "0"},
		{"max items negativo", "HN_MAX_ITEMS", "-5"},
		{"workers cero", "HN_WORKERS", "0"},
		{"workers negativo", "HN_WORKERS", "-2"},
		{"workers no numérico", "HN_WORKERS", "muchos"},
		{"rps cero", "HN_RPS", "0"},
		{"rps negativo", "HN_RPS", "-1"},
		{"rps NaN", "HN_RPS", "NaN"},
		{"días de CVE cero", "CVE_SYNC_DAYS", "0"},
		{"días de CVE negativo", "CVE_SYNC_DAYS", "-3"},
		{"intervalo HN inválido", "SYNC_INTERVAL", "cada rato"},
		{"intervalo HN cero", "SYNC_INTERVAL", "0s"},
		{"intervalo de CVE inválido", "CVE_SYNC_INTERVAL", "nunca"},
		{"URL CNA inválida", "CNA_BASE_URL", "no-es-url"},
	}

	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv(caso.clave, caso.valor)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() con %s=%q no devolvió error", caso.clave, caso.valor)
			}
			if !strings.Contains(err.Error(), caso.clave) {
				t.Fatalf("error = %q, quiero que mencione %s", err, caso.clave)
			}
		})
	}
}

func TestLoadPermiteDesactivarSchedulers(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("SYNC_INTERVAL", "")
	t.Setenv("CVE_SYNC_INTERVAL", "")

	if _, err := Load(); err != nil {
		t.Fatalf("Load() con intervalos vacíos error = %v", err)
	}
}

func TestLoadExigeDatabaseURL(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("DATABASE_URL", "")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Fatalf("error = %v, quiero que mencione DATABASE_URL", err)
	}
}

func TestLoadOptionalNoExigeDatabaseURL(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("DATABASE_URL", "")

	cfg, err := LoadOptional()
	if err != nil {
		t.Fatalf("LoadOptional() error = %v", err)
	}
	if cfg.DatabaseURL != "" {
		t.Fatalf("DatabaseURL = %q, quiero vacío", cfg.DatabaseURL)
	}
}

func TestLoadPanelAceptaLoopback(t *testing.T) {
	for _, bind := range []string{"127.0.0.1", "::1", "[::1]", "localhost"} {
		t.Run(bind, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv("PANEL_ENABLED", "true")
			t.Setenv("SERVER_BIND", bind)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() con SERVER_BIND=%q error = %v", bind, err)
			}
			if !cfg.PanelEnabled {
				t.Fatal("PanelEnabled = false, quiero true")
			}
		})
	}
}

func TestLoadPanelExigeAPIKey(t *testing.T) {
	for _, bind := range []string{"127.0.0.1", "0.0.0.0", ""} {
		t.Run("bind_"+bind, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv("PANEL_ENABLED", "true")
			t.Setenv("SERVER_BIND", bind)
			t.Setenv("API_KEY", "")

			_, err := Load()
			if err == nil {
				t.Fatalf("Load() con PANEL_ENABLED=true y API_KEY vacía no devolvió error")
			}
			if !strings.Contains(err.Error(), "PANEL_ENABLED") || !strings.Contains(err.Error(), "API_KEY") {
				t.Fatalf("error = %q, quiero que mencione PANEL_ENABLED y API_KEY", err)
			}
		})
	}
}

func TestLoadPanelAceptaBindPublico(t *testing.T) {
	for _, bind := range []string{"", "0.0.0.0", "192.168.1.10", "::"} {
		t.Run("bind_"+bind, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv("PANEL_ENABLED", "true")
			t.Setenv("SERVER_BIND", bind)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() con PANEL_ENABLED=true, auth y SERVER_BIND=%q error = %v", bind, err)
			}
			if !cfg.PanelEnabled {
				t.Fatal("PanelEnabled = false, quiero true")
			}
		})
	}
}

func TestLoadPanelCookieSecure(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("PANEL_ENABLED", "true")
	t.Setenv("PANEL_COOKIE_SECURE", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.PanelCookieSecure {
		t.Fatal("PanelCookieSecure = false, quiero true")
	}
}

func TestLoadPanelCookieSecureInvalido(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("PANEL_COOKIE_SECURE", "casi")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "PANEL_COOKIE_SECURE") {
		t.Fatalf("error = %v, quiero que mencione PANEL_COOKIE_SECURE", err)
	}
}

func TestLoadRechazaPanelEnabledInvalido(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("PANEL_ENABLED", "si")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "PANEL_ENABLED") {
		t.Fatalf("error = %v, quiero que mencione PANEL_ENABLED", err)
	}
}

func TestLoadPanelSinceInvalido(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("PANEL_ENABLED", "true")
	t.Setenv("PANEL_SINCE", "ayer")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "PANEL_SINCE") {
		t.Fatalf("error = %v, quiero que mencione PANEL_SINCE", err)
	}
}

func TestLoadTimezoneInvalida(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("TZ", "America/NoExiste")

	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "TZ") {
		t.Fatalf("error = %v, quiero que mencione TZ", err)
	}
}

func TestLoadPanelConfigValida(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("PANEL_ENABLED", "true")
	t.Setenv("SERVER_BIND", "127.0.0.1")
	t.Setenv("PANEL_SINCE", "2026-11-01")
	t.Setenv("TZ", "America/Santiago")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Timezone == nil || cfg.Timezone.String() != "America/Santiago" {
		t.Fatalf("Timezone = %v, esperado America/Santiago", cfg.Timezone)
	}
	if cfg.PanelSince == nil {
		t.Fatal("PanelSince = nil, esperado 2026-11-01")
	}
	esperado := time.Date(2026, 11, 1, 0, 0, 0, 0, cfg.Timezone)
	if !cfg.PanelSince.Equal(esperado) {
		t.Fatalf("PanelSince = %v, esperado %v", cfg.PanelSince, esperado)
	}
}

func TestLoadTimezonePorDefecto(t *testing.T) {
	setBaseEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Timezone == nil || cfg.Timezone.String() != "America/Santiago" {
		t.Fatalf("Timezone = %v, esperado America/Santiago", cfg.Timezone)
	}
	if cfg.PanelSince != nil {
		t.Fatalf("PanelSince = %v, esperado nil", cfg.PanelSince)
	}
}

func TestLoadOptionalRechazaEnteroInvalido(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("HN_WORKERS", "ocho")

	_, err := LoadOptional()
	if err == nil || !strings.Contains(err.Error(), "HN_WORKERS") {
		t.Fatalf("error = %v, quiero que mencione HN_WORKERS", err)
	}
}

func TestLoadHostStaleAfter(t *testing.T) {
	t.Run("valor positivo", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("HOST_STALE_AFTER", "48h")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.HostStaleAfter != 48*time.Hour {
			t.Fatalf("HostStaleAfter = %s, quiero 48h", cfg.HostStaleAfter)
		}
	})
	t.Run("vacío usa 24h", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("HOST_STALE_AFTER", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.HostStaleAfter != 24*time.Hour {
			t.Fatalf("HostStaleAfter = %s, quiero 24h", cfg.HostStaleAfter)
		}
	})
	for _, valor := range []string{"0s", "-1h", "ayer"} {
		t.Run("inválido_"+valor, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv("HOST_STALE_AFTER", valor)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "HOST_STALE_AFTER") {
				t.Fatalf("HOST_STALE_AFTER=%q err = %v, quiero nombrar la variable", valor, err)
			}
		})
	}
}
