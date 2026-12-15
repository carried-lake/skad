package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadFuentesCVE(t *testing.T) {
	t.Run("configuración válida", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("CIRCL_BASE_URL", "https://cve.circl.lu")
		t.Setenv("EUVD_BASE_URL", "https://euvdservices.enisa.europa.eu")
		t.Setenv("CVE_SOURCE_TIMEOUT", "20s")
		t.Setenv("CVE_SOURCE_CACHE_TTL", "24h")
		t.Setenv("CVE_SOURCE_ORDER", "circl,nvd,euvd")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.CVESourceTimeout != 20*time.Second || cfg.CVESourceCacheTTL != 24*time.Hour {
			t.Errorf("duraciones = %v %v", cfg.CVESourceTimeout, cfg.CVESourceCacheTTL)
		}
		if strings.Join(cfg.CVESourceOrder, ",") != "circl,nvd,euvd" {
			t.Errorf("orden = %v", cfg.CVESourceOrder)
		}
	})

	t.Run("URL relativa", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("CIRCL_BASE_URL", "/api/cve")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "CIRCL_BASE_URL") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("timeout fuera de rango", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("CVE_SOURCE_TIMEOUT", "5m")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "CVE_SOURCE_TIMEOUT") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("TTL cero", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("CVE_SOURCE_CACHE_TTL", "0")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "CVE_SOURCE_CACHE_TTL") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("fuente desconocida", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("CVE_SOURCE_ORDER", "circl,osv,euvd")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "CVE_SOURCE_ORDER") || !strings.Contains(err.Error(), "osv") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("orden duplicado", func(t *testing.T) {
		setBaseEnv(t)
		t.Setenv("CVE_SOURCE_ORDER", "circl,nvd,circl")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "CVE_SOURCE_ORDER") {
			t.Fatalf("err = %v", err)
		}
	})
}
