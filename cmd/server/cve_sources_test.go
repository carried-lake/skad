package main

import (
	"testing"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/config"
)

func TestNewCVESourcesOrden(t *testing.T) {
	cfg := &config.Config{
		CIRCLBaseURL:      "https://cve.circl.lu",
		EUVDBaseURL:       "https://euvdservices.enisa.europa.eu",
		CVESourceTimeout:  10 * time.Second,
		CVESourceCacheTTL: time.Hour,
		CVESourceOrder:    []string{"euvd", "circl"},
	}
	chain := newCVESources(cfg)
	if chain == nil {
		t.Fatal("cadena nil")
	}
	sources := chain.Sources()
	if len(sources) != 2 {
		t.Fatalf("fuentes = %d, quería 2", len(sources))
	}
	if sources[0].Name() != "euvd" || sources[1].Name() != "circl" {
		t.Errorf("orden = %s,%s", sources[0].Name(), sources[1].Name())
	}
}
