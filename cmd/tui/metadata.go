package main

import (
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/config"
	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
)

const (
	metadataCIRCLFixture = "demo/circl-fixtures.json"
	metadataEUVDFixture  = "demo/euvd-fixtures.json"
)

// newMetadataChain arma la cadena de metadatos para la TUI. Con fixtures no
// toca la red; sin fixtures usa la configuración del entorno.
func newMetadataChain(cache cvesources.Cache, fixtures bool) (*cvesources.Chain, error) {
	if fixtures {
		set, err := cvesources.LoadFixtureSet(metadataCIRCLFixture, metadataEUVDFixture)
		if err != nil {
			return nil, err
		}
		return cvesources.Build(cvesources.Config{
			Fixtures: set,
			Cache:    cache,
			TTL:      24 * time.Hour,
			Order:    []string{cvesources.SourceCIRCL, cvesources.SourceEUVD},
		})
	}

	cfg, err := config.LoadOptional()
	if err != nil {
		return nil, err
	}
	return cvesources.Build(cvesources.Config{
		CIRCLBaseURL: cfg.CIRCLBaseURL,
		EUVDBaseURL:  cfg.EUVDBaseURL,
		Timeout:      cfg.CVESourceTimeout,
		TTL:          cfg.CVESourceCacheTTL,
		Order:        cfg.CVESourceOrder,
		NVDAPIKey:    cfg.NVDAPIKey,
		Cache:        cache,
	})
}
