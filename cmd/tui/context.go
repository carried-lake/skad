package main

import (
	"github.com/fabian/api-noticias-y-cves/internal/cvecontext"
	"github.com/fabian/api-noticias-y-cves/internal/hackernews"
	"github.com/fabian/api-noticias-y-cves/internal/nvd"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

// newContextLoader inyecta la caché local y las claves de las fuentes.
func newContextLoader(local store.Store, hnRPS float64, nvdAPIKey string, fixtures bool, fixturePath string) *cvecontext.Loader {
	if fixturePath == "" {
		fixturePath = cvecontext.DefaultFixturePath
	}
	return cvecontext.New(cvecontext.Options{
		HN:          hackernews.NewClient(hnRPS),
		NVD:         nvd.NewClient(nvdAPIKey),
		Cache:       local,
		Fixtures:    fixtures,
		FixturePath: fixturePath,
	})
}
