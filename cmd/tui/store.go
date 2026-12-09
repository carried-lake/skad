package main

import (
	"fmt"

	"github.com/fabian/api-noticias-y-cves/internal/enrich"
	"github.com/fabian/api-noticias-y-cves/internal/news"
	"github.com/fabian/api-noticias-y-cves/internal/store"
	sqlitestore "github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
)

// openStore abre el historial local; vacío usa el archivo por defecto.
func openStore(path string) (*sqlitestore.Store, error) {
	if path == "" {
		defaultPath, err := store.DefaultPath()
		if err != nil {
			return nil, err
		}
		path = defaultPath
	}
	local, err := sqlitestore.Open(path)
	if err != nil {
		return nil, fmt.Errorf("abrir historial local %s: %w", path, err)
	}
	return local, nil
}

// newEnricher usa el historial local como caché diaria de KEV y EPSS.
func newEnricher(local store.Store, fixtures bool) *enrich.Enricher {
	return enrich.New(enrich.Options{Cache: local, Fixtures: fixtures})
}

// newNews usa el historial local como caché diaria de las alertas del CSIRT.
func newNews(local store.Store, fixtures bool) *news.Loader {
	return news.New(news.Options{Cache: local, Fixtures: fixtures})
}
