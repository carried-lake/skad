package main

import (
	"fmt"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	sqlitestore "github.com/fabian/api-noticias-y-cves/internal/store/sqlite"
)

// openStore abre el historial local; vacío usa el archivo por defecto.
func openStore(path string) (store.Store, error) {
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
