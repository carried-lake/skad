package sqlite_test

import (
	"context"
	"testing"

	"github.com/fabian/skad/internal/store/sqlite"
	"github.com/fabian/skad/internal/watchlist"
	"github.com/fabian/skad/internal/watchlist/wlparity"
)

type adaptadorParidadSQLite struct {
	store *sqlite.Store
	ctx   context.Context
}

func (a *adaptadorParidadSQLite) PrepararOcupaciones(ocupaciones []watchlist.OcupacionActiva) error {
	for _, ocupacion := range ocupaciones {
		if _, err := a.store.WatchlistAdd(a.ctx, ocupacion.Etiqueta, ocupacion.Aliases); err != nil {
			return err
		}
	}
	return nil
}

func (a *adaptadorParidadSQLite) BorrarActivo(etiqueta string) error {
	items, err := a.store.WatchlistAll(a.ctx)
	if err != nil {
		return err
	}
	objetivo := watchlist.Normalizar(etiqueta)
	for _, item := range items {
		if watchlist.Normalizar(item.Label) == objetivo {
			return a.store.WatchlistDelete(a.ctx, item.ID)
		}
	}
	return nil
}

func (a *adaptadorParidadSQLite) IntentarAlta(etiqueta string, aliases []string) (wlparity.Resultado, error) {
	item, err := a.store.WatchlistAdd(a.ctx, etiqueta, aliases)
	if err != nil {
		return wlparity.Resultado{}, err
	}
	return wlparity.Resultado{Etiqueta: item.Label, Aliases: item.Aliases}, nil
}

func (a *adaptadorParidadSQLite) ListarActivos() ([]watchlist.OcupacionActiva, error) {
	items, err := a.store.WatchlistAll(a.ctx)
	if err != nil {
		return nil, err
	}
	ocupaciones := make([]watchlist.OcupacionActiva, 0, len(items))
	for _, item := range items {
		ocupaciones = append(ocupaciones, watchlist.OcupacionActiva{
			Etiqueta: item.Label,
			Aliases:  item.Aliases,
		})
	}
	return ocupaciones, nil
}

func TestParidadWatchlistSQLite(t *testing.T) {
	wlparity.Ejecutar(t, func(t *testing.T) wlparity.Adaptador {
		return &adaptadorParidadSQLite{
			store: openTestStore(t),
			ctx:   context.Background(),
		}
	})
}
