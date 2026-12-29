//go:build integration

package postgres

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/watchlist"
	"github.com/fabian/skad/internal/watchlist/wlparity"
)

type adaptadorParidadPostgres struct {
	store *Store
	ctx   context.Context
}

func (a *adaptadorParidadPostgres) PrepararOcupaciones(ocupaciones []watchlist.OcupacionActiva) error {
	for _, ocupacion := range ocupaciones {
		if _, err := a.store.Create(a.ctx, watchlist.ItemInput{
			Label:   ocupacion.Etiqueta,
			Vendor:  "paridad",
			Aliases: strings.Join(ocupacion.Aliases, ","),
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *adaptadorParidadPostgres) BorrarActivo(etiqueta string) error {
	items, err := a.store.List(a.ctx)
	if err != nil {
		return err
	}
	objetivo := watchlist.Normalizar(etiqueta)
	for _, item := range items {
		if watchlist.Normalizar(item.Label) == objetivo {
			return a.store.Delete(a.ctx, item.ID)
		}
	}
	return fmt.Errorf("%w: %s", watchlist.ErrNoEncontrado, etiqueta)
}

func (a *adaptadorParidadPostgres) IntentarAlta(etiqueta string, aliases []string) (wlparity.Resultado, error) {
	item, err := a.store.Create(a.ctx, watchlist.ItemInput{
		Label:   etiqueta,
		Vendor:  "paridad",
		Aliases: strings.Join(aliases, ","),
	})
	if err != nil {
		return wlparity.Resultado{}, err
	}
	return wlparity.Resultado{Etiqueta: item.Label, Aliases: item.Aliases}, nil
}

func (a *adaptadorParidadPostgres) ListarActivos() ([]watchlist.OcupacionActiva, error) {
	items, err := a.store.List(a.ctx)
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

func TestParidadWatchlistPostgres(t *testing.T) {
	wlparity.Ejecutar(t, func(t *testing.T) wlparity.Adaptador {
		pool := integrationPool(t)
		ctx := context.Background()
		if _, err := pool.Exec(ctx, `DELETE FROM watchlist_items`); err != nil {
			t.Fatalf("aislar watchlist: %v", err)
		}
		t.Cleanup(func() {
			if _, err := pool.Exec(context.Background(), `DELETE FROM watchlist_items`); err != nil {
				t.Errorf("limpiar watchlist: %v", err)
				return
			}
			aplicarSeed(t, pool)
		})
		return &adaptadorParidadPostgres{store: New(pool), ctx: ctx}
	})
}
