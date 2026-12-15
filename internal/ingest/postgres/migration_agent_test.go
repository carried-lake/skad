//go:build integration

package postgres

import (
	"context"
	"testing"
)

func TestMigracion000008(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)

	aplicarMigracion(t, pool, "000008_agent_push.down.sql")
	aplicarMigracion(t, pool, "000008_agent_push.up.sql")
	aplicarMigracion(t, pool, "000008_agent_push.up.sql")

	for _, columna := range []struct{ table, name string }{
		{"scans", "agent_id"},
		{"watchlist_items", "deleted_at"},
	} {
		var existe bool
		if err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = $1
				  AND column_name = $2)`,
			columna.table, columna.name).Scan(&existe); err != nil {
			t.Fatalf("comprobar columna %s.%s: %v", columna.table, columna.name, err)
		}
		if !existe {
			t.Fatalf("falta la columna %s.%s", columna.table, columna.name)
		}
	}

	var tabla *string
	if err := pool.QueryRow(ctx,
		`SELECT to_regclass('public.agent_tokens')::text`).Scan(&tabla); err != nil {
		t.Fatalf("comprobar agent_tokens: %v", err)
	}
	if tabla == nil {
		t.Fatal("la tabla agent_tokens no existe")
	}

	const indice = "uq_watchlist_items_label_active"
	var indiceExiste bool
	if err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM pg_indexes
			WHERE schemaname = 'public' AND tablename = 'watchlist_items'
			  AND indexname = $1)`, indice).Scan(&indiceExiste); err != nil {
		t.Fatalf("comprobar índice %s: %v", indice, err)
	}
	if !indiceExiste {
		t.Fatalf("falta el índice único parcial %s", indice)
	}

	const etiqueta = "mig8 etiqueta"
	limpiar := func() {
		pool.Exec(context.Background(),
			`DELETE FROM watchlist_items WHERE label = $1`, etiqueta)
	}
	limpiar()
	t.Cleanup(limpiar)

	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode)
		VALUES ($1, 'acme', 'widget', 'exact')`, etiqueta); err != nil {
		t.Fatalf("insertar activo: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode)
		VALUES ($1, 'acme', 'widget', 'exact')`, etiqueta); err == nil {
		t.Fatal("un duplicado activo debía violar el índice parcial")
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO watchlist_items (label, vendor, product, match_mode, deleted_at)
		VALUES ($1, 'acme', 'widget', 'exact', now())`, etiqueta); err != nil {
		t.Fatalf("un duplicado borrado debía permitirse: %v", err)
	}
}
