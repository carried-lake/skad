// Package inventory orquesta la demo: descubre los servicios de la máquina,
// carga el catálogo de CVEs (fixtures JSON o Postgres) y cruza ambos.
package inventory

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
)

// Rutas por defecto de los artefactos de la demo.
const (
	DefaultMappingPath = "demo/mapping.json"
	DefaultCatalogPath = "demo/catalog.json"
)

// Orígenes del catálogo cargado.
const (
	SourceFixtures = "fixtures"
	SourcePostgres = "postgres"
	SourceNone     = "none"
)

// Options configura una carga del inventario.
type Options struct {
	MappingPath string
	CatalogPath string
	DatabaseURL string
	// Fixtures fuerza el catálogo JSON e ignora DatabaseURL.
	Fixtures bool
	// Runner permite inyectar un descubrimiento falso en los tests.
	Runner discovery.Runner
}

// Bundle es el resultado de Load: inventario + catálogo listo para consultar.
type Bundle struct {
	Inventory *discovery.Inventory
	Catalog   catalog.Store
	Snapshot  string
	Source    string
	Warnings  []string

	close func()
}

// Close libera el pool de Postgres si se abrió.
func (b *Bundle) Close() {
	if b != nil && b.close != nil {
		b.close()
	}
}

// Load descubre servicios y carga el catálogo. Un fallo del catálogo no
// invalida el inventario: se degrada a SourceNone y queda como warning, para
// que la TUI pueda mostrar un banner.
func Load(ctx context.Context, opts Options) (*Bundle, error) {
	if opts.MappingPath == "" {
		opts.MappingPath = DefaultMappingPath
	}
	if opts.CatalogPath == "" {
		opts.CatalogPath = DefaultCatalogPath
	}

	mapping, err := discovery.LoadMapping(opts.MappingPath)
	if err != nil {
		return nil, err
	}

	runner := opts.Runner
	if runner == nil {
		runner = discovery.ExecRunner{}
	}

	inv, err := discovery.Discover(ctx, runner, mapping)
	if err != nil {
		return nil, err
	}

	bundle := &Bundle{
		Inventory: inv,
		Source:    SourceNone,
		Warnings:  append([]string{}, inv.Warnings...),
	}

	if err := bundle.loadCatalog(ctx, opts); err != nil {
		return nil, err
	}
	return bundle, nil
}

func (b *Bundle) loadCatalog(ctx context.Context, opts Options) error {
	if !opts.Fixtures && opts.DatabaseURL != "" {
		pool, err := pgxpool.New(ctx, opts.DatabaseURL)
		if err == nil {
			store := catalog.NewPostgres(pool)
			if err := store.Load(ctx); err == nil {
				if counts, err := store.Counts(ctx); err == nil {
					b.use(store, counts, SourcePostgres)
					b.close = pool.Close
					return nil
				} else {
					b.Warnings = append(b.Warnings, "catálogo en Postgres no disponible: "+err.Error())
				}
			} else {
				b.Warnings = append(b.Warnings, "base de datos no disponible: "+err.Error())
			}
			pool.Close()
		} else {
			b.Warnings = append(b.Warnings, "base de datos no disponible: "+err.Error())
		}
	}

	store := catalog.NewJSON(opts.CatalogPath)
	if err := store.Load(ctx); err != nil {
		if opts.Fixtures {
			return fmt.Errorf("inventory: catálogo de fixtures: %w", err)
		}
		b.Warnings = append(b.Warnings, "catálogo no disponible: "+err.Error())
		b.Inventory.SetCounts(nil)
		return nil
	}

	counts, err := store.Counts(ctx)
	if err != nil {
		if opts.Fixtures {
			return fmt.Errorf("inventory: contar catálogo: %w", err)
		}
		b.Warnings = append(b.Warnings, "catálogo no disponible: "+err.Error())
		b.Inventory.SetCounts(nil)
		return nil
	}

	b.use(store, counts, SourceFixtures)
	return nil
}

func (b *Bundle) use(store catalog.Store, counts map[string]catalog.Count, source string) {
	converted := make(map[string]discovery.Count, len(counts))
	for product, count := range counts {
		converted[product] = discovery.Count{
			Reviewed:  count.Reviewed,
			Affecting: count.Affecting,
		}
	}

	b.Inventory.SetCounts(converted)
	b.Inventory.Snapshot = store.Snapshot()
	b.Catalog = store
	b.Snapshot = b.Inventory.Snapshot
	b.Source = source
}
