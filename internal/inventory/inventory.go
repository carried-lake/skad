// Package inventory orquesta la demo: descubre los servicios de la máquina,
// carga el catálogo JSON de CVEs y cruza ambos.
package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

// Rutas por defecto de los artefactos de la demo.
const (
	DefaultMappingPath = "demo/mapping.json"
	DefaultCatalogPath = "demo/catalog.json"
)

// Orígenes del catálogo cargado.
const (
	SourceFixtures = "fixtures"
	SourceNone     = "none"
)

// Options configura una carga del inventario.
type Options struct {
	MappingPath string
	CatalogPath string
	// Fixtures fuerza el catálogo JSON y falla si no se puede cargar.
	Fixtures bool
	// Runner permite inyectar un descubrimiento falso en los tests.
	Runner discovery.Runner
	// Saver persiste el escaneo al terminar; nil desactiva el historial.
	Saver Saver
}

// Saver es la parte de store.Store que usa el orquestador.
type Saver interface {
	SaveScan(ctx context.Context, scan store.Scan) (int64, error)
}

// Bundle es el resultado de Load: inventario + catálogo listo para consultar.
type Bundle struct {
	Inventory *discovery.Inventory
	Catalog   catalog.Store
	Snapshot  string
	Source    string
	Warnings  []string
}

// Close se mantiene para la TUI; el catálogo JSON no retiene recursos.
func (b *Bundle) Close() {}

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
	if opts.Saver != nil {
		if err := saveScan(ctx, opts.Saver, bundle); err != nil {
			bundle.Warnings = append(bundle.Warnings, "no se pudo guardar el escaneo: "+err.Error())
		}
	}
	return bundle, nil
}

func saveScan(ctx context.Context, saver Saver, bundle *Bundle) error {
	payload, err := json.Marshal(bundle.Inventory)
	if err != nil {
		return fmt.Errorf("inventory: serializar inventario: %w", err)
	}
	if _, err := saver.SaveScan(ctx, store.Scan{
		ScannedAt: time.Now().UTC(),
		Inventory: payload,
	}); err != nil {
		return fmt.Errorf("inventory: guardar escaneo: %w", err)
	}
	return nil
}

func (b *Bundle) loadCatalog(ctx context.Context, opts Options) error {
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
