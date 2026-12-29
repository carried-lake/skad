package inventory

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/progress"
	"github.com/fabian/skad/internal/store"
)

type loadInputs struct {
	Mapping   *discovery.Mapping
	Runner    discovery.Runner
	Selection discovery.Selection
}

func resolveInputs(ctx context.Context, opts Options) (loadInputs, error) {
	mapping, err := loadMapping(opts)
	if err != nil {
		return loadInputs{}, err
	}
	runner, selection, err := resolveSelection(ctx, opts)
	if err != nil {
		return loadInputs{}, err
	}
	return loadInputs{Mapping: mapping, Runner: runner, Selection: selection}, nil
}

func discoverInventory(ctx context.Context, opts Options, inputs loadInputs) (*discovery.Inventory, discovery.WindowsData, error) {
	if inputs.Selection.Family == discovery.FamilyWindows {
		return discoverWindowsInventory(ctx, opts, inputs.Mapping, inputs.Selection)
	}
	inv, err := discovery.DiscoverWith(ctx, inputs.Runner, inputs.Mapping, inputs.Selection)
	if err != nil {
		return nil, discovery.WindowsData{}, err
	}
	return inv, discovery.WindowsData{}, nil
}

func newBundle(inv *discovery.Inventory, opts Options) *Bundle {
	return &Bundle{
		Inventory:       inv,
		Source:          SourceNone,
		Warnings:        append([]string{}, inv.Warnings...),
		ContractVersion: ContractVersion,
		Host:            resolveHost(opts.Host),
		AgentID:         strings.TrimSpace(opts.AgentID),
		ScannedAt:       resolveScannedAt(opts.ScannedAt),
		SkadVersion:     resolveSkadVersion(opts.SkadVersion),
	}
}

func resolveSkadVersion(version string) string {
	if strings.TrimSpace(version) == "" {
		return "dev"
	}
	return strings.TrimSpace(version)
}

func detectCatalog(ctx context.Context, bundle *Bundle, opts Options, inputs loadInputs, windowsData discovery.WindowsData) error {
	if opts.Fixtures {
		if inputs.Selection.Family == discovery.FamilyWindows {
			bundle.loadWindowsDetection(ctx, opts, windowsData, true)
		} else if err := bundle.loadCatalog(ctx, opts, SourceFixtures); err != nil {
			return err
		}
		return nil
	}
	if inputs.Selection.Family == discovery.FamilyWindows {
		bundle.loadWindowsDetection(ctx, opts, windowsData, false)
		return nil
	}
	if opts.CatalogExplicit {
		if inputs.Selection.Family != discovery.FamilyDebian {
			bundle.Warnings = append(bundle.Warnings,
				"catálogo explícito: puede no corresponder a la distro "+inputs.Selection.Family)
		}
		return bundle.loadCatalog(ctx, opts, SourceCatalog)
	}
	if err := bundle.loadNative(ctx, opts, inputs.Mapping, inputs.Runner); err != nil {
		bundle.Warnings = append(bundle.Warnings,
			"detección nativa no disponible: "+err.Error())
		return bundle.loadFallbackCatalog(ctx, opts, inputs.Selection.Family)
	}
	return nil
}

func enrichBundle(ctx context.Context, bundle *Bundle, opts Options) {
	bundle.enrich(ctx, opts.Enricher)
	bundle.loadNews(ctx, opts.News)
	bundle.resolveMetadata(ctx, opts.Metadata, opts.Fixtures)
}

func reviewBundle(ctx context.Context, bundle *Bundle, opts Options, family string, runner discovery.Runner) {
	if opts.Exposure != nil {
		progress.Emit(ctx, progress.Event{Phase: progress.PhaseExposure, State: progress.StateConsulting})
	}
	bundle.reviewExposure(ctx, fixtureExposure(opts, family), runner)
}

func prioritizeBundle(ctx context.Context, bundle *Bundle, opts Options) {
	progress.Emit(ctx, progress.Event{Phase: progress.PhasePriority, State: progress.StateConsulting})
	bundle.buildPriority(ctx, opts)
}

// persistScan guarda el escaneo, calcula el diff y degrada fallos a warning.
func persistScan(ctx context.Context, bundle *Bundle, saver Saver) {
	if saver == nil {
		return
	}
	current, err := buildScan(ctx, bundle)
	if err != nil {
		bundle.Warnings = append(bundle.Warnings, "no se pudo guardar el escaneo: "+err.Error())
		return
	}

	previous, err := saver.LatestScan(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		previous = nil
		bundle.Diff = history.Compare(nil, current)
	case err != nil:
		bundle.Warnings = append(bundle.Warnings,
			"no se pudo leer el escaneo anterior: "+err.Error())
	default:
		bundle.Diff = history.Compare(previous, current)
	}

	id, err := saver.SaveScan(ctx, *current)
	if err != nil {
		err = fmt.Errorf("inventory: guardar escaneo: %w", err)
		bundle.Warnings = append(bundle.Warnings, "no se pudo guardar el escaneo: "+err.Error())
		return
	}
	bundle.ScanID = id
	bundle.Saved = true
}
