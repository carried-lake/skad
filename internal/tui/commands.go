package tui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
)

// Mensajes que cruzan el límite entre I/O y Update.
type inventoryMsg struct {
	bundle *inventory.Bundle
}

type cvesMsg struct {
	cves []catalog.CVE
}

type errMsg struct {
	err error
}

// discoverCmd descubre servicios y carga el catálogo. Es el único punto que
// ejecuta systemctl/podman y lee el catálogo desde la TUI.
func discoverCmd(ctx context.Context, opts inventory.Options) tea.Cmd {
	return func() tea.Msg {
		bundle, err := inventory.Load(ctx, opts)
		if err != nil {
			return errMsg{err: err}
		}
		return inventoryMsg{bundle: bundle}
	}
}

// catalogCmd consulta las CVEs de los productos mapeados en una sola pasada.
func catalogCmd(ctx context.Context, store catalog.Store, products []string) tea.Cmd {
	return func() tea.Msg {
		cves, err := store.ByProducts(ctx, products)
		if err != nil {
			return errMsg{err: err}
		}
		return cvesMsg{cves: cves}
	}
}

// refreshCmd vuelve a descubrir y recargar el catálogo (tecla r).
func refreshCmd(ctx context.Context, opts inventory.Options) tea.Cmd {
	return discoverCmd(ctx, opts)
}
