package tui

import (
	"context"
	"sort"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/watchapp"
	"github.com/fabian/skad/internal/watchlist"
)

// WatchlistStore es la persistencia local que usa la TUI.
type WatchlistStore interface {
	WatchlistAll(ctx context.Context) ([]watchlist.LocalItem, error)
	WatchlistAdd(ctx context.Context, label string, aliases []string) (watchlist.LocalItem, error)
	WatchlistDelete(ctx context.Context, id int64) error
}

type watchlistMsg struct {
	seq  int
	cves []catalog.CVE
	err  error
}

type watchlistListMsg struct {
	items []watchlist.LocalItem
	err   error
}

// watchlistProducts arma la consulta con etiquetas y aliases normalizados.
func watchlistProducts(items []watchlist.LocalItem) []string {
	seen := make(map[string]bool)
	products := make([]string, 0)
	for _, item := range items {
		values := append([]string{item.Label}, item.Aliases...)
		for _, value := range values {
			value = watchlist.Normalizar(value)
			if value == "" || seen[value] {
				continue
			}
			seen[value] = true
			products = append(products, value)
		}
	}
	sort.Strings(products)
	return products
}

// watchlistKnown distingue "producto fuera de catálogo" de "0 CVEs".
func (m Model) watchlistKnown(item watchlist.LocalItem) bool {
	if len(m.watchlistCVEsFor(item)) > 0 {
		return true
	}
	for _, product := range m.catalogProducts {
		if watchlist.CoincideProducto(item, product) {
			return true
		}
	}
	return false
}

func (m Model) watchlistCVEsFor(item watchlist.LocalItem) []watchapp.CVEMatch {
	out := make([]watchapp.CVEMatch, 0)
	for _, match := range m.watchlistCVEs {
		for _, label := range match.Labels {
			if label == item.Label {
				out = append(out, match)
				break
			}
		}
	}
	return out
}

func (m Model) selectedWatchlistItem() (watchlist.LocalItem, bool) {
	if len(m.watchlistItems) == 0 {
		return watchlist.LocalItem{}, false
	}
	cursor := clamp(m.watchlistCursor, 0, len(m.watchlistItems)-1)
	return m.watchlistItems[cursor], true
}

func (m Model) selectedWatchlistCVE() (catalog.CVE, bool) {
	item, ok := m.selectedWatchlistItem()
	if !ok {
		return catalog.CVE{}, false
	}
	cves := m.watchlistCVEsFor(item)
	if len(cves) == 0 {
		return catalog.CVE{}, false
	}
	cursor := clamp(m.watchlistCVECursor, 0, len(cves)-1)
	return cves[cursor].CVE, true
}

func (m Model) clampWatchlist() Model {
	if len(m.watchlistItems) == 0 {
		m.watchlistCursor = 0
		m.watchlistOffset = 0
		m.watchlistCVECursor = 0
		m.watchlistCVEOffset = 0
		return m
	}
	m.watchlistCursor = clamp(m.watchlistCursor, 0, len(m.watchlistItems)-1)
	m.watchlistOffset = clamp(m.watchlistOffset, 0, len(m.watchlistItems)-1)
	if item, ok := m.selectedWatchlistItem(); ok {
		cves := m.watchlistCVEsFor(item)
		if len(cves) == 0 {
			m.watchlistCVECursor = 0
			m.watchlistCVEOffset = 0
		} else {
			m.watchlistCVECursor = clamp(m.watchlistCVECursor, 0, len(cves)-1)
			m.watchlistCVEOffset = clamp(m.watchlistCVEOffset, 0, len(cves)-1)
		}
	}
	return m
}

// requestWatchlist pide las CVEs vigentes y descarta respuestas viejas por seq.
func (m Model) requestWatchlist() (Model, tea.Cmd) {
	m.watchlistSeq++
	if len(m.watchlistItems) == 0 {
		m.watchlistCVEs = nil
		m.watchlistErr = nil
		return m, nil
	}
	if m.res == nil || m.res.bundle == nil || m.res.bundle.Catalog == nil {
		return m, nil
	}
	products := watchlistProducts(m.watchlistItems)
	if len(products) == 0 {
		m.watchlistCVEs = nil
		return m, nil
	}
	return m, watchlistCmd(m.ctx, m.res.bundle.Catalog, products, m.watchlistSeq)
}

func watchlistCmd(ctx context.Context, store catalog.Store, products []string, seq int) tea.Cmd {
	return func() tea.Msg {
		cves, err := store.ByProducts(ctx, products)
		return watchlistMsg{seq: seq, cves: cves, err: err}
	}
}

func watchlistAllCmd(ctx context.Context, store WatchlistStore) tea.Cmd {
	if store == nil {
		return nil
	}
	return func() tea.Msg {
		items, err := store.WatchlistAll(ctx)
		return watchlistListMsg{items: items, err: err}
	}
}

func (m Model) setWatchlistError(err error) Model {
	m.watchlistErr = err
	if m.survey.open {
		m.survey.err = err
	}
	return m
}

func sortWatchlistItems(items []watchlist.LocalItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Label != items[j].Label {
			return items[i].Label < items[j].Label
		}
		return items[i].ID < items[j].ID
	})
}
