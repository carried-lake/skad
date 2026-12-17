package tui

import (
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
)

// Update aplica una transición pura: nunca muta el modelo recibido, siempre
// devuelve una copia. El I/O solo aparece a través de los comandos.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case pingTickMsg:
		if !m.loading || len(m.services) > 0 {
			return m, nil
		}
		m.pingFrame = (m.pingFrame + 1) % pingFrameCount
		return m, pingTickCmd()

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m.clamp(), nil

	case inventoryMsg:
		if m.res == nil {
			m.res = &resources{}
		}
		if m.res.bundle != nil {
			m.res.bundle.Close()
		}
		m.res.bundle = msg.bundle
		m = m.withInventory(msg.bundle)
		m = m.maybeOpenSurvey()
		m, contextCmd := m.requestContext()
		m, watchCmd := m.requestWatchlist()
		return m, tea.Batch(m.catalogCommand(), contextCmd, watchCmd)

	case watchlistMsg:
		if msg.seq != m.watchlistSeq {
			return m, nil
		}
		if msg.err != nil {
			return m.setWatchlistError(msg.err), nil
		}
		m.watchlistErr = nil
		m.watchlistCVEs = matchWatchlist(m.watchlistItems, msg.cves)
		m = m.clampWatchlist()
		return m, nil

	case watchlistListMsg:
		if msg.err != nil {
			return m.setWatchlistError(msg.err), nil
		}
		m.watchlistItems = msg.items
		m.watchlistErr = nil
		if m.survey.open {
			m = m.rebaseSurveyItems()
			m.survey.err = nil
		}
		m = m.clampWatchlist()
		return m.requestWatchlist()

	case surveyResultMsg:
		if msg.err != nil {
			m.survey.err = msg.err
			return m, nil
		}
		m.watchlistItems = msg.items
		m.watchlistErr = nil
		m = m.finishSurvey(true, msg.added, msg.deleted)
		m = m.clampWatchlist()
		return m.requestWatchlist()

	case contextMsg:
		return m.handleContextMsg(msg)

	case cvesMsg:
		m.cves = msg.cves
		m.cveCursor = 0
		m.cveOffset = 0
		return m.clampCVEs(), nil

	case errMsg:
		m.loading = false
		m.err = msg.err
		m = m.maybeOpenSurvey()
		return m, nil

	case tea.KeyPressMsg:
		return m.handleKey(msg)
	}

	return m, nil
}

// withInventory incorpora un bundle recién cargado y deja la vista lista.
func (m Model) withInventory(bundle *inventory.Bundle) Model {
	m.services = bundle.Inventory.All
	m.findings = append([]exposure.Finding{}, bundle.Findings...)
	m.totals = bundle.Inventory.Totals
	m.snapshot = bundle.Snapshot
	m.source = bundle.Source
	m.sources = append([]store.Source{}, bundle.Sources...)
	m.warnings = append([]string{}, bundle.Warnings...)
	m.distro = bundle.Inventory.Distro
	m.packageBackend = bundle.Inventory.PackageBackend
	m.packageSource = bundle.Inventory.PackageSource
	m.runtime = m.resolveRuntime()
	m.catalogProducts = append([]string{}, bundle.CatalogProducts...)
	m.candidates = append([]priority.Candidate{}, bundle.Candidates...)
	m.diff = bundle.Diff
	m.level = m.level.Normalize()
	if m.epssThreshold <= 0 {
		m.epssThreshold = priority.DefaultEPSSThreshold
	}
	m.loading = false
	m.pingFrame = 0
	m.err = nil
	m.popup = nil
	m.popupScroll = 0
	m.cursor = 0
	m.offset = 0
	m.cveCursor = 0
	m.cveOffset = 0
	m.priorityCursor = 0
	m.priorityOffset = 0
	m.detailOffset = 0
	m = m.classify()
	return m.clamp()
}

func (m Model) catalogCommand() tea.Cmd {
	if m.res == nil || m.res.bundle == nil || m.res.bundle.Catalog == nil {
		return nil
	}
	products := catalogProducts(m.res.bundle.Inventory)
	if len(products) == 0 {
		return nil
	}
	return catalogCmd(m.ctx, m.res.bundle.Catalog, products)
}

func (m Model) handleKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	if key == "ctrl+c" {
		return m, tea.Quit
	}

	if m.surveyResult.open {
		return m.handleSurveyResultKey(msg)
	}

	if m.survey.open {
		return m.handleSurveyKey(msg)
	}

	if m.help {
		switch key {
		case "esc", "?", "q":
			m.help = false
		}
		return m, nil
	}

	if m.popup != nil {
		switch key {
		case "esc", "q", "enter":
			m.popup = nil
			m.popupScroll = 0
		case "down", "j":
			m.popupScroll = clamp(m.popupScroll+1, 0, m.popupMaxScroll())
		case "up", "k":
			m.popupScroll = clamp(m.popupScroll-1, 0, m.popupMaxScroll())
		case "pgdown", " ":
			m.popupScroll = clamp(m.popupScroll+m.popupPage(), 0, m.popupMaxScroll())
		case "pgup":
			m.popupScroll = clamp(m.popupScroll-m.popupPage(), 0, m.popupMaxScroll())
		case "home":
			m.popupScroll = 0
		case "end":
			m.popupScroll = m.popupMaxScroll()
		}
		return m, nil
	}

	if m.filtering {
		return m.handleFilterKey(msg)
	}

	if next, handled := m.switchTab(key); handled {
		return next, nil
	}

	if m.view == viewChanges {
		switch key {
		case "esc", "n":
			m.view = viewPriority
		case "q":
			return m, tea.Quit
		}
		return m, nil
	}

	switch key {
	case "q":
		return m, tea.Quit
	case "?":
		m.help = true
	case "n":
		m.view = viewChanges
	case "e":
		if m.view == viewTechnologies {
			m = m.openSurvey()
		}
	case "v":
		if m.view == viewInventory {
			m.view = viewPriority
		} else {
			m.view = viewInventory
		}
		m.focus = focusServices
		m = m.clamp()
	case "s":
		before, hadBefore := m.selectedCandidate()
		m.level = m.level.Next()
		m.priorityCursor = 0
		m.priorityOffset = 0
		m.detailOffset = 0
		m = m.classify()
		after, hasAfter := m.selectedCandidate()
		if hasAfter && (!hadBefore || after.Key != before.Key) {
			return m.requestContext()
		}
	case "/":
		if m.view == viewInventory {
			m.filtering = true
			m.filterDraft = m.filter
		}
	case "a":
		if m.view == viewInventory {
			m.all = !m.all
			m.cursor = 0
			m.offset = 0
			m.cveCursor = 0
			m.cveOffset = 0
			m = m.clamp()
		}
	case "r":
		m.loading = true
		m.err = nil
		m, contextCmd := m.requestContext()
		return m, tea.Batch(refreshCmd(m.ctx, m.opts.Inventory), contextCmd)
	case "tab":
		if m.focus == focusServices {
			m.focus = focusDetail
		} else {
			m.focus = focusServices
		}
		if m.view == viewTechnologies {
			m = m.clampWatchlist()
		} else {
			m = m.clampCVEs()
		}
	case "up", "k":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(-1)
		} else if m.view == viewPriority {
			if m.focus == focusDetail {
				m = m.scrollDetail(-1)
			} else {
				return m.movePriorityWithContext(-1)
			}
		} else {
			m = m.move(-1)
		}
	case "down", "j":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(1)
		} else if m.view == viewPriority {
			if m.focus == focusDetail {
				m = m.scrollDetail(1)
			} else {
				return m.movePriorityWithContext(1)
			}
		} else {
			m = m.move(1)
		}
	case "pgup":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(-5)
		} else if m.view == viewPriority {
			if m.focus == focusDetail {
				m = m.scrollDetail(-m.detailPage())
			} else {
				return m.movePriorityWithContext(-m.priorityPanelRows())
			}
		} else if m.view == viewInventory {
			m = m.move(-5)
		}
	case "pgdown":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(5)
		} else if m.view == viewPriority {
			if m.focus == focusDetail {
				m = m.scrollDetail(m.detailPage())
			} else {
				return m.movePriorityWithContext(m.priorityPanelRows())
			}
		} else if m.view == viewInventory {
			m = m.move(5)
		}
	case "home":
		if m.view == viewPriority {
			if m.focus == focusDetail {
				m.detailOffset = 0
			} else {
				return m.movePriorityWithContext(-len(m.visibleCandidates()))
			}
		}
	case "end":
		if m.view == viewPriority {
			if m.focus == focusDetail {
				m.detailOffset = m.detailMaxScroll()
			} else {
				return m.movePriorityWithContext(len(m.visibleCandidates()))
			}
		}
	case "enter":
		if m.view == viewTechnologies {
			if cve, ok := m.selectedWatchlistCVE(); ok {
				cve := cve
				m.popup = &cve
				m.popupScroll = 0
			}
		} else if m.view == viewPriority {
			m = m.openPriorityPopup()
		} else if cve, ok := m.selectedCVE(); ok {
			cve := cve
			m.popup = &cve
			m.popupScroll = 0
		}
	case "esc":
		if m.view == viewAgents {
			m.view = viewPriority
			return m, nil
		}
		if m.view == viewTechnologies {
			if m.focus == focusDetail {
				m.focus = focusServices
			} else {
				m.view = viewPriority
			}
			return m, nil
		}
		if m.focus == focusDetail {
			m.focus = focusServices
		} else if m.view == viewInventory && m.filter != "" {
			m.filter = ""
			m.cursor = 0
			m.offset = 0
			m = m.clamp()
		}
	}
	return m, nil
}

// openPriorityPopup encuentra la CVE del candidato para reutilizar el popup;
// los hallazgos de exposición no tienen descripción navegable.
func (m Model) openPriorityPopup() Model {
	candidate, ok := m.selectedCandidate()
	if !ok || candidate.CVEID == "" {
		return m
	}
	for _, cve := range m.cves {
		if cve.CVEID == candidate.CVEID && cve.Product == candidate.Service {
			cve := cve
			m.popup = &cve
			m.popupScroll = 0
			return m
		}
	}
	cve := catalog.CVE{
		CVEID: candidate.CVEID, Product: candidate.Service,
		Severity: candidate.Severity, Summary: candidate.Summary,
		FixedVersion: candidate.FixedVersion, Status: "afecta",
		Source: candidate.Source, KEV: candidate.KEV, EPSS: candidate.EPSS,
	}
	m.popup = &cve
	m.popupScroll = 0
	return m
}

func (m Model) handleFilterKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "enter":
		m.filtering = false
		m.filterDraft = ""
		m.cursor = 0
		m.offset = 0
		m = m.clamp()
		return m, nil
	case "esc":
		m.filtering = false
		m.filter = m.filterDraft
		m.filterDraft = ""
		m.cursor = 0
		m.offset = 0
		m = m.clamp()
		return m, nil
	case "backspace":
		m.filter = trimLastRune(m.filter)
	case "ctrl+u":
		m.filter = ""
	default:
		if text := msg.Key().Text; text != "" {
			m.filter += text
		}
	}
	m.cursor = 0
	m.offset = 0
	m.cveCursor = 0
	m.cveOffset = 0
	m = m.clamp()
	return m, nil
}

func trimLastRune(value string) string {
	runes := []rune(value)
	if len(runes) == 0 {
		return value
	}
	return string(runes[:len(runes)-1])
}

// switchTab aplica las teclas numéricas de pestaña.
func (m Model) switchTab(key string) (Model, bool) {
	switch key {
	case "1":
		m.view = viewPriority
		m.focus = focusServices
		return m.clamp(), true
	case "2":
		m.view = viewInventory
		m.focus = focusServices
		return m.clamp(), true
	case "3":
		m.view = viewChanges
		return m, true
	case "4":
		m.view = viewTechnologies
		m.focus = focusServices
		return m.clampWatchlist(), true
	case "5":
		m.view = viewAgents
		return m, true
	}
	return m, false
}

func (m Model) moveTechnologies(delta int) Model {
	if m.focus == focusDetail {
		item, ok := m.selectedWatchlistItem()
		if !ok {
			return m
		}
		cves := m.watchlistCVEsFor(item)
		if len(cves) == 0 {
			return m
		}
		m.watchlistCVECursor = clamp(m.watchlistCVECursor+delta, 0, len(cves)-1)
		return m
	}
	if len(m.watchlistItems) == 0 {
		return m
	}
	m.watchlistCursor = clamp(m.watchlistCursor+delta, 0, len(m.watchlistItems)-1)
	m.watchlistCVECursor = 0
	m.watchlistCVEOffset = 0
	return m.clampWatchlist()
}

func (m Model) move(delta int) Model {
	if m.focus == focusServices {
		services := m.visibleServices()
		if len(services) == 0 {
			return m
		}
		m.cursor = clamp(m.cursor+delta, 0, len(services)-1)
		if rows := m.serviceRows(); rows > 0 {
			if m.cursor < m.offset {
				m.offset = m.cursor
			}
			if m.cursor >= m.offset+rows {
				m.offset = m.cursor - rows + 1
			}
		}
		// Al cambiar de servicio el detalle vuelve al primer CVE.
		m.cveCursor = 0
		m.cveOffset = 0
		return m.clampCVEs()
	}

	cves := m.currentCVEs()
	if len(cves) == 0 {
		return m
	}
	m.cveCursor = clamp(m.cveCursor+delta, 0, len(cves)-1)
	if rows := m.cveRows(); rows > 0 {
		if m.cveCursor < m.cveOffset {
			m.cveOffset = m.cveCursor
		}
		if m.cveCursor >= m.cveOffset+rows {
			m.cveOffset = m.cveCursor - rows + 1
		}
	}
	return m
}

func (m Model) movePriority(delta int) Model {
	candidates := m.visibleCandidates()
	if len(candidates) == 0 {
		return m
	}
	m.priorityCursor = clamp(m.priorityCursor+delta, 0, len(candidates)-1)
	m.detailOffset = 0

	row := m.priorityRowIndex(m.priorityCursor)
	rows := m.priorityPanelRows()
	if rows > 0 {
		if row < m.priorityOffset {
			m.priorityOffset = row
		}
		if row >= m.priorityOffset+rows {
			m.priorityOffset = row - rows + 1
		}
	}
	return m
}

func (m Model) priorityPanelRows() int {
	return max(m.priorityTopHeight()-3, 1)
}

// detailViewportHeight es el alto de contenido bajo el título del detalle.
func (m Model) detailViewportHeight() int {
	return max(m.priorityTopHeight()-3, 1)
}

func (m Model) detailMaxScroll() int {
	_, rightW := m.priorityPanelWidths()
	contentW := max(rightW-4, 1)
	return max(len(m.priorityDetailLines(contentW))-m.detailViewportHeight(), 0)
}

func (m Model) detailPage() int {
	return max(m.detailViewportHeight()-1, 1)
}

func (m Model) scrollDetail(delta int) Model {
	m.detailOffset = clamp(m.detailOffset+delta, 0, m.detailMaxScroll())
	return m
}

// serviceRows estima cuántas filas de la lista caben con el layout actual.
func (m Model) serviceRows() int {
	rows := m.bodyHeight() - 2 - 1 // borde + título
	if m.filtering || m.filter != "" {
		rows--
	}
	return max(rows, 1)
}

// cveRows estima cuántas CVEs caben en el detalle (máximo 15, como el plan).
func (m Model) cveRows() int {
	rows := m.bodyHeight() - 2 - 8
	return clamp(rows, 1, 15)
}

func (m Model) bodyHeight() int {
	height := m.height - m.headerHeight() - m.bannerHeight() - m.footerHeight()
	return max(height, 3)
}

func (m Model) headerHeight() int {
	if m.showPing() {
		return pingHeight + 1
	}
	return 5
}

func (m Model) bannerHeight() int {
	if m.hasBanner() {
		return 1
	}
	return 0
}

func (m Model) hasBanner() bool {
	if m.loading && len(m.services) == 0 {
		return false
	}
	return m.source == inventory.SourceFixtures || len(m.warnings) > 0 || m.err != nil
}

func (m Model) statusLine() string {
	selected, ok := m.selectedService()
	if !ok {
		return "sin servicios"
	}
	counts := "—"
	if selected.Catalog {
		counts = fmt.Sprintf("%d/%d", selected.CVEs, selected.Reviewed)
	}
	return fmt.Sprintf("%s · %s · %s", selected.Name, shortVersion(selected.Version), counts)
}
