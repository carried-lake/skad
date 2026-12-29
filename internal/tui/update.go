package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/watchapp"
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

	case progressMsg:
		if !m.loading {
			return m, nil
		}
		m.progress = m.progress.apply(msg.event)
		return m, nil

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
		m.watchlistCVEs = watchapp.Match(m.watchlistItems, msg.cves)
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
		before, hadCVE := m.selectedCVE()
		previousCursor := m.cveCursor
		m.cves = msg.cves
		if hadCVE {
			cves := m.currentCVEs()
			if index := findCVEIndex(cves, before.CVEID); index >= 0 {
				m.cveCursor = index
			} else if len(cves) > 0 {
				m.cveCursor = clamp(previousCursor, 0, len(cves)-1)
			}
		}
		m = m.clampCVEs()
		return m.ensureVisible(), nil

	case errMsg:
		m.loading = false
		m.progress = loadProgress{}
		m.err = msg.err
		m = m.maybeOpenSurvey()
		return m, nil

	case tea.KeyPressMsg:
		return m.handleKey(msg)

	case tea.MouseClickMsg:
		return m.handleMouse(msg)
	}

	return m, nil
}

type selectionSnapshot struct {
	hasService     bool
	serviceID      string
	serviceCursor  int
	hasCandidate   bool
	candidateKey   string
	priorityCursor int
	hasCVE         bool
	cveID          string
	cveCursor      int
}

func (m Model) captureSelection() selectionSnapshot {
	snapshot := selectionSnapshot{
		serviceCursor:  m.cursor,
		priorityCursor: m.priorityCursor,
		cveCursor:      m.cveCursor,
	}
	if service, ok := m.selectedService(); ok {
		snapshot.hasService = true
		snapshot.serviceID = serviceIdentity(service)
	}
	if candidate, ok := m.selectedCandidate(); ok {
		snapshot.hasCandidate = true
		snapshot.candidateKey = candidate.Key
	}
	if cve, ok := m.selectedCVE(); ok {
		snapshot.hasCVE = true
		snapshot.cveID = cve.CVEID
	}
	return snapshot
}

func serviceIdentity(service discovery.Service) string {
	name := strings.TrimSpace(service.Name)
	if unit := strings.TrimSpace(service.Unit); unit != "" {
		name = unit
	}
	return service.Kind + "\x00" + strings.ToLower(name)
}

func findServiceIndex(services []discovery.Service, id string) int {
	for i, service := range services {
		if serviceIdentity(service) == id {
			return i
		}
	}
	return -1
}

func findCandidateIndex(candidates []priority.Candidate, key string) int {
	for i, candidate := range candidates {
		if candidate.Key == key {
			return i
		}
	}
	return -1
}

func findCVEIndex(cves []catalog.CVE, id string) int {
	for i, cve := range cves {
		if strings.EqualFold(strings.TrimSpace(cve.CVEID), strings.TrimSpace(id)) {
			return i
		}
	}
	return -1
}

func (m Model) restoreSelection(snapshot selectionSnapshot) Model {
	if snapshot.hasCandidate {
		candidates := m.visibleCandidates()
		if index := findCandidateIndex(candidates, snapshot.candidateKey); index >= 0 {
			m.priorityCursor = index
		} else if len(candidates) > 0 {
			m.priorityCursor = clamp(snapshot.priorityCursor, 0, len(candidates)-1)
		}
	}
	if snapshot.hasService {
		services := m.visibleServices()
		if index := findServiceIndex(services, snapshot.serviceID); index >= 0 {
			m.cursor = index
		} else if len(services) > 0 {
			m.cursor = clamp(snapshot.serviceCursor, 0, len(services)-1)
		}
	}
	if snapshot.hasCVE {
		cves := m.currentCVEs()
		if index := findCVEIndex(cves, snapshot.cveID); index >= 0 {
			m.cveCursor = index
		} else if len(cves) > 0 {
			m.cveCursor = clamp(snapshot.cveCursor, 0, len(cves)-1)
		}
	}
	return m
}

// withInventory incorpora un bundle recién cargado y deja la vista lista.
func (m Model) withInventory(bundle *inventory.Bundle) Model {
	previous := m.captureSelection()
	m.services = bundle.Inventory.All
	m.findings = append([]exposure.Finding{}, bundle.Findings...)
	m.totals = bundle.Inventory.Totals
	m.snapshot = bundle.Snapshot
	m.source = bundle.Source
	m.scannedAt = bundle.ScannedAt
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
	m.progress = loadProgress{}
	m.err = nil
	m.popup = nil
	m.popupCandidate = nil
	m.popupPanel = popupPanelNone
	m.popupScroll = 0
	m.cursor = 0
	m.offset = 0
	m.cveCursor = 0
	m.cveOffset = 0
	m.priorityCursor = 0
	m.priorityOffset = 0
	m.detailOffset = 0
	m.changesOffset = 0
	m.report = priority.Build(m.candidates, m.level, m.epssThreshold)
	m = m.clampPriority()
	m = m.restoreSelection(previous)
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
			m.helpOffset = 0
		case "down", "j":
			m.helpOffset = clamp(m.helpOffset+1, 0, m.helpMaxScroll())
		case "up", "k":
			m.helpOffset = clamp(m.helpOffset-1, 0, m.helpMaxScroll())
		case "pgdown", " ":
			m.helpOffset = clamp(m.helpOffset+m.helpPage(), 0, m.helpMaxScroll())
		case "pgup":
			m.helpOffset = clamp(m.helpOffset-m.helpPage(), 0, m.helpMaxScroll())
		case "home":
			m.helpOffset = 0
		case "end":
			m.helpOffset = m.helpMaxScroll()
		}
		return m, nil
	}

	if m.hasPopup() {
		switch key {
		case "esc", "q", "enter":
			m = m.closePopup()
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

	switch key {
	case "q":
		return m, tea.Quit
	case "?":
		m.help = !m.help
		m.helpOffset = 0
	case "n":
		m = m.switchView(viewChanges)
	case "e":
		if m.view == viewTechnologies {
			m = m.openSurvey()
		}
	case "v":
		if m.view == viewInventory {
			m = m.switchView(viewPriority)
		} else {
			m = m.switchView(viewInventory)
		}
		m = m.clamp()
	case "s":
		if m.view == viewPriority {
			before, hadBefore := m.selectedCandidate()
			m.level = m.level.Next()
			m.priorityCursor = 0
			m.priorityOffset = 0
			m.detailOffset = 0
			m.solutionOffset = 0
			m.contextOffset = 0
			m.report = priority.Build(m.candidates, m.level, m.epssThreshold)
			m = m.clampPriority()
			after, hasAfter := m.selectedCandidate()
			if hasAfter && (!hadBefore || after.Key != before.Key) {
				return m.requestContext()
			}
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
		m.progress = loadProgress{}
		m.err = nil
		m, contextCmd := m.requestContext()
		return m, tea.Batch(refreshCmd(m.ctx, m.opts.Inventory), contextCmd)
	case "tab":
		m = m.cycleFocus()
		if m.view == viewTechnologies {
			m = m.clampWatchlist()
		} else if m.view == viewInventory {
			m = m.clampCVEs()
		}
	case "up", "k":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(-1)
		} else if m.view == viewPriority {
			switch m.focus {
			case focusDetail:
				m = m.scrollDetail(-1)
			case focusSolution:
				m = m.scrollSolution(-1)
			case focusContext:
				m = m.scrollContext(-1)
			default:
				return m.movePriorityWithContext(-1)
			}
		} else if m.view == viewChanges {
			m = m.scrollChanges(-1)
		} else {
			m = m.move(-1)
		}
	case "down", "j":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(1)
		} else if m.view == viewPriority {
			switch m.focus {
			case focusDetail:
				m = m.scrollDetail(1)
			case focusSolution:
				m = m.scrollSolution(1)
			case focusContext:
				m = m.scrollContext(1)
			default:
				return m.movePriorityWithContext(1)
			}
		} else if m.view == viewChanges {
			m = m.scrollChanges(1)
		} else {
			m = m.move(1)
		}
	case "pgup":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(-5)
		} else if m.view == viewPriority {
			switch m.focus {
			case focusDetail:
				m = m.scrollDetail(-m.detailPage())
			case focusSolution:
				m = m.scrollSolution(-m.solutionPage())
			case focusContext:
				m = m.scrollContext(-m.contextPage())
			default:
				return m.movePriorityWithContext(-m.priorityPageSize())
			}
		} else if m.view == viewChanges {
			m = m.scrollChanges(-m.changesPage())
		} else if m.view == viewInventory {
			m = m.move(-5)
		}
	case "pgdown":
		if m.view == viewTechnologies {
			m = m.moveTechnologies(5)
		} else if m.view == viewPriority {
			switch m.focus {
			case focusDetail:
				m = m.scrollDetail(m.detailPage())
			case focusSolution:
				m = m.scrollSolution(m.solutionPage())
			case focusContext:
				m = m.scrollContext(m.contextPage())
			default:
				return m.movePriorityWithContext(m.priorityPageSize())
			}
		} else if m.view == viewChanges {
			m = m.scrollChanges(m.changesPage())
		} else if m.view == viewInventory {
			m = m.move(5)
		}
	case "home":
		if m.view == viewChanges {
			m.changesOffset = 0
		} else if m.view == viewPriority {
			switch m.focus {
			case focusDetail:
				m.detailOffset = 0
			case focusSolution:
				m.solutionOffset = 0
			case focusContext:
				m.contextOffset = 0
			default:
				return m.movePriorityWithContext(-len(m.visibleCandidates()))
			}
		}
	case "end":
		if m.view == viewChanges {
			m.changesOffset = m.changesMaxScroll()
		} else if m.view == viewPriority {
			switch m.focus {
			case focusDetail:
				m.detailOffset = m.detailMaxScroll()
			case focusSolution:
				m.solutionOffset = m.solutionMaxScroll()
			case focusContext:
				m.contextOffset = m.contextMaxScroll()
			default:
				return m.movePriorityWithContext(len(m.visibleCandidates()))
			}
		}
	case "enter":
		switch m.view {
		case viewTechnologies:
			if cve, ok := m.selectedWatchlistCVE(); ok {
				cve := cve
				m = m.closePopup()
				m.popup = &cve
			} else {
				m = m.openWatchlistNoCVENotice()
			}
		case viewPriority:
			m = m.openPriorityPopup()
		case viewInventory:
			if cve, ok := m.selectedCVE(); ok {
				cve := cve
				m = m.closePopup()
				m.popup = &cve
			} else {
				m = m.openInventoryNoCVENotice()
			}
		}
	case "esc":
		if m.view == viewChanges {
			m = m.switchView(viewPriority)
			return m, nil
		}
		if m.view == viewPriority && m.focus != focusServices {
			m.focus = focusServices
			return m, nil
		}
		if m.view == viewAgents {
			m = m.switchView(viewPriority)
			return m, nil
		}
		if m.view == viewTechnologies {
			if m.focus == focusDetail {
				m.focus = focusServices
			} else {
				m = m.switchView(viewPriority)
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
	if !ok {
		return m
	}
	if m.focus == focusSolution {
		m = m.closePopup()
		m.popupPanel = popupPanelSolution
		return m
	}
	if m.focus == focusContext {
		m = m.closePopup()
		m.popupPanel = popupPanelContext
		return m
	}
	if candidate.CVEID == "" {
		selected := candidate
		m = m.closePopup()
		m.popupCandidate = &selected
		return m
	}
	status := m.candidateStatus(candidate)
	if candidate.ActionReason != "" {
		status = "no aplica"
	}
	for _, cve := range m.cves {
		if cve.CVEID == candidate.CVEID && cve.Product == candidate.Service {
			cve := cve
			if status != "" {
				cve.Status = status
			}
			cve.ActionReason = candidate.ActionReason
			m = m.closePopup()
			m.popup = &cve
			return m
		}
	}
	cve := catalog.CVE{
		CVEID: candidate.CVEID, Product: candidate.Service,
		Severity: candidate.Severity, Summary: candidate.Summary,
		FixedVersion: candidate.FixedVersion, Status: status,
		Source: candidate.Source, KEV: candidate.KEV, EPSS: candidate.EPSS,
		ActionReason: candidate.ActionReason,
	}
	m = m.closePopup()
	m.popup = &cve
	return m
}

func (m Model) closePopup() Model {
	m.popup = nil
	m.popupCandidate = nil
	m.popupPanel = popupPanelNone
	m.popupNoticeTitle = ""
	m.popupNotice = ""
	m.popupScroll = 0
	return m
}

func (m Model) openNotice(title, message string) Model {
	m = m.closePopup()
	m.popupPanel = popupPanelNotice
	m.popupNoticeTitle = title
	m.popupNotice = message
	return m
}

func (m Model) openInventoryNoCVENotice() Model {
	service, ok := m.selectedService()
	if !ok {
		return m.openNotice("Sin CVEs", "No hay ningún servicio seleccionado.")
	}
	name := strings.TrimSpace(service.Name)
	if name == "" {
		name = strings.TrimSpace(service.Label)
	}
	if name == "" {
		name = "el servicio"
	}
	return m.openNotice("Sin CVEs", fmt.Sprintf("El servicio %q no tiene CVEs en el catálogo.", name))
}

func (m Model) openWatchlistNoCVENotice() Model {
	item, ok := m.selectedWatchlistItem()
	if !ok {
		return m.openNotice("Sin CVEs", "No hay ninguna tecnología seleccionada.")
	}
	if !m.watchlistKnown(item) {
		return m.openNotice("Sin CVEs", fmt.Sprintf("El producto %q está fuera de catálogo y no tiene CVEs.", item.Label))
	}
	return m.openNotice("Sin CVEs", fmt.Sprintf("El producto %q no tiene CVEs en el catálogo.", item.Label))
}

func (m Model) hasPopup() bool {
	return m.popup != nil || m.popupCandidate != nil || m.popupPanel != popupPanelNone
}

func (m Model) candidateStatus(candidate priority.Candidate) string {
	if status := strings.TrimSpace(candidate.Status); status != "" {
		return status
	}
	for _, cve := range m.cves {
		if !strings.EqualFold(cve.CVEID, candidate.CVEID) {
			continue
		}
		if candidate.Service != "" && !strings.EqualFold(cve.Product, candidate.Service) {
			continue
		}
		if status := strings.TrimSpace(cve.Status); status != "" {
			return status
		}
	}
	return ""
}

func (m Model) cycleFocus() Model {
	switch m.view {
	case viewPriority:
		if _, _, showBottom := m.priorityLayout(m.bodyHeight()); !showBottom {
			if m.focus == focusServices {
				m.focus = focusDetail
			} else {
				m.focus = focusServices
			}
			return m
		}
		switch m.focus {
		case focusServices:
			m.focus = focusDetail
		case focusDetail:
			m.focus = focusSolution
		case focusSolution:
			m.focus = focusContext
		default:
			m.focus = focusServices
		}
	case viewInventory, viewTechnologies:
		if m.focus == focusServices {
			m.focus = focusDetail
		} else {
			m.focus = focusServices
		}
	}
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
		m = m.switchView(viewPriority)
		return m.clamp(), true
	case "2":
		m = m.switchView(viewInventory)
		return m.clamp(), true
	case "3":
		m = m.switchView(viewChanges)
		return m, true
	case "4":
		m = m.switchView(viewTechnologies)
		return m.clampWatchlist(), true
	case "5":
		m = m.switchView(viewAgents)
		return m, true
	}
	return m, false
}

func (m Model) switchView(target viewMode) Model {
	if m.view == target {
		if !validFocus(target, m.focus) {
			m.focus = focusServices
		}
		return m
	}
	m.viewFocus[m.view] = m.focus
	m.view = target
	m.focus = m.viewFocus[target]
	if !validFocus(target, m.focus) {
		m.focus = focusServices
	}
	return m
}

func validFocus(view viewMode, value focus) bool {
	switch view {
	case viewPriority:
		return value >= focusServices && value <= focusContext
	case viewInventory, viewTechnologies:
		return value == focusServices || value == focusDetail
	default:
		return value == focusServices
	}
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
	m.solutionOffset = 0
	m.contextOffset = 0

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

func (m Model) solutionViewportHeight() int {
	_, bottomH, show := m.priorityLayout(m.bodyHeight())
	if !show {
		return 1
	}
	return max(bottomH-3, 1)
}

func (m Model) solutionMaxScroll() int {
	solutionW, _ := m.bottomPanelWidths()
	return max(len(m.solutionLines(max(solutionW-4, 1)))-m.solutionViewportHeight(), 0)
}

func (m Model) solutionPage() int {
	return max(m.solutionViewportHeight()-1, 1)
}

func (m Model) scrollSolution(delta int) Model {
	m.solutionOffset = clamp(m.solutionOffset+delta, 0, m.solutionMaxScroll())
	return m
}

func (m Model) contextViewportHeight() int {
	_, bottomH, show := m.priorityLayout(m.bodyHeight())
	if !show {
		return 1
	}
	return max(bottomH-3, 1)
}

func (m Model) contextMaxScroll() int {
	_, contextW := m.bottomPanelWidths()
	return max(len(m.contextLines(max(contextW-4, 1)))-m.contextViewportHeight(), 0)
}

func (m Model) contextPage() int {
	return max(m.contextViewportHeight()-1, 1)
}

func (m Model) scrollContext(delta int) Model {
	m.contextOffset = clamp(m.contextOffset+delta, 0, m.contextMaxScroll())
	return m
}

func (m Model) priorityPageSize() int {
	return m.priorityPanelRows()
}

func (m Model) changesViewportHeight() int {
	contentH := max(m.bodyHeight()-2, 1)
	return max(contentH-1, 1)
}

func (m Model) changesMaxScroll() int {
	contentW := max(m.width-4, 1)
	return max(len(m.changeContentLines(contentW))-m.changesViewportHeight(), 0)
}

func (m Model) changesPage() int {
	return max(m.changesViewportHeight()-1, 1)
}

func (m Model) scrollChanges(delta int) Model {
	m.changesOffset = clamp(m.changesOffset+delta, 0, m.changesMaxScroll())
	return m
}

func (m Model) ensureVisible() Model {
	switch m.view {
	case viewChanges:
		m.changesOffset = clamp(m.changesOffset, 0, m.changesMaxScroll())
	case viewPriority:
		if _, _, showBottom := m.priorityLayout(m.bodyHeight()); !showBottom &&
			(m.focus == focusSolution || m.focus == focusContext) {
			m.focus = focusServices
		}
		candidates := m.visibleCandidates()
		if len(candidates) > 0 {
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
			allRows := m.priorityRows()
			m.priorityOffset = clamp(m.priorityOffset, 0, max(len(allRows)-rows, 0))
		}
		m.detailOffset = clamp(m.detailOffset, 0, m.detailMaxScroll())
		m.solutionOffset = clamp(m.solutionOffset, 0, m.solutionMaxScroll())
		m.contextOffset = clamp(m.contextOffset, 0, m.contextMaxScroll())
	case viewInventory:
		services := m.visibleServices()
		if len(services) > 0 {
			rows := m.serviceRows()
			if rows > 0 {
				if m.cursor < m.offset {
					m.offset = m.cursor
				}
				if m.cursor >= m.offset+rows {
					m.offset = m.cursor - rows + 1
				}
			}
			m.offset = clamp(m.offset, 0, max(len(services)-rows, 0))
		}
		cves := m.currentCVEs()
		if len(cves) > 0 {
			rows := m.cveRows()
			if rows > 0 {
				if m.cveCursor < m.cveOffset {
					m.cveOffset = m.cveCursor
				}
				if m.cveCursor >= m.cveOffset+rows {
					m.cveOffset = m.cveCursor - rows + 1
				}
			}
			m.cveOffset = clamp(m.cveOffset, 0, max(len(cves)-rows, 0))
		}
	case viewTechnologies:
		if len(m.watchlistItems) > 0 {
			rows := max(m.bodyHeight()-3, 1)
			if m.watchlistCursor < m.watchlistOffset {
				m.watchlistOffset = m.watchlistCursor
			}
			if m.watchlistCursor >= m.watchlistOffset+rows {
				m.watchlistOffset = m.watchlistCursor - rows + 1
			}
			m.watchlistOffset = clamp(m.watchlistOffset, 0, max(len(m.watchlistItems)-rows, 0))
		}
		if item, ok := m.selectedWatchlistItem(); ok {
			cves := m.watchlistCVEsFor(item)
			if len(cves) > 0 {
				rows := clamp(max(m.bodyHeight()-2, 1)/2, 3, 8)
				if m.watchlistCVECursor < m.watchlistCVEOffset {
					m.watchlistCVEOffset = m.watchlistCVECursor
				}
				if m.watchlistCVECursor >= m.watchlistCVEOffset+rows {
					m.watchlistCVEOffset = m.watchlistCVECursor - rows + 1
				}
				m.watchlistCVEOffset = clamp(m.watchlistCVEOffset, 0, max(len(cves)-rows, 0))
			}
		}
	}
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

// cveRows calcula cuántas CVEs caben en el detalle según el servicio elegido.
func (m Model) cveRows() int {
	service, ok := m.selectedService()
	if !ok {
		return 1
	}
	leftW := clamp(int(float64(m.width)*0.46), 34, 54)
	if m.width-leftW < 24 {
		leftW = max(m.width-24, 20)
	}
	rightW := max(m.width-leftW, 20)
	contentW := max(rightW-4, 1)
	contentH := max(m.bodyHeight()-2, 1)
	prefix := 1 + len(m.detailFieldLines(service, contentW))
	return max(contentH-prefix-1, 1)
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
	return len(m.bannerLines())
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
