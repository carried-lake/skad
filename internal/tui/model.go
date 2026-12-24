// Package tui implementa la interfaz de terminal de la demo: lista de
// servicios descubiertos a la izquierda y detalle con CVEs a la derecha.
package tui

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/progress"
	"github.com/fabian/skad/internal/remediation"
	"github.com/fabian/skad/internal/runtimeenv"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/watchlist"
)

type focus int

const (
	focusServices focus = iota
	focusDetail
	focusSolution
	focusContext
)

type popupPanelKind int

const (
	popupPanelNone popupPanelKind = iota
	popupPanelSolution
	popupPanelContext
	popupPanelNotice
)

// viewMode decide qué pantalla principal se muestra.
type viewMode int

const (
	viewPriority viewMode = iota
	viewInventory
	viewChanges
	viewTechnologies
	viewAgents
)

// Options configura el arranque de la TUI. Todo el I/O vive en commands.go;
// main solo pasa rutas y el hostname ya resuelto.
type Options struct {
	Inventory     inventory.Options
	Hostname      string
	NoColor       bool
	MinSeverity   priority.Level
	EPSSThreshold float64
	Triage        map[string]store.TriageEntry
	// Context carga HN y NVD por CVE; nil deja el panel sin configuración.
	Context ContextLoader
	// RuntimeEnv fija el entorno de ejecución; nil lo detecta (fixtures fuerza host).
	RuntimeEnv *runtimeenv.Environment
	// Watchlist persiste los ítems locales; nil deja la encuesta sin escritura.
	Watchlist WatchlistStore
	// NoSurvey omite la encuesta de inicio (arranques automatizados).
	NoSurvey bool
}

type resources struct {
	bundle  *inventory.Bundle
	cancel  context.CancelFunc
	program *tea.Program
	mu      sync.Mutex
}

// Model es el estado completo de la TUI. Update devuelve copias para que las
// transiciones sean puras y testeables; resources solo comparte el bundle abierto.
type Model struct {
	ctx  context.Context
	opts Options

	services []discovery.Service
	cves     []catalog.CVE
	findings []exposure.Finding
	totals   discovery.Totals

	candidates    []priority.Candidate
	report        priority.Report
	level         priority.Level
	epssThreshold float64
	diff          *history.Diff
	triage        map[string]store.TriageEntry

	view           viewMode
	cursor         int
	offset         int
	cveCursor      int
	cveOffset      int
	priorityCursor int
	priorityOffset int
	detailOffset   int
	solutionOffset int
	contextOffset  int
	changesOffset  int
	helpOffset     int
	focus          focus
	viewFocus      [5]focus
	filter         string
	filterDraft    string
	filtering      bool
	all            bool

	loading   bool
	pingFrame int
	progress  loadProgress
	err       error

	width  int
	height int

	snapshot  string
	source    string
	scannedAt time.Time
	sources   []store.Source
	warnings  []string

	distro         string
	packageBackend string
	packageSource  string
	runtime        runtimeenv.Environment

	catalogProducts []string

	watchlistItems     []watchlist.LocalItem
	watchlistCVEs      []watchlistCVEMatch
	watchlistErr       error
	watchlistSeq       int
	watchlistCursor    int
	watchlistOffset    int
	watchlistCVECursor int
	watchlistCVEOffset int

	survey       surveyState
	surveyResult surveyResultState

	popup            *catalog.CVE
	popupCandidate   *priority.Candidate
	popupPanel       popupPanelKind
	popupNoticeTitle string
	popupNotice      string
	popupScroll      int
	help             bool

	contexts      map[string]contextState
	contextSeq    int
	contextCancel context.CancelFunc

	res *resources
}

// NewModel crea el estado inicial con la carga pendiente.
func NewModel(ctx context.Context, opts Options) Model {
	level := opts.MinSeverity.Normalize()
	threshold := opts.EPSSThreshold
	if threshold <= 0 {
		threshold = priority.DefaultEPSSThreshold
	}
	res := &resources{}
	inventoryOpts := opts.Inventory
	previous := inventoryOpts.OnProgress
	inventoryOpts.OnProgress = func(event progress.Event) {
		res.sendProgress(event)
		if previous != nil {
			previous(event)
		}
	}
	opts.Inventory = inventoryOpts
	return Model{
		ctx:           ctx,
		opts:          opts,
		loading:       true,
		focus:         focusServices,
		width:         100,
		height:        30,
		level:         level,
		epssThreshold: threshold,
		triage:        opts.Triage,
		view:          viewPriority,
		contexts:      map[string]contextState{},
		res:           res,
	}
}

// Init lanza el descubrimiento, la carga del catálogo, la watchlist local y el tick de Ping.
func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{discoverCmd(m.ctx, m.opts.Inventory), pingTickCmd()}
	if watchCmd := watchlistAllCmd(m.ctx, m.opts.Watchlist); watchCmd != nil {
		cmds = append(cmds, watchCmd)
	}
	return tea.Batch(cmds...)
}

// Close libera los recursos de la carga. Es idempotente.
func (m Model) Close() {
	if m.res != nil && m.res.cancel != nil {
		m.res.cancel()
		m.res.cancel = nil
	}
	if m.contextCancel != nil {
		m.contextCancel()
	}
	if m.res == nil || m.res.bundle == nil {
		return
	}
	m.res.bundle.Close()
	m.res.bundle = nil
}

// visibleServices aplica el toggle relevantes/todas y el filtro de texto.
func (m Model) visibleServices() []discovery.Service {
	out := make([]discovery.Service, 0, len(m.services))
	needle := strings.ToLower(strings.TrimSpace(m.filter))
	for _, service := range m.services {
		if !m.all && !service.Mapped && !m.serviceHasPriorityFinding(service) {
			continue
		}
		if needle != "" && !matches(service, needle) {
			continue
		}
		out = append(out, service)
	}
	return out
}

func (m Model) serviceHasPriorityFinding(service discovery.Service) bool {
	for _, candidate := range m.visibleCandidates() {
		if candidateMatchesService(candidate, service) {
			return true
		}
	}
	return false
}

func candidateMatchesService(candidate priority.Candidate, service discovery.Service) bool {
	if name := strings.TrimSpace(candidate.Service); name != "" {
		for _, value := range []string{service.Name, service.Product, service.Label, service.Unit} {
			if value != "" && strings.EqualFold(name, strings.TrimSpace(value)) {
				return true
			}
		}
	}
	port := candidatePort(candidate)
	if port <= 0 {
		return false
	}
	for _, open := range service.Ports {
		if open == port {
			return true
		}
	}
	for _, open := range service.Listening {
		if open.Port == port {
			return true
		}
	}
	return false
}

func candidatePort(candidate priority.Candidate) int {
	if port := parsePortToken(candidate.Port); port > 0 {
		return port
	}
	if port := parsePortToken(candidate.Service); port > 0 {
		return port
	}
	return 0
}

func parsePortToken(value string) int {
	value = strings.TrimSpace(value)
	if i := strings.IndexByte(value, '/'); i >= 0 {
		value = value[:i]
	}
	if value == "" {
		return 0
	}
	port := 0
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0
		}
		port = port*10 + int(r-'0')
	}
	if port <= 0 || port > 65535 {
		return 0
	}
	return port
}

func matches(service discovery.Service, needle string) bool {
	for _, value := range []string{service.Name, service.Product, service.Label, service.Unit, service.Image} {
		if strings.Contains(strings.ToLower(value), needle) {
			return true
		}
	}
	return false
}

func (m Model) selectedService() (discovery.Service, bool) {
	services := m.visibleServices()
	if len(services) == 0 {
		return discovery.Service{}, false
	}
	cursor := clamp(m.cursor, 0, len(services)-1)
	return services[cursor], true
}

func (m Model) cvesFor(service discovery.Service) []catalog.CVE {
	if service.Product == "" {
		return nil
	}
	out := make([]catalog.CVE, 0)
	for _, cve := range m.cves {
		if cve.Product == service.Product {
			out = append(out, cve)
		}
	}
	return out
}

func (m Model) currentCVEs() []catalog.CVE {
	service, ok := m.selectedService()
	if !ok {
		return nil
	}
	return m.cvesFor(service)
}

// visibleCandidates aplana "Actuar ahora" y "Revisar después" en el orden en
// que se navega.
func (m Model) visibleCandidates() []priority.Candidate {
	out := make([]priority.Candidate, 0, len(m.report.Actuar)+len(m.report.Revisar))
	out = append(out, m.report.Actuar...)
	out = append(out, m.report.Revisar...)
	return out
}

func (m Model) selectedCandidate() (priority.Candidate, bool) {
	candidates := m.visibleCandidates()
	if len(candidates) == 0 {
		return priority.Candidate{}, false
	}
	cursor := clamp(m.priorityCursor, 0, len(candidates)-1)
	return candidates[cursor], true
}

// remediationTarget resuelve el objetivo contenedor sin tocar la priorización.
// Prefiere host si el mismo producto también está instalado en el host.
func (m Model) remediationTarget(candidate priority.Candidate) remediation.Target {
	product := strings.TrimSpace(candidate.Service)
	if product == "" {
		return remediation.Target{}
	}
	matchName := candidate.Kind != priority.KindCVE
	var match discovery.Service
	count := 0
	for _, service := range m.services {
		if !serviceMatchesKey(service, product, matchName) {
			continue
		}
		if service.Kind != discovery.KindContainer {
			return remediation.Target{}
		}
		match = service
		count++
	}
	if count == 0 {
		return remediation.Target{}
	}
	target := remediation.Target{Container: true}
	if count == 1 {
		target.Name = match.Name
		target.Image = match.Image
	}
	return target
}

// serviceMatchesKey compara el hallazgo con el producto y, si aplica, el nombre.
func serviceMatchesKey(service discovery.Service, key string, matchName bool) bool {
	if strings.EqualFold(strings.TrimSpace(service.Product), key) {
		return true
	}
	return matchName && strings.EqualFold(strings.TrimSpace(service.Name), key)
}

func (m Model) classify() Model {
	m.report = priority.Build(m.candidates, m.level, m.epssThreshold)
	return m.clampPriority()
}

func (m Model) clampPriority() Model {
	candidates := m.visibleCandidates()
	if len(candidates) == 0 {
		m.priorityCursor = 0
		m.priorityOffset = 0
		return m
	}
	m.priorityCursor = clamp(m.priorityCursor, 0, len(candidates)-1)
	m.priorityOffset = clamp(m.priorityOffset, 0, len(candidates)-1)
	return m
}

// findingsFor devuelve los hallazgos del servicio y los globales del host.
func (m Model) findingsFor(service discovery.Service) []exposure.Finding {
	out := make([]exposure.Finding, 0)
	for _, finding := range m.findings {
		if finding.Service == exposure.ServiceHost ||
			(service.Product != "" && strings.EqualFold(finding.Service, service.Product)) ||
			strings.EqualFold(finding.Service, service.Name) {
			out = append(out, finding)
		}
	}
	return out
}

func (m Model) selectedCVE() (catalog.CVE, bool) {
	cves := m.currentCVEs()
	if len(cves) == 0 {
		return catalog.CVE{}, false
	}
	cursor := clamp(m.cveCursor, 0, len(cves)-1)
	return cves[cursor], true
}

// catalogProducts devuelve los productos únicos que tienen catálogo, sin
// duplicar samba cuando aparece como smbd y nmbd.
func catalogProducts(inv *discovery.Inventory) []string {
	if inv == nil {
		return nil
	}
	seen := make(map[string]bool)
	products := make([]string, 0)
	for _, service := range inv.All {
		if !service.Catalog || service.Product == "" || seen[service.Product] {
			continue
		}
		seen[service.Product] = true
		products = append(products, service.Product)
	}
	sort.Strings(products)
	return products
}

func (m Model) clamp() Model {
	services := m.visibleServices()
	if len(services) == 0 {
		m.cursor = 0
		m.offset = 0
	} else {
		m.cursor = clamp(m.cursor, 0, len(services)-1)
		m.offset = clamp(m.offset, 0, len(services)-1)
	}
	m = m.clampCVEs()
	m = m.clampPriority()
	return m.ensureVisible()
}

func (m Model) clampCVEs() Model {
	cves := m.currentCVEs()
	if len(cves) == 0 {
		m.cveCursor = 0
		m.cveOffset = 0
		return m
	}
	m.cveCursor = clamp(m.cveCursor, 0, len(cves)-1)
	m.cveOffset = clamp(m.cveOffset, 0, len(cves)-1)
	return m
}

func clamp(value, low, high int) int {
	if value < low {
		return low
	}
	if value > high {
		return high
	}
	return value
}
