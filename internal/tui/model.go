// Package tui implementa la interfaz de terminal de la demo: lista de
// servicios descubiertos a la izquierda y detalle con CVEs a la derecha.
package tui

import (
	"context"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/api-noticias-y-cves/internal/catalog"
	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/exposure"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
	"github.com/fabian/api-noticias-y-cves/internal/store"
)

type focus int

const (
	focusServices focus = iota
	focusDetail
)

// Options configura el arranque de la TUI. Todo el I/O vive en commands.go;
// main solo pasa rutas y el hostname ya resuelto.
type Options struct {
	Inventory inventory.Options
	Hostname  string
	NoColor   bool
}

type resources struct {
	bundle *inventory.Bundle
}

// Model es el estado completo de la TUI. Update devuelve copias para que las
// transiciones sean puras y testeables; resources solo comparte el bundle
// abierto para poder cerrarlo al salir.
type Model struct {
	ctx  context.Context
	opts Options

	services []discovery.Service
	cves     []catalog.CVE
	findings []exposure.Finding
	totals   discovery.Totals

	cursor      int
	offset      int
	cveCursor   int
	cveOffset   int
	focus       focus
	filter      string
	filterDraft string
	filtering   bool
	all         bool

	loading bool
	err     error

	width  int
	height int

	snapshot string
	source   string
	sources  []store.Source
	warnings []string

	popup       *catalog.CVE
	popupScroll int
	help        bool

	res *resources
}

// NewModel crea el estado inicial con la carga pendiente.
func NewModel(ctx context.Context, opts Options) Model {
	return Model{
		ctx:     ctx,
		opts:    opts,
		loading: true,
		focus:   focusServices,
		width:   100,
		height:  30,
		res:     &resources{},
	}
}

// Init lanza el descubrimiento y la carga del catálogo.
func (m Model) Init() tea.Cmd {
	return discoverCmd(m.ctx, m.opts.Inventory)
}

// Close libera los recursos de la carga. Es idempotente.
func (m Model) Close() {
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
		if !m.all && !service.Mapped {
			continue
		}
		if needle != "" && !matches(service, needle) {
			continue
		}
		out = append(out, service)
	}
	return out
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
	return m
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
