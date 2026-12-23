// Package inventory orquesta la demo: descubre los servicios de la máquina,
// carga el catálogo JSON de CVEs y cruza ambos.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/detect"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/enrich"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/msrc"
	"github.com/fabian/skad/internal/news"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/progress"
	"github.com/fabian/skad/internal/store"
)

// Rutas por defecto de los artefactos de la demo.
const (
	DefaultMappingPath        = "demo/mapping.json"
	DefaultCatalogPath        = "demo/catalog.json"
	DefaultFixturePath        = "demo/host-fixtures.json"
	DefaultWindowsFixturePath = "demo/windows-fixtures.json"
	DefaultMSRCFixturePath    = "demo/msrc-fixtures.json"
)

// Orígenes del catálogo cargado.
const (
	SourceFixtures = "fixtures"
	SourceOSV      = "osv"
	SourceArch     = "arch-asa"
	SourceCatalog  = "catalog"
	SourceMSRC     = "msrc"
	SourceNone     = "none"
)

// Options configura una carga del inventario.
type Options struct {
	MappingPath string
	// MappingExplicit indica que el usuario pasó --mapping: el error se propaga.
	MappingExplicit bool
	CatalogPath     string
	// FixturePath apunta al host sintético de la demo.
	FixturePath string
	// WindowsFixturePath apunta al host Windows sintético.
	WindowsFixturePath string
	// MSRCFixturePath apunta al catálogo MSRC sintético.
	MSRCFixturePath string
	// Fixtures fuerza el host y el catálogo JSON de demo/.
	Fixtures bool
	// Distro fuerza la familia: auto (vacío), debian, arch o windows.
	Distro string
	// CatalogExplicit indica que el usuario pasó --catalog.
	CatalogExplicit bool
	// Runner permite inyectar un descubrimiento falso en los tests.
	Runner discovery.Runner
	// Native permite inyectar fuentes nativas en los tests; nil usa OSV/Arch.
	Native *detect.Native
	// Ecosystem fuerza el ecosistema OSV en los tests.
	Ecosystem string
	// CacheStore guarda el caché de las fuentes; nil desactiva el caché.
	CacheStore CacheStore
	// Saver persiste el escaneo al terminar; nil desactiva el historial.
	Saver Saver
	// Enricher agrega KEV y EPSS; nil desactiva el enriquecimiento.
	Enricher *enrich.Enricher
	// Metadata resuelve severidad, CVSS y CPE por la cadena de fuentes; nil
	// desactiva la resolución y deja solo la fuente de detección.
	Metadata *cvesources.Chain
	// News marca las CVEs alertadas por el CSIRT; nil desactiva la fuente.
	News *news.Loader
	// Exposure revisa Telnet, SSH sin uso y servicios expuestos; nil lo desactiva.
	Exposure *exposure.Options
	// MinSeverity filtra los hallazgos por nivel; cero usa ALTA.
	MinSeverity priority.Level
	// EPSSThreshold es el corte de explotación activa; cero usa el default.
	EPSSThreshold float64
	// Host identifica la máquina en el contrato de escaneo; vacío usa os.Hostname.
	Host string
	// AgentID es la identidad persistente del agente en el contrato v2.
	AgentID string
	// ScannedAt fija la fecha del contrato; cero usa time.Now().UTC().
	ScannedAt time.Time
	// OnProgress recibe hitos informativos de la carga; nil desactiva el avance.
	OnProgress progress.Observer
}

// Saver es la parte de store.Store que usa el orquestador para el historial.
type Saver interface {
	SaveScan(ctx context.Context, scan store.Scan) (int64, error)
	LatestScan(ctx context.Context) (*store.Scan, error)
}

// CacheStore es la parte de store.Store que usa MSRC para su caché diario.
type CacheStore interface {
	Cache(ctx context.Context, name string) (*store.Cache, error)
	SaveCache(ctx context.Context, entry store.Cache) error
}

// Bundle es el resultado de Load: inventario + catálogo listo para consultar.
type Bundle struct {
	Inventory *discovery.Inventory
	Catalog   catalog.Store
	Snapshot  string
	Source    string
	Sources   []store.Source
	Findings  []exposure.Finding
	Diff      *history.Diff
	Warnings  []string

	// CatalogProducts son los productos del snapshot, para distinguir "sin datos".
	CatalogProducts []string

	// ScanID y Saved describen el escaneo recién persistido.
	ScanID int64
	Saved  bool

	Candidates    []priority.Candidate
	Priority      priority.Report
	MinSeverity   priority.Level
	EPSSThreshold float64

	ContractVersion int
	Host            string
	AgentID         string
	ScannedAt       time.Time
}

// ContractVersion es la versión del contrato de `inventory --json`.
const ContractVersion = 2

// Output es el contrato de `inventory --json`: el inventario más los
// hallazgos de exposición y el diff con el escaneo anterior.
type Output struct {
	*discovery.Inventory
	ContractVersion int                `json:"contract_version"`
	Host            string             `json:"host"`
	AgentID         string             `json:"agent_id"`
	ScannedAt       time.Time          `json:"scanned_at"`
	Findings        []exposure.Finding `json:"findings"`
	Sources         []store.Source     `json:"sources,omitempty"`
	Changes         *history.Diff      `json:"changes,omitempty"`
	Priority        priority.Report    `json:"priority"`
	Hidden          priority.Hidden    `json:"hidden"`
	Warnings        []string           `json:"warnings,omitempty"`
}

// Output arma la vista JSON sin mutar el inventario.
func (b *Bundle) Output() Output {
	findings := b.Findings
	if findings == nil {
		findings = []exposure.Finding{}
	}
	report := b.Priority
	if report.LevelLabel == "" {
		report = priority.Build(b.Candidates, b.MinSeverity, b.EPSSThreshold)
	}
	if report.Actuar == nil {
		report.Actuar = []priority.Candidate{}
	}
	if report.Revisar == nil {
		report.Revisar = []priority.Candidate{}
	}
	if report.LevelLabel == "" {
		report.LevelLabel = b.MinSeverity.Normalize().Label()
	}
	return Output{Inventory: b.Inventory, Findings: findings,
		Sources: append([]store.Source{}, b.Sources...), Changes: b.Diff,
		Priority: report, Hidden: report.Hidden,
		ContractVersion: b.ContractVersion, Host: b.Host, AgentID: b.AgentID,
		ScannedAt: b.ScannedAt,
		Warnings:  append([]string{}, b.Warnings...)}
}

// Close se mantiene para la TUI; el catálogo JSON no retiene recursos.
func (b *Bundle) Close() {}

func resolveHost(host string) string {
	if host = strings.TrimSpace(host); host != "" {
		return host
	}
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}

func resolveScannedAt(scanned time.Time) time.Time {
	if scanned.IsZero() {
		return time.Now().UTC()
	}
	return scanned.UTC()
}

// Load descubre servicios y carga la detección nativa de CVEs (OSV, tracker de
// Arch o catálogo JSON con --fixtures). Un fallo de la fuente no invalida el
// inventario: se degrada a warning.
func Load(ctx context.Context, opts Options) (*Bundle, error) {
	if opts.CatalogPath == "" {
		opts.CatalogPath = DefaultCatalogPath
	}
	if opts.OnProgress != nil {
		ctx = progress.WithObserver(ctx, opts.OnProgress)
	}
	progress.Emit(ctx, progress.Event{Phase: progress.PhaseDiscovery, State: progress.StateConsulting})

	mapping, err := loadMapping(opts)
	if err != nil {
		return nil, err
	}

	runner, selection, err := resolveSelection(ctx, opts)
	if err != nil {
		return nil, err
	}

	var inv *discovery.Inventory
	var windowsData discovery.WindowsData
	if selection.Family == discovery.FamilyWindows {
		inv, windowsData, err = discoverWindowsInventory(ctx, opts, mapping, selection)
	} else {
		inv, err = discovery.DiscoverWith(ctx, runner, mapping, selection)
	}
	if err != nil {
		return nil, err
	}

	bundle := &Bundle{
		Inventory:       inv,
		Source:          SourceNone,
		Warnings:        append([]string{}, inv.Warnings...),
		ContractVersion: ContractVersion,
		Host:            resolveHost(opts.Host),
		AgentID:         strings.TrimSpace(opts.AgentID),
		ScannedAt:       resolveScannedAt(opts.ScannedAt),
	}

	if opts.Fixtures {
		if selection.Family == discovery.FamilyWindows {
			bundle.loadWindowsDetection(ctx, opts, windowsData, true)
		} else if err := bundle.loadCatalog(ctx, opts, SourceFixtures); err != nil {
			return nil, err
		}
	} else if selection.Family == discovery.FamilyWindows {
		bundle.loadWindowsDetection(ctx, opts, windowsData, false)
	} else if opts.CatalogExplicit {
		if selection.Family != discovery.FamilyDebian {
			bundle.Warnings = append(bundle.Warnings,
				"catálogo explícito: puede no corresponder a la distro "+selection.Family)
		}
		if err := bundle.loadCatalog(ctx, opts, SourceCatalog); err != nil {
			return nil, err
		}
	} else if err := bundle.loadNative(ctx, opts, mapping, runner); err != nil {
		bundle.Warnings = append(bundle.Warnings,
			"detección nativa no disponible: "+err.Error())
		if err := bundle.loadFallbackCatalog(ctx, opts, selection.Family); err != nil {
			return nil, err
		}
	}

	bundle.enrich(ctx, opts.Enricher)
	bundle.loadNews(ctx, opts.News)
	bundle.resolveMetadata(ctx, opts.Metadata, opts.Fixtures)
	if opts.Exposure != nil {
		progress.Emit(ctx, progress.Event{Phase: progress.PhaseExposure, State: progress.StateConsulting})
	}
	bundle.reviewExposure(ctx, fixtureExposure(opts, selection.Family), runner)
	progress.Emit(ctx, progress.Event{Phase: progress.PhasePriority, State: progress.StateConsulting})
	bundle.buildPriority(ctx, opts)

	if opts.Saver != nil {
		if err := saveScan(ctx, opts.Saver, bundle); err != nil {
			bundle.Warnings = append(bundle.Warnings, "no se pudo guardar el escaneo: "+err.Error())
		}
	}
	return bundle, nil
}

// loadMapping resuelve --mapping, demo/mapping.json o el mapping embebido.
func loadMapping(opts Options) (*discovery.Mapping, error) {
	if opts.MappingExplicit {
		return discovery.LoadMapping(opts.MappingPath)
	}
	path := opts.MappingPath
	if path == "" {
		path = DefaultMappingPath
	}

	mapping, err := discovery.LoadMapping(path)
	if err == nil {
		return mapping, nil
	}
	if path != DefaultMappingPath || !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return discovery.ParseMapping(EmbeddedMapping, "mapping embebido")
}

// resolveSelection usa el host de fixtures o detecta la familia del host real.
func resolveSelection(ctx context.Context, opts Options) (discovery.Runner, discovery.Selection, error) {
	if opts.Fixtures {
		if strings.EqualFold(opts.Distro, discovery.DistroWindows) {
			return nil, discovery.Selection{
				Family: discovery.FamilyWindows,
				Source: discovery.SourceFixtures,
			}, nil
		}
		runner := opts.Runner
		if runner == nil {
			path := opts.FixturePath
			if path == "" {
				path = DefaultFixturePath
			}
			fixture, err := discovery.LoadFixtureRunner(path, nil)
			if err != nil {
				return nil, discovery.Selection{}, err
			}
			runner = fixture
		}
		return runner, discovery.Selection{
			Family:  discovery.FamilyDebian,
			Backend: discovery.DpkgBackend{},
			Source:  discovery.SourceFixtures,
			Release: discovery.ParseRelease([]byte(
				"NAME=\"Debian\"\nID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n")),
		}, nil
	}

	runner := opts.Runner
	if runner == nil {
		runner = discovery.ExecRunner{}
	}
	selection, err := discovery.Detect(ctx, runner, discovery.DetectOptions{Override: opts.Distro})
	if err != nil {
		return nil, discovery.Selection{}, err
	}
	return runner, selection, nil
}

// discoverWindowsInventory usa fixtures o el colector nativo; fuera de Windows
// el error conserva ErrWindowsOnly y sugiere la demo.
func discoverWindowsInventory(ctx context.Context, opts Options, mapping *discovery.Mapping, selection discovery.Selection) (*discovery.Inventory, discovery.WindowsData, error) {
	if opts.Fixtures {
		path := opts.WindowsFixturePath
		if path == "" {
			path = DefaultWindowsFixturePath
		}
		data, err := discovery.LoadWindowsFixture(path)
		if err != nil {
			return nil, data, err
		}
		inv, err := discovery.DiscoverWindowsWith(ctx, data, mapping)
		if err != nil {
			return nil, data, err
		}
		inv.PackageSource = discovery.SourceFixtures
		return inv, data, nil
	}

	inv, data, err := discovery.DiscoverWindowsData(ctx, mapping)
	if err != nil {
		return nil, data, fmt.Errorf("%w (usá --fixtures --distro=windows para la demo)", err)
	}
	if strings.EqualFold(selection.Source, discovery.SourceOverride) {
		inv.PackageSource = discovery.SourceOverride
	} else {
		inv.PackageSource = discovery.SourceGOOS
	}
	return inv, data, nil
}

// loadWindowsDetection carga MSRC o el catálogo explícito; nunca usa fuentes
// Linux ni el catálogo Debian, y ante un fallo de MSRC deja el host sin conteos.
func emitMSRC(ctx context.Context, state string) {
	progress.Emit(ctx, progress.Event{
		Phase: progress.PhaseDetection, Source: progress.SourceMSRC, State: state,
	})
}

func (b *Bundle) loadWindowsDetection(ctx context.Context, opts Options, data discovery.WindowsData, fixtures bool) {
	if opts.CatalogExplicit {
		b.Warnings = append(b.Warnings,
			"catálogo explícito: puede no corresponder a Windows")
		if err := b.loadCatalog(ctx, opts, SourceCatalog); err != nil {
			b.degradeMSRC(err)
		}
		return
	}

	emitMSRC(ctx, progress.StateConsulting)
	line, err := msrc.ProductLine(data.Host.ProductName, data.Host.DisplayVersion)
	if err != nil {
		b.degradeMSRC(err)
		emitMSRC(ctx, progress.StateError)
		return
	}
	architecture, err := msrc.Architecture(data.Host.Architecture)
	if err != nil {
		b.degradeMSRC(err)
		emitMSRC(ctx, progress.StateError)
		return
	}

	dataset, err := b.msrcDataset(ctx, opts, line, architecture, fixtures)
	if err != nil {
		b.degradeMSRC(err)
		emitMSRC(ctx, progress.StateError)
		return
	}
	detection, err := msrc.BuildCatalog(dataset, data.Host.Build)
	if err != nil {
		b.degradeMSRC(err)
		emitMSRC(ctx, progress.StateError)
		return
	}
	counts, err := detection.Counts(ctx)
	if err != nil {
		b.degradeMSRC(err)
		emitMSRC(ctx, progress.StateError)
		return
	}
	b.use(ctx, detection, counts, SourceMSRC)
	b.Sources = append(b.Sources, store.Source{Name: SourceMSRC, UpdatedAt: dataset.FetchedAt})
	emitMSRC(ctx, progress.StateOK)
}

func (b *Bundle) msrcDataset(ctx context.Context, opts Options, line, architecture string, fixtures bool) (msrc.Dataset, error) {
	if fixtures {
		path := opts.MSRCFixturePath
		if path == "" {
			path = DefaultMSRCFixturePath
		}
		fixture, err := msrc.LoadFixture(path)
		if err != nil {
			return msrc.Dataset{}, err
		}
		return fixture.Dataset(line, architecture)
	}
	client := msrc.NewClient(msrc.HTTPDownloader{}, opts.CacheStore)
	return client.Fetch(ctx, line, architecture)
}

func (b *Bundle) degradeMSRC(err error) {
	b.Warnings = append(b.Warnings, "MSRC no disponible: "+err.Error()+"; el host queda sin datos de CVEs")
	if b.Inventory != nil {
		b.Inventory.SetCounts(nil)
	}
}

// loadFallbackCatalog respeta --catalog explícito y evita el catálogo Debian en
// familias que no son Debian.
func (b *Bundle) loadFallbackCatalog(ctx context.Context, opts Options, family string) error {
	if opts.CatalogExplicit {
		if family != discovery.FamilyDebian {
			b.Warnings = append(b.Warnings,
				"catálogo explícito: puede no corresponder a la distro "+family)
		}
		return b.loadCatalog(ctx, opts, SourceCatalog)
	}
	if family == discovery.FamilyDebian {
		b.Warnings = append(b.Warnings, "usando catálogo JSON de respaldo")
		return b.loadCatalog(ctx, opts, SourceFixtures)
	}
	b.Warnings = append(b.Warnings,
		"fuente nativa no disponible para la familia "+family+"; el catálogo Debian no aplica, pasá --catalog")
	b.Inventory.SetCounts(nil)
	return nil
}

func (b *Bundle) loadNative(ctx context.Context, opts Options, mapping *discovery.Mapping, runner discovery.Runner) error {
	native := opts.Native
	if native == nil {
		native = detect.NewNative(
			detect.NewOSVSource(detect.OSVClient{}, opts.CacheStore),
			detect.NewArchSource(detect.ArchHTTPClient{}, opts.CacheStore),
		)
	}

	ecosystem := strings.TrimSpace(opts.Ecosystem)
	if ecosystem == "" && b.Inventory != nil {
		ecosystem = b.Inventory.Ecosystem
	}
	family := ""
	if b.Inventory != nil {
		family = b.Inventory.Distro
	}

	queries := make([]detect.Query, 0, len(b.Inventory.All))
	for _, service := range b.Inventory.All {
		if service.Product == "" || service.SourcePackage == "" || service.Version == "" {
			continue
		}
		if family == discovery.FamilyDebian && ecosystem == "" {
			continue
		}
		queries = append(queries, detect.Query{
			Family:        family,
			Ecosystem:     ecosystem,
			SourcePackage: service.SourcePackage,
			Version:       service.Version,
			Product:       service.Product,
			Target:        service.Name,
			Kind:          detect.KindHost,
		})
	}
	if family == discovery.FamilyDebian && ecosystem == "" && len(b.Inventory.All) > 0 {
		b.Warnings = append(b.Warnings,
			"release de la distro desconocida: no se puede elegir el ecosistema OSV; conteos en —")
	}

	containerScanner := detect.ContainerScanner{Runner: runner}
	for _, service := range b.Inventory.All {
		if service.Kind != discovery.KindContainer || service.Product == "" {
			continue
		}
		product, ok := mapping.Product(service.Product)
		if !ok {
			continue
		}
		inspection := containerScanner.Inspect(ctx, service.Name, service.Image, product.Sources)
		for _, warning := range inspection.Warnings {
			if !containsString(b.Warnings, warning) {
				b.Warnings = append(b.Warnings, warning)
			}
		}
		for sourcePackage, version := range inspection.Packages {
			if inspection.Family == discovery.FamilyDebian && inspection.Ecosystem == "" {
				continue
			}
			queries = append(queries, detect.Query{
				Family:        inspection.Family,
				Ecosystem:     inspection.Ecosystem,
				SourcePackage: sourcePackage,
				Version:       version,
				Product:       service.Product,
				Target:        service.Name,
				Kind:          detect.KindImage,
			})
		}
	}

	result, err := native.Load(ctx, queries)
	if err != nil {
		return err
	}
	if len(result.Sources) == 0 && len(result.Covered) == 0 {
		b.Inventory.SetCounts(nil)
		b.Warnings = append(b.Warnings,
			"sin fuente de detección disponible; los conteos quedan en —")
		return nil
	}

	detectStore := detect.StoreFromFindings(result.Findings)
	detectStore.Cover(result.Covered...)
	counts, err := detectStore.Counts(ctx)
	if err != nil {
		return err
	}
	b.use(ctx, detectStore, counts, nativeSource(result.Sources))

	for _, source := range result.Sources {
		b.Sources = append(b.Sources, store.Source{Name: source.Name, UpdatedAt: source.UpdatedAt})
	}
	for _, warning := range result.Warnings {
		if !containsString(b.Warnings, warning) {
			b.Warnings = append(b.Warnings, warning)
		}
	}
	return nil
}

func nativeSource(sources []detect.SourceDate) string {
	if len(sources) == 0 {
		return SourceNone
	}
	for _, source := range sources {
		if source.Name == detect.SourceOSV {
			return SourceOSV
		}
	}
	return SourceArch
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func (b *Bundle) buildPriority(ctx context.Context, opts Options) {
	b.MinSeverity = opts.MinSeverity.Normalize()
	b.EPSSThreshold = opts.EPSSThreshold
	if b.EPSSThreshold <= 0 {
		b.EPSSThreshold = priority.DefaultEPSSThreshold
	}

	var cves []catalog.CVE
	if b.Catalog != nil {
		products := catalogProductKeys(b.Inventory)
		if len(products) > 0 {
			list, err := b.Catalog.ByProducts(ctx, products)
			if err != nil {
				b.Warnings = append(b.Warnings, "no se pudo leer el catálogo para priorizar: "+err.Error())
			} else {
				cves = list
			}
		}
	}

	b.Candidates = buildCandidates(b.Inventory, b.Findings, cves)
	b.Priority = priority.Build(b.Candidates, b.MinSeverity, b.EPSSThreshold)
	for i := range b.Findings {
		b.Findings[i].Priority = b.actionFor(b.Findings[i].ID)
	}
}

func (b *Bundle) actionFor(key string) string {
	for _, candidate := range b.Candidates {
		if candidate.Key == key {
			return string(priority.Decide(candidate, b.EPSSThreshold))
		}
	}
	return ""
}

type productExposure struct {
	exposed bool
	port    string
}

func exposureByProduct(inv *discovery.Inventory) map[string]productExposure {
	if inv == nil {
		return nil
	}
	out := make(map[string]productExposure)
	for _, service := range inv.All {
		if service.Product == "" {
			continue
		}
		current := out[service.Product]
		for _, listening := range service.Listening {
			if listening.Scope != discovery.ScopeTodas && listening.Scope != discovery.ScopeRed {
				continue
			}
			current.exposed = true
			if current.port == "" {
				current.port = fmt.Sprintf("%d/%s", listening.Port, listening.Scope)
			}
		}
		out[service.Product] = current
	}
	return out
}

func buildCandidates(inv *discovery.Inventory, findings []exposure.Finding, cves []catalog.CVE) []priority.Candidate {
	out := make([]priority.Candidate, 0, len(findings)+len(cves))
	for _, finding := range findings {
		out = append(out, priority.Candidate{
			Key:      finding.ID,
			Kind:     finding.Kind,
			Service:  finding.Service,
			Severity: finding.Severity,
			Evidence: finding.Evidence,
			Source:   finding.Source,
		})
	}

	exposed := exposureByProduct(inv)
	for _, cve := range cves {
		if !strings.EqualFold(strings.TrimSpace(cve.Status), "afecta") {
			continue
		}
		info := exposed[cve.Product]
		out = append(out, priority.Candidate{
			Key:              cveFindingKey(cve),
			Kind:             priority.KindCVE,
			Service:          cve.Product,
			Port:             info.port,
			CVEID:            cve.CVEID,
			Severity:         cve.Severity,
			SeverityBySource: cve.SeverityBySource,
			Exposed:          info.exposed,
			KEV:              cve.KEV,
			KEVDateAdded:     cve.KEVDateAdded,
			Alerted:          len(cve.Alerts) > 0,
			Alerts:           cve.Alerts,
			EPSS:             cve.EPSS,
			EPSSPercentile:   cve.EPSSPercentile,
			FixedVersion:     cve.FixedVersion,
			Summary:          cve.Summary,
			Source:           cve.Source,
			Status:           cve.Status,
			InstalledVersion: installedVersionFor(inv, cve.Product),
			Units:            productUnits(inv, cve.Product),
		})
	}
	return out
}

func installedVersionFor(inv *discovery.Inventory, product string) string {
	if inv == nil || strings.TrimSpace(product) == "" {
		return ""
	}
	for _, service := range inv.All {
		if strings.EqualFold(strings.TrimSpace(service.Product), strings.TrimSpace(product)) {
			return strings.TrimSpace(service.Version)
		}
	}
	return ""
}

func productUnits(inv *discovery.Inventory, product string) []string {
	if inv == nil || strings.TrimSpace(product) == "" {
		return nil
	}
	seen := make(map[string]bool)
	units := make([]string, 0)
	for _, service := range inv.All {
		if service.Kind != discovery.KindSystemd ||
			!strings.EqualFold(strings.TrimSpace(service.Product), strings.TrimSpace(product)) {
			continue
		}
		name := strings.TrimSuffix(strings.TrimSpace(service.Unit), ".service")
		if name == "" {
			name = strings.TrimSpace(service.Name)
		}
		key := strings.ToLower(name)
		if name == "" || seen[key] {
			continue
		}
		seen[key] = true
		units = append(units, name)
	}
	sort.Strings(units)
	return units
}

func saveScan(ctx context.Context, saver Saver, bundle *Bundle) error {
	current, err := buildScan(ctx, bundle)
	if err != nil {
		return err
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
		return fmt.Errorf("inventory: guardar escaneo: %w", err)
	}
	bundle.ScanID = id
	bundle.Saved = true
	return nil
}

func buildScan(ctx context.Context, bundle *Bundle) (*store.Scan, error) {
	payload, err := json.Marshal(bundle.Inventory)
	if err != nil {
		return nil, fmt.Errorf("inventory: serializar inventario: %w", err)
	}
	findings, err := scanFindings(ctx, bundle)
	if err != nil {
		return nil, err
	}
	return &store.Scan{
		ScannedAt: time.Now().UTC(),
		Inventory: payload,
		Findings:  findings,
		Sources:   append([]store.Source{}, bundle.Sources...),
	}, nil
}

func scanFindings(ctx context.Context, bundle *Bundle) ([]store.Finding, error) {
	findings := exposureStoreFindings(bundle)
	cves, err := cveStoreFindings(ctx, bundle)
	if err != nil {
		return nil, err
	}
	return append(findings, cves...), nil
}

func exposureStoreFindings(bundle *Bundle) []store.Finding {
	out := make([]store.Finding, 0, len(bundle.Findings))
	for _, finding := range bundle.Findings {
		kind := finding.Kind
		if kind == "" {
			kind = store.FindingExposure
		}
		out = append(out, store.Finding{
			Key:      finding.ID,
			Kind:     kind,
			Severity: finding.Severity,
			Priority: bundle.actionFor(finding.ID),
			Service:  finding.Service,
			Evidence: finding.Evidence,
		})
	}
	return out
}

// cveStoreFindings guarda solo los CVEs que afectan, para que el diff no
// confunda una CVE revisada con un hallazgo.
func cveStoreFindings(ctx context.Context, bundle *Bundle) ([]store.Finding, error) {
	if bundle.Catalog == nil {
		return nil, nil
	}
	products := catalogProductKeys(bundle.Inventory)
	if len(products) == 0 {
		return nil, nil
	}
	cves, err := bundle.Catalog.ByProducts(ctx, products)
	if err != nil {
		return nil, fmt.Errorf("inventory: leer CVEs para el historial: %w", err)
	}

	out := make([]store.Finding, 0, len(cves))
	for _, cve := range cves {
		if cve.CVEID == "" || cve.Product == "" || !strings.EqualFold(cve.Status, "afecta") {
			continue
		}
		out = append(out, store.Finding{
			Key:       cveFindingKey(cve),
			Kind:      store.FindingCVE,
			Severity:  cve.Severity,
			Priority:  bundle.actionFor(cveFindingKey(cve)),
			Exploited: cve.KEV,
			Service:   cve.Product,
			Evidence:  cveEvidence(cve),
		})
	}
	return out, nil
}

func cveFindingKey(cve catalog.CVE) string {
	return "cve:" + cve.CVEID + ":" + cve.Product
}

func cveEvidence(cve catalog.CVE) string {
	if cve.FixedVersion == "" {
		return cve.CVEID
	}
	return cve.CVEID + " · corrige " + cve.FixedVersion
}

type noRunner struct{}

func (noRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, nil
}

// fixtureExposure aísla la demo de archivos y comandos reales en todas las
// familias: conserva las revisiones por puerto y desactiva SSH.
func fixtureExposure(opts Options, _ string) *exposure.Options {
	if !opts.Fixtures || opts.Exposure == nil {
		return opts.Exposure
	}
	settings := *opts.Exposure
	settings.Keys = exposure.NoKeys{}
	settings.Access = exposure.NoAccess{}
	settings.Runner = noRunner{}
	return &settings
}

// reviewExposure ejecuta las revisiones del host y degrada sus avisos.
func (b *Bundle) reviewExposure(ctx context.Context, opts *exposure.Options, runner discovery.Runner) {
	if opts == nil {
		return
	}
	settings := *opts
	if settings.Runner == nil {
		settings.Runner = runner
	}
	findings, warnings := exposure.Review(ctx, b.Inventory, settings)
	b.Findings = findings
	b.Warnings = append(b.Warnings, warnings...)
}

// resolveMetadata completa severidad, CVSS y CPE desde la cadena de fuentes.
func (b *Bundle) resolveMetadata(ctx context.Context, chain *cvesources.Chain, fixtures bool) {
	if chain == nil || b.Catalog == nil {
		return
	}
	products := catalogProductKeys(b.Inventory)
	if len(products) == 0 {
		return
	}
	cves, err := b.Catalog.ByProducts(ctx, products)
	if err != nil {
		b.Warnings = append(b.Warnings, "no se pudo leer el catálogo para metadatos: "+err.Error())
		return
	}

	ids, total := detect.SelectMetadataIDs(cves, detect.DefaultMetadataLimit)
	if len(ids) == 0 {
		return
	}
	if total > len(ids) && !fixtures {
		b.Warnings = append(b.Warnings, detect.MetadataLimitWarning(len(ids), total))
	}

	records, statuses, warnings := chain.ResolveMany(ctx, ids, 4)
	if len(records) > 0 {
		if applier, ok := b.Catalog.(interface {
			ApplyMetadata(map[string]cvesources.Record)
		}); ok {
			applier.ApplyMetadata(records)
		} else {
			b.Catalog = &metadataCatalog{Store: b.Catalog, records: records}
		}
	}
	for _, status := range statuses {
		b.Sources = append(b.Sources, store.Source{
			Name:      status.Name,
			UpdatedAt: status.FetchedAt,
			Status:    status.Status,
		})
	}
	for _, warning := range warnings {
		if !containsString(b.Warnings, warning) {
			b.Warnings = append(b.Warnings, warning)
		}
	}
}

type metadataCatalog struct {
	catalog.Store
	records map[string]cvesources.Record
}

func (s *metadataCatalog) ByProducts(ctx context.Context, products []string) ([]catalog.CVE, error) {
	cves, err := s.Store.ByProducts(ctx, products)
	if err != nil {
		return nil, err
	}
	for i := range cves {
		record, ok := s.records[strings.ToUpper(strings.TrimSpace(cves[i].CVEID))]
		if !ok {
			continue
		}
		detect.ApplyRecord(&cves[i], record)
	}
	return cves, nil
}

func (s *metadataCatalog) ApplyMetadata(records map[string]cvesources.Record) {
	if s.records == nil {
		s.records = make(map[string]cvesources.Record, len(records))
	}
	for id, record := range records {
		s.records[strings.ToUpper(strings.TrimSpace(id))] = record
	}
}

func (b *Bundle) loadCatalog(ctx context.Context, opts Options, source string) error {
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

	b.use(ctx, store, counts, source)
	return nil
}

func (b *Bundle) use(ctx context.Context, store catalog.Store, counts map[string]catalog.Count, source string) {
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
	b.CatalogProducts = listCatalogProducts(ctx, store, &b.Warnings)
}

// listCatalogProducts usa el interface opcional y degrada su error a warning.
func listCatalogProducts(ctx context.Context, store catalog.Store, warnings *[]string) []string {
	lister, ok := store.(catalog.ProductLister)
	if !ok {
		return nil
	}
	products, err := lister.Products(ctx)
	if err != nil {
		*warnings = append(*warnings, "no se pudo listar el catálogo: "+err.Error())
		return nil
	}
	return append([]string{}, products...)
}

// enrich aplica KEV y EPSS al catálogo; un fallo se degrada a warning.
func (b *Bundle) enrich(ctx context.Context, enricher *enrich.Enricher) {
	if enricher == nil || b.Catalog == nil {
		return
	}
	products := catalogProductKeys(b.Inventory)
	if len(products) == 0 {
		return
	}

	cves, err := b.Catalog.ByProducts(ctx, products)
	if err != nil {
		b.Warnings = append(b.Warnings, "no se pudo leer el catálogo para enriquecer: "+err.Error())
		return
	}
	ids := make([]string, 0, len(cves))
	for _, cve := range cves {
		ids = append(ids, cve.CVEID)
	}

	result, err := enricher.Load(ctx, ids)
	if err != nil {
		b.Warnings = append(b.Warnings, "enriquecimiento KEV/EPSS: "+err.Error())
	}
	if result != nil {
		b.Catalog = enrich.Wrap(b.Catalog, result.Marks)
		b.Sources = append(b.Sources, result.Sources...)
		b.Warnings = append(b.Warnings, result.Warnings...)
	}
}

func (b *Bundle) loadNews(ctx context.Context, loader *news.Loader) {
	if loader == nil || b.Catalog == nil {
		return
	}
	products := catalogProductKeys(b.Inventory)
	if len(products) == 0 {
		return
	}

	cves, err := b.Catalog.ByProducts(ctx, products)
	if err != nil {
		b.Warnings = append(b.Warnings, "no se pudo leer el catálogo para cruzar alertas: "+err.Error())
		return
	}
	ids := make([]string, 0, len(cves))
	for _, cve := range cves {
		ids = append(ids, cve.CVEID)
	}

	result, err := loader.Load(ctx, ids)
	if err != nil {
		b.Warnings = append(b.Warnings, "noticias CSIRT: "+err.Error())
		return
	}
	b.Catalog = news.Wrap(b.Catalog, result.Marks)
	if !result.Source.UpdatedAt.IsZero() {
		b.Sources = append(b.Sources, result.Source)
	}
	b.Warnings = append(b.Warnings, result.Warnings...)
}

func catalogProductKeys(inv *discovery.Inventory) []string {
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
	return products
}
