// Package discovery descubre los servicios de la máquina (systemd y
// contenedores podman) y los cruza con el mapping curado de la demo. Todo el
// I/O pasa por Runner para poder testear con fixtures de texto.
package discovery

import (
	"context"
	"errors"
	"sort"
	"strings"
)

// Tipos de servicio que entiende el inventario.
const (
	KindSystemd   = "systemd"
	KindContainer = "container"
)

// Count es el par revisadas/afectan de un producto del catálogo.
type Count struct {
	Reviewed  int
	Affecting int
}

// Service es una fila del inventario. Los campos sin tag JSON son internos
// para la TUI y no forman parte del contrato de `inventory --json`.
type Service struct {
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	Version   string          `json:"version"`
	Product   string          `json:"product,omitempty"`
	Ports     []int           `json:"ports"`
	Listening []ListeningPort `json:"listening"`
	CVEs      int             `json:"cves"`
	Reviewed  int             `json:"reviewed"`
	CPE       *CPE            `json:"cpe,omitempty"`

	Unit    string `json:"-"`
	Image   string `json:"-"`
	Label   string `json:"-"`
	Mapped  bool   `json:"-"`
	Catalog bool   `json:"-"`
	// SourcePackage es el paquete fuente que resolvió la versión.
	SourcePackage string `json:"-"`
}

// Totals resume el inventario. Reviewed y Affecting cuentan productos únicos
// del catálogo, no unidades, para que smbd y nmbd no dupliquen los 206 CVEs de
// samba.
type Totals struct {
	Services  int `json:"services"`
	All       int `json:"all"`
	Mapped    int `json:"mapped"`
	Reviewed  int `json:"reviewed"`
	Affecting int `json:"affecting"`
}

// Inventory es el resultado del descubrimiento. Services contiene solo los
// servicios mapeados (la vista relevante por defecto); All agrega las unidades
// no internas sin mapeo.
type Inventory struct {
	Snapshot       string    `json:"snapshot"`
	Distro         string    `json:"distro,omitempty"`
	OSName         string    `json:"os_name,omitempty"`
	OSVersion      string    `json:"os_version,omitempty"`
	OSBuild        string    `json:"os_build,omitempty"`
	OSArchitecture string    `json:"os_architecture,omitempty"`
	PackageBackend string    `json:"package_backend,omitempty"`
	PackageSource  string    `json:"package_source,omitempty"`
	Ecosystem      string    `json:"-"`
	Services       []Service `json:"services"`
	Totals         Totals    `json:"totals"`

	All       []Service       `json:"-"`
	Listening []ListeningPort `json:"-"`
	Warnings  []string        `json:"-"`
}

// List devuelve la vista relevante o todas las unidades, según el toggle de la
// TUI.
func (inv *Inventory) List(all bool) []Service {
	if inv == nil {
		return nil
	}
	if all {
		return inv.All
	}
	return inv.Services
}

// SetCounts cruza el inventario con los conteos del catálogo por producto y
// recalcula los totales.
func (inv *Inventory) SetCounts(counts map[string]Count) {
	if inv == nil {
		return
	}

	seen := make(map[string]bool)
	inv.Totals = Totals{All: len(inv.All), Mapped: len(inv.Services)}

	for i := range inv.All {
		service := &inv.All[i]
		count, ok := counts[service.Product]
		if !ok {
			service.CVEs, service.Reviewed = 0, 0
			service.Catalog = false
			continue
		}
		service.CVEs, service.Reviewed = count.Affecting, count.Reviewed
		service.Catalog = true

		if !seen[service.Product] {
			seen[service.Product] = true
			inv.Totals.Reviewed += count.Reviewed
			inv.Totals.Affecting += count.Affecting
		}
	}

	inv.Services = inv.Services[:0]
	for _, service := range inv.All {
		if service.Mapped {
			inv.Services = append(inv.Services, service)
		}
	}
	inv.Totals.Services = len(inv.Services)
	inv.Totals.Mapped = len(inv.Services)
}

// ShortVersion recorta epoch y revisión Debian para la lista de la TUI.
func ShortVersion(version string) string {
	if i := strings.IndexByte(version, ':'); i >= 0 {
		version = version[i+1:]
	}
	if i := strings.LastIndexByte(version, '-'); i > 0 {
		version = version[:i]
	}
	return version
}

// Discover ejecuta el descubrimiento autodetectando la familia de la distro.
func Discover(ctx context.Context, runner Runner, mapping *Mapping) (*Inventory, error) {
	selection, err := Detect(ctx, runner, DetectOptions{})
	if err != nil {
		return nil, err
	}
	return DiscoverWith(ctx, runner, mapping, selection)
}

// DiscoverWith ejecuta systemctl, el backend de paquetes, ss y podman, y arma
// el inventario. Si no hay backend o falla, continúa sin versiones.
func DiscoverWith(ctx context.Context, runner Runner, mapping *Mapping, selection Selection) (*Inventory, error) {
	if runner == nil {
		return nil, errors.New("discovery: runner nil")
	}
	if mapping == nil {
		return nil, errors.New("discovery: mapping nil")
	}
	runner = retryTimeoutRunner{runner: runner}

	units, err := listUnits(ctx, runner)
	if err != nil {
		return nil, err
	}

	inv := &Inventory{
		Services:       []Service{},
		All:            []Service{},
		Distro:         selection.Family,
		OSName:         selection.Release.OSName(),
		OSVersion:      selection.Release.OSVersion(),
		PackageBackend: backendName(selection.Backend),
		PackageSource:  selection.Source,
	}
	if ecosystem, ok := selection.Release.Ecosystem(); ok {
		inv.Ecosystem = ecosystem
	}

	listening, err := listListeningPorts(ctx, runner)
	if err != nil {
		inv.Warnings = append(inv.Warnings, "puertos no disponibles: "+err.Error())
		listening = nil
	}
	inv.Listening = listening

	packages, owners := readBackendData(ctx, runner, selection.Backend, units, inv)
	byPackage := make(map[string]Package, len(packages))
	for _, pkg := range packages {
		byPackage[pkg.PackageName()] = pkg
	}
	versions := sourceVersions(packages)

	seen := make(map[string]bool)
	for _, unit := range units {
		if isInternal(unit.Name) {
			continue
		}
		service := resolveUnit(unit, mapping, byPackage, owners, versions, listening)
		addService(inv, seen, service)
	}

	containers, err := listContainers(ctx, runner)
	if err != nil {
		inv.Warnings = append(inv.Warnings, "contenedores no disponibles: "+err.Error())
	} else {
		for _, container := range containers {
			if container.State != "" && container.State != "running" {
				continue
			}
			addService(inv, seen, resolveContainer(container, mapping, listening))
		}
	}

	sort.SliceStable(inv.All, func(i, j int) bool {
		if inv.All[i].Name != inv.All[j].Name {
			return inv.All[i].Name < inv.All[j].Name
		}
		return inv.All[i].Kind < inv.All[j].Kind
	})
	inv.Services = inv.Services[:0]
	for _, service := range inv.All {
		if service.Mapped {
			inv.Services = append(inv.Services, service)
		}
	}
	inv.Totals = Totals{
		Services: len(inv.Services),
		All:      len(inv.All),
		Mapped:   len(inv.Services),
	}
	return inv, nil
}

func backendName(backend PackageBackend) string {
	if backend == nil {
		return ""
	}
	return backend.Name()
}

// readBackendData degrada a warning si no hay backend o el comando falla.
func readBackendData(ctx context.Context, runner Runner, backend PackageBackend, units []Unit, inv *Inventory) ([]Package, map[string]string) {
	const noBackend = "sin backend de paquetes (dpkg/pacman); versiones no disponibles"
	if backend == nil {
		inv.Warnings = append(inv.Warnings, noBackend)
		return nil, map[string]string{}
	}

	var paths []string
	for _, unit := range units {
		if isInternal(unit.Name) {
			continue
		}
		paths = append(paths, unit.Paths()...)
	}

	packages, err := backend.Packages(ctx, runner)
	if err != nil {
		inv.Warnings = append(inv.Warnings, noBackend+": "+err.Error())
		return nil, map[string]string{}
	}
	owners, err := backend.Owners(ctx, runner, paths)
	if err != nil {
		inv.Warnings = append(inv.Warnings, noBackend+": "+err.Error())
		return packages, map[string]string{}
	}
	return packages, owners
}

func addService(inv *Inventory, seen map[string]bool, service Service) {
	key := service.Kind + "\x00" + strings.ToLower(service.Name)
	if seen[key] {
		return
	}
	seen[key] = true
	if service.Ports == nil {
		service.Ports = []int{}
	}
	if service.Listening == nil {
		service.Listening = []ListeningPort{}
	}
	inv.All = append(inv.All, service)
}

func resolveUnit(unit Unit, mapping *Mapping, packages map[string]Package, owners map[string]string, versions map[string]string, listening []ListeningPort) Service {
	service := Service{
		Name:      strings.TrimSuffix(unit.Name, ".service"),
		Kind:      KindSystemd,
		Unit:      unit.Name,
		Ports:     []int{},
		Listening: []ListeningPort{},
	}

	firstVersion := ""
	for _, path := range unit.Paths() {
		packageName, ok := owners[path]
		if !ok {
			continue
		}
		pkg, ok := packages[packageName]
		if !ok {
			continue
		}
		if firstVersion == "" {
			firstVersion = pkg.Version
		}
		if product, ok := mapping.ProductBySource(pkg.SourceName()); ok {
			return fillProduct(service, product, versions, pkg.Version, pkg.SourceName(), listening)
		}
	}

	// Fallback del mapping: unidades cuyo paquete fuente no coincide (por
	// ejemplo nfs-server o cups-browsed) se resuelven por nombre.
	if product, ok := mapping.ProductByUnit(unit.Name); ok {
		return fillProduct(service, product, versions, firstVersion, "", listening)
	}

	service.Version = firstVersion
	return service
}

func fillProduct(service Service, product Product, versions map[string]string, fallbackVersion, sourcePackage string, listening []ListeningPort) Service {
	service.Product = product.Key
	service.Label = product.Label
	service.Mapped = true
	service.Catalog = product.Catalog
	service.CPE = product.CPE
	service.SourcePackage = strings.TrimSpace(sourcePackage)

	service.Version = fallbackVersion
	for _, source := range product.Sources {
		if version := versions[source]; version != "" {
			service.Version = version
			service.SourcePackage = source
			break
		}
	}
	if service.SourcePackage == "" && len(product.Sources) > 0 {
		service.SourcePackage = product.Sources[0]
	}

	service.Ports = intersectPorts(product.Ports, listening)
	service.Listening = intersectListening(product.Ports, listening)
	return service
}

func resolveContainer(container Container, mapping *Mapping, listening []ListeningPort) Service {
	service := Service{
		Name:      container.Name,
		Kind:      KindContainer,
		Image:     container.Image,
		Version:   container.Tag,
		Ports:     intersectPorts(container.Ports, listening),
		Listening: intersectListening(container.Ports, listening),
	}

	if product, ok := mapping.ProductByImage(container.Repo); ok {
		service.Product = product.Key
		service.Label = product.Label
		service.Mapped = true
		service.Catalog = product.Catalog
		service.CPE = product.CPE
	}
	return service
}
