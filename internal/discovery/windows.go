package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Tipos de servicio propios del descubrimiento Windows.
const (
	KindWindowsHost    = "windows-host"
	KindWindowsService = "windows-service"
)

// ErrWindowsOnly marca un descubrimiento nativo pedido fuera de Windows.
var ErrWindowsOnly = errors.New(
	"discovery: el descubrimiento nativo de Windows requiere ejecutarse en Windows; usá --fixtures --distro=windows para la demo")

// HostInfo es el sistema operativo Windows leído del registro.
type HostInfo struct {
	ProductName    string `json:"product_name"`
	DisplayVersion string `json:"display_version"`
	Build          string `json:"build"`
	Architecture   string `json:"architecture"`
	Edition        string `json:"edition,omitempty"`
}

// WindowsService es un servicio Win32 en ejecución.
type WindowsService struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	State       string `json:"state"`
	ImagePath   string `json:"image_path"`
	PID         uint32 `json:"pid"`
}

// WindowsSoftware es una entrada de desinstalación del registro.
type WindowsSoftware struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Publisher       string `json:"publisher,omitempty"`
	InstallLocation string `json:"install_location,omitempty"`
}

// TCPListener es un socket TCP en escucha con su PID dueño.
type TCPListener struct {
	Port    int    `json:"port"`
	Address string `json:"address"`
	PID     uint32 `json:"pid"`
	// Owner es el servicio o proceso resuelto; no forma parte del contrato.
	Owner string `json:"-"`
}

// WindowsData es la entrada común del colector nativo y de los fixtures.
type WindowsData struct {
	Host      HostInfo          `json:"host"`
	Services  []WindowsService  `json:"services"`
	Software  []WindowsSoftware `json:"software"`
	Listeners []TCPListener     `json:"listeners"`
	Warnings  []string          `json:"warnings,omitempty"`
}

// WindowsListenerReport expone un listener Windows con su ámbito.
type WindowsListenerReport struct {
	Port    int    `json:"port"`
	Address string `json:"address"`
	Scope   string `json:"scope"`
	PID     uint32 `json:"pid"`
}

// WindowsReport es la vista del modelo crudo Windows para el contrato JSON.
type WindowsReport struct {
	Host      HostInfo                `json:"host"`
	Services  []WindowsService        `json:"services"`
	Software  []WindowsSoftware       `json:"software"`
	Listeners []WindowsListenerReport `json:"listeners"`
}

// Report arma la vista de contrato sin mutar el modelo crudo.
func (data WindowsData) Report() WindowsReport {
	listeners := make([]WindowsListenerReport, 0, len(data.Listeners))
	for _, listener := range data.Listeners {
		address := strings.TrimSpace(listener.Address)
		if address == "" {
			address = "*"
		}
		listeners = append(listeners, WindowsListenerReport{
			Port:    listener.Port,
			Address: address,
			Scope:   scopeForAddress(address),
			PID:     listener.PID,
		})
	}
	return WindowsReport{
		Host:      data.Host,
		Services:  append([]WindowsService{}, data.Services...),
		Software:  append([]WindowsSoftware{}, data.Software...),
		Listeners: listeners,
	}
}

// LoadWindowsFixture lee demo/windows-fixtures.json.
func LoadWindowsFixture(path string) (WindowsData, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return WindowsData{}, fmt.Errorf("discovery: leer fixtures Windows %s: %w", path, err)
	}
	var data WindowsData
	if err := json.Unmarshal(raw, &data); err != nil {
		return WindowsData{}, fmt.Errorf("discovery: decodificar fixtures Windows %s: %w", path, err)
	}
	data.Host = normalizeWindowsHost(data.Host)
	return data, nil
}

func normalizeWindowsHost(host HostInfo) HostInfo {
	lower := strings.ToLower(host.ProductName)
	index := strings.Index(lower, "windows 10")
	if index < 0 {
		return host
	}
	parts := strings.SplitN(strings.TrimSpace(host.Build), ".", 2)
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 22000 {
		return host
	}
	host.ProductName = host.ProductName[:index] + "Windows 11" +
		host.ProductName[index+len("windows 10"):]
	return host
}

// DiscoverWindows ejecuta el colector nativo y arma el inventario.
func DiscoverWindows(ctx context.Context, mapping *Mapping) (*Inventory, error) {
	inv, _, err := DiscoverWindowsData(ctx, mapping)
	return inv, err
}

// DiscoverWindowsData devuelve además el modelo crudo para la detección MSRC.
func DiscoverWindowsData(ctx context.Context, mapping *Mapping) (*Inventory, WindowsData, error) {
	data, err := collectWindows(ctx)
	if err != nil {
		return nil, WindowsData{}, err
	}
	inv, err := DiscoverWindowsWith(ctx, data, mapping)
	return inv, data, err
}

// DiscoverWindowsWith convierte el modelo Windows en el inventario compartido.
func DiscoverWindowsWith(ctx context.Context, data WindowsData, mapping *Mapping) (*Inventory, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if mapping == nil {
		return nil, errors.New("discovery: mapping nil")
	}
	data.Host = normalizeWindowsHost(data.Host)

	listening := windowsListening(data.Listeners)
	inv := &Inventory{
		Services:       []Service{},
		All:            []Service{},
		Listening:      listening,
		Distro:         FamilyWindows,
		OSName:         strings.TrimSpace(data.Host.ProductName),
		OSVersion:      strings.TrimSpace(data.Host.DisplayVersion),
		OSBuild:        strings.TrimSpace(data.Host.Build),
		OSArchitecture: strings.TrimSpace(data.Host.Architecture),
		PackageBackend: "registry",
		PackageSource:  SourceGOOS,
		Warnings:       append([]string{}, data.Warnings...),
	}

	seen := make(map[string]bool)
	addService(inv, seen, windowsHostService(data.Host, listening, mapping))
	for _, service := range data.Services {
		if !isRunningWindowsService(service) {
			continue
		}
		addService(inv, seen, windowsServiceInventory(service, data.Software, listening, mapping))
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

func isRunningWindowsService(service WindowsService) bool {
	return strings.EqualFold(service.State, "running")
}

func windowsHostService(host HostInfo, listening []ListeningPort, mapping *Mapping) Service {
	service := Service{
		Name:      "windows",
		Kind:      KindWindowsHost,
		Unit:      host.ProductName,
		Version:   host.Build,
		Ports:     []int{},
		Listening: []ListeningPort{},
	}
	if product, ok := mapping.Product("windows"); ok {
		service.Product = product.Key
		service.Label = product.Label
		service.Mapped = true
		service.Catalog = product.Catalog
		service.CPE = product.CPE
	}
	if port, ok := broadestExposedPort(listening); ok {
		service.Ports = []int{port.Port}
		service.Listening = []ListeningPort{port}
	}
	return service
}

func broadestExposedPort(listening []ListeningPort) (ListeningPort, bool) {
	var best ListeningPort
	found := false
	for _, port := range listening {
		if port.Scope != ScopeTodas && port.Scope != ScopeRed {
			continue
		}
		if !found || scopeRank(port.Scope) > scopeRank(best.Scope) ||
			(scopeRank(port.Scope) == scopeRank(best.Scope) && port.Port < best.Port) {
			best = port
			found = true
		}
	}
	return best, found
}

func windowsServiceInventory(service WindowsService, software []WindowsSoftware, listening []ListeningPort, mapping *Mapping) Service {
	imagePath := parseWindowsImagePath(service.ImagePath, os.Getenv)
	entry := Service{
		Name:      service.Name,
		Kind:      KindWindowsService,
		Unit:      imagePath,
		Version:   "",
		Ports:     []int{},
		Listening: []ListeningPort{},
	}

	installed, hasSoftware := softwareForImage(imagePath, software)
	if hasSoftware {
		entry.Version = installed.Version
	}

	product, ok := windowsProduct(service, imagePath, installed, hasSoftware, mapping)
	if !ok {
		return entry
	}
	entry.Product = product.Key
	entry.Label = product.Label
	entry.Mapped = true
	entry.Catalog = product.Catalog
	entry.CPE = product.CPE
	assignOwnedPorts(&entry, service.PID, product.Ports, listening)
	return entry
}

func windowsProduct(service WindowsService, imagePath string, software WindowsSoftware, hasSoftware bool, mapping *Mapping) (Product, bool) {
	if product, ok := mapping.ProductByWindowsService(service.Name); ok {
		return product, true
	}
	if product, ok := mapping.ProductByWindowsExecutable(imagePath); ok {
		return product, true
	}
	if hasSoftware {
		if product, ok := mapping.ProductByWindowsSoftware(software.Name); ok {
			return product, true
		}
	}
	return Product{}, false
}

func softwareForImage(imagePath string, software []WindowsSoftware) (WindowsSoftware, bool) {
	image := strings.ToLower(strings.TrimSpace(imagePath))
	if image == "" {
		return WindowsSoftware{}, false
	}
	for _, entry := range software {
		location := strings.ToLower(strings.TrimRight(strings.TrimSpace(entry.InstallLocation), `\/`))
		if location == "" {
			continue
		}
		if image == location || strings.HasPrefix(image, location+`\`) || strings.HasPrefix(image, location+"/") {
			return entry, true
		}
	}
	return WindowsSoftware{}, false
}

func assignOwnedPorts(service *Service, pid uint32, declared []int, listening []ListeningPort) {
	allowed := make(map[int]bool, len(declared))
	for _, port := range declared {
		allowed[port] = true
	}
	seen := make(map[int]bool)
	for _, port := range listening {
		if !allowed[port.Port] || seen[port.Port] || !windowsListenerOwnedBy(port, pid) {
			continue
		}
		seen[port.Port] = true
		service.Ports = append(service.Ports, port.Port)
		service.Listening = append(service.Listening, port)
	}
	sort.Ints(service.Ports)
	sort.SliceStable(service.Listening, func(i, j int) bool {
		return service.Listening[i].Port < service.Listening[j].Port
	})
}

func windowsListenerOwnedBy(port ListeningPort, pid uint32) bool {
	for _, owner := range port.PIDs {
		if owner == pid {
			return true
		}
	}
	return false
}

func addPID(pids []uint32, pid uint32) []uint32 {
	for _, known := range pids {
		if known == pid {
			return pids
		}
	}
	return append(pids, pid)
}

func windowsListening(listeners []TCPListener) []ListeningPort {
	byPort := make(map[int]*ListeningPort)
	for _, listener := range listeners {
		if listener.Port <= 0 || listener.Port > 65535 {
			continue
		}
		entry := byPort[listener.Port]
		if entry == nil {
			entry = &ListeningPort{Port: listener.Port}
			byPort[listener.Port] = entry
		}
		address := strings.TrimSpace(listener.Address)
		if address == "" {
			address = "*"
		}
		entry.Scope = broaderScope(entry.Scope, scopeForAddress(address))
		entry.Addresses = addAddress(entry.Addresses, address)
		entry.PIDs = addPID(entry.PIDs, listener.PID)
	}

	ports := make([]ListeningPort, 0, len(byPort))
	for _, entry := range byPort {
		sort.Strings(entry.Addresses)
		ports = append(ports, *entry)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
	return ports
}

// parseWindowsImagePath extrae el ejecutable y expande variables %VAR%.
func parseWindowsImagePath(raw string, getenv func(string) string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, `"`) {
		if end := strings.IndexByte(raw[1:], '"'); end >= 0 {
			raw = raw[1 : 1+end]
		} else {
			raw = strings.TrimPrefix(raw, `"`)
		}
	} else if i := firstWindowsArg(raw); i >= 0 {
		raw = raw[:i]
	}
	raw = strings.TrimPrefix(raw, `\??\`)
	return expandWindowsEnv(raw, getenv)
}

// firstWindowsArg encuentra el separador de argumentos sin cortar rutas con
// espacios: exige un espacio seguido de "-" o "/".
func firstWindowsArg(raw string) int {
	for i := 1; i < len(raw); i++ {
		if raw[i] != ' ' || i+1 >= len(raw) {
			continue
		}
		if raw[i+1] == '-' || raw[i+1] == '/' {
			return i
		}
	}
	return -1
}

func expandWindowsEnv(path string, getenv func(string) string) string {
	if getenv == nil {
		return path
	}
	for {
		start := strings.IndexByte(path, '%')
		if start < 0 {
			return path
		}
		end := strings.IndexByte(path[start+1:], '%')
		if end < 0 {
			return path
		}
		name := path[start+1 : start+1+end]
		value := getenv(name)
		if value == "" {
			return path
		}
		path = path[:start] + value + path[start+1+end+1:]
	}
}
