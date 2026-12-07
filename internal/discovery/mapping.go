package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

// CPE es el equivalente NVD curado de un producto del mapping.
type CPE struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// WindowsHints resuelve servicios, ejecutables y software de Windows.
type WindowsHints struct {
	Services    []string `json:"services,omitempty"`
	Executables []string `json:"executables,omitempty"`
	Software    []string `json:"software,omitempty"`
}

// Product es un producto curado de demo/mapping.json.
type Product struct {
	Key     string        `json:"-"`
	Label   string        `json:"label"`
	Sources []string      `json:"sources"`
	Units   []string      `json:"units"`
	Images  []string      `json:"images"`
	Ports   []int         `json:"ports"`
	Catalog bool          `json:"catalog"`
	CPE     *CPE          `json:"cpe,omitempty"`
	Windows *WindowsHints `json:"windows,omitempty"`
}

// Mapping indexa los productos por unidad, paquete fuente e imagen para
// resolver cada servicio descubierto.
type Mapping struct {
	products            map[string]Product
	byUnit              map[string]string
	bySource            map[string]string
	byImage             map[string]string
	byWindowsService    map[string]string
	byWindowsExecutable map[string]string
	byWindowsSoftware   map[string]string
}

// LoadMapping lee demo/mapping.json.
func LoadMapping(path string) (*Mapping, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("discovery: leer mapping %s: %w", path, err)
	}
	return ParseMapping(raw, path)
}

// ParseMapping construye el mapping desde bytes y usa source en los errores.
func ParseMapping(raw []byte, source string) (*Mapping, error) {
	var products map[string]Product
	if err := json.Unmarshal(raw, &products); err != nil {
		return nil, fmt.Errorf("discovery: decodificar mapping %s: %w", source, err)
	}

	m := &Mapping{
		products:            make(map[string]Product, len(products)),
		byUnit:              make(map[string]string),
		bySource:            make(map[string]string),
		byImage:             make(map[string]string),
		byWindowsService:    make(map[string]string),
		byWindowsExecutable: make(map[string]string),
		byWindowsSoftware:   make(map[string]string),
	}

	for key, product := range products {
		product.Key = key
		m.products[key] = product
		for _, unit := range product.Units {
			m.byUnit[normalizeUnit(unit)] = key
		}
		for _, source := range product.Sources {
			m.bySource[strings.ToLower(source)] = key
		}
		for _, image := range product.Images {
			image = strings.ToLower(image)
			m.byImage[image] = key
			m.byImage[repoBase(image)] = key
		}
		m.indexWindowsProduct(key, product.Windows)
	}
	return m, nil
}

func (m *Mapping) indexWindowsProduct(key string, hints *WindowsHints) {
	if hints == nil {
		return
	}
	for _, service := range hints.Services {
		m.byWindowsService[normalizeWindowsService(service)] = key
	}
	for _, executable := range hints.Executables {
		m.byWindowsExecutable[normalizeWindowsExecutable(executable)] = key
	}
	for _, software := range hints.Software {
		m.byWindowsSoftware[watchlist.Normalizar(software)] = key
	}
}

func normalizeWindowsService(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func normalizeWindowsExecutable(path string) string {
	base := strings.ToLower(windowsBase(path))
	return strings.TrimSuffix(base, ".exe")
}

func windowsBase(path string) string {
	path = strings.TrimSpace(path)
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		path = path[i+1:]
	}
	return path
}

func normalizeUnit(unit string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(unit), ".service"))
}

// ProductByUnit resuelve por nombre de unidad (fallback del mapping).
func (m *Mapping) ProductByUnit(unit string) (Product, bool) {
	if m == nil {
		return Product{}, false
	}
	key, ok := m.byUnit[normalizeUnit(unit)]
	if !ok {
		return Product{}, false
	}
	return m.Product(key)
}

// ProductBySource resuelve por paquete fuente de Debian.
func (m *Mapping) ProductBySource(source string) (Product, bool) {
	if m == nil {
		return Product{}, false
	}
	key, ok := m.bySource[strings.ToLower(packageBase(source))]
	if !ok {
		return Product{}, false
	}
	return m.Product(key)
}

// ProductByWindowsService resuelve por nombre de servicio de Windows.
func (m *Mapping) ProductByWindowsService(name string) (Product, bool) {
	if m == nil {
		return Product{}, false
	}
	key, ok := m.byWindowsService[normalizeWindowsService(name)]
	if !ok {
		return Product{}, false
	}
	return m.Product(key)
}

// ProductByWindowsExecutable resuelve por basename del ejecutable, sin .exe.
func (m *Mapping) ProductByWindowsExecutable(path string) (Product, bool) {
	if m == nil || strings.TrimSpace(path) == "" {
		return Product{}, false
	}
	key, ok := m.byWindowsExecutable[normalizeWindowsExecutable(path)]
	if !ok {
		return Product{}, false
	}
	return m.Product(key)
}

// ProductByWindowsSoftware resuelve por DisplayName normalizado del registro.
func (m *Mapping) ProductByWindowsSoftware(name string) (Product, bool) {
	if m == nil {
		return Product{}, false
	}
	key, ok := m.byWindowsSoftware[watchlist.Normalizar(name)]
	if !ok {
		return Product{}, false
	}
	return m.Product(key)
}

// ProductByImage resuelve por repositorio de imagen, con o sin registry.
func (m *Mapping) ProductByImage(repo string) (Product, bool) {
	if m == nil || repo == "" {
		return Product{}, false
	}
	repo = strings.ToLower(repo)
	if key, ok := m.byImage[repo]; ok {
		return m.Product(key)
	}
	if key, ok := m.byImage[repoBase(repo)]; ok {
		return m.Product(key)
	}
	return Product{}, false
}

// Product devuelve un producto por su clave.
func (m *Mapping) Product(key string) (Product, bool) {
	if m == nil {
		return Product{}, false
	}
	product, ok := m.products[key]
	return product, ok
}
