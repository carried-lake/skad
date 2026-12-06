package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// CPE es el equivalente NVD curado de un producto del mapping.
type CPE struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// Product es un producto curado de demo/mapping.json.
type Product struct {
	Key     string   `json:"-"`
	Label   string   `json:"label"`
	Sources []string `json:"sources"`
	Units   []string `json:"units"`
	Images  []string `json:"images"`
	Ports   []int    `json:"ports"`
	Catalog bool     `json:"catalog"`
	CPE     *CPE     `json:"cpe,omitempty"`
}

// Mapping indexa los productos por unidad, paquete fuente e imagen para
// resolver cada servicio descubierto.
type Mapping struct {
	products map[string]Product
	byUnit   map[string]string
	bySource map[string]string
	byImage  map[string]string
}

// LoadMapping lee demo/mapping.json.
func LoadMapping(path string) (*Mapping, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("discovery: leer mapping %s: %w", path, err)
	}

	var products map[string]Product
	if err := json.Unmarshal(raw, &products); err != nil {
		return nil, fmt.Errorf("discovery: decodificar mapping %s: %w", path, err)
	}

	m := &Mapping{
		products: make(map[string]Product, len(products)),
		byUnit:   make(map[string]string),
		bySource: make(map[string]string),
		byImage:  make(map[string]string),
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
	}
	return m, nil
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
