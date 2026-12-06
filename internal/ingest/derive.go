package ingest

import (
	"fmt"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

// Item es una entrada de watchlist derivada de un servicio con CPE.
type Item struct {
	Label   string
	Vendor  string
	Product string
	Mode    string
	Host    string
}

// Derivation es el resultado de convertir servicios en entradas de watchlist.
type Derivation struct {
	Items    []Item
	Services int
	Mapped   int
	Unmapped int
	Warnings []string
}

// Derive genera una entrada exacta por servicio con CPE y deduplica etiquetas.
func Derive(payload Payload) Derivation {
	derivacion := Derivation{Services: len(payload.Services), Items: make([]Item, 0)}
	vistas := make(map[string]bool)

	for _, service := range payload.Services {
		if service.CPE == nil {
			derivacion.Unmapped++
			continue
		}
		derivacion.Mapped++

		label := watchlist.Normalizar(payload.Host + "/" + service.Name)
		if vistas[label] {
			derivacion.Warnings = append(derivacion.Warnings,
				fmt.Sprintf("servicio duplicado: %s", label))
			continue
		}
		vistas[label] = true
		derivacion.Items = append(derivacion.Items, Item{
			Label:   label,
			Vendor:  service.CPE.Vendor,
			Product: service.CPE.Product,
			Mode:    watchlist.ModoExact,
			Host:    payload.Host,
		})
	}
	return derivacion
}
