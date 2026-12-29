// Package watchlist normaliza las tecnologías vigiladas y resuelve sus matches.
package watchlist

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var (
	ErrValidacion        = errors.New("watchlist: validación")
	ErrEtiquetaDuplicada = errors.New("watchlist: etiqueta duplicada")
	ErrNoEncontrado      = errors.New("watchlist: ítem no encontrado")
)

const MaxAliases = 20

const (
	ModoExact  = "exact"
	ModoVendor = "vendor"
	ModoAlias  = "alias"
)

type Item struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Vendor  string   `json:"vendor,omitempty"`
	Product string   `json:"product,omitempty"`
	Mode    string   `json:"match_mode"`
	Aliases []string `json:"aliases,omitempty"`
	Origin  string   `json:"origin,omitempty"`
	Host    string   `json:"host,omitempty"`
}

type ItemInput struct {
	Label   string
	Vendor  string
	Product string
	Aliases string
}

type Match struct {
	Label   string `json:"label"`
	Mode    string `json:"mode"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Alias   string `json:"alias,omitempty"`
}

type CVEMatch struct {
	CVEID       string     `json:"cve_id"`
	Descripcion string     `json:"descripcion"`
	Severidad   string     `json:"severidad"`
	Fecha       *time.Time `json:"fecha_publicacion"`
	CVSS        *float64   `json:"cvss_score"`
	Labels      []string   `json:"labels"`
	Matches     []Match    `json:"matches"`
}

type MatchResult struct {
	Items        []CVEMatch `json:"items"`
	Total        int        `json:"total"`
	Criticas     int        `json:"criticas"`
	Altas        int        `json:"altas"`
	Medias       int        `json:"medias"`
	Bajas        int        `json:"bajas"`
	SinSeveridad int        `json:"sin_severidad"`
}

func Normalizar(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func PrepararAliases(raw string) ([]string, error) {
	return prepararAliases(raw, "")
}

func prepararAliases(raw, etiqueta string) ([]string, error) {
	vistos := make(map[string]bool)
	aliases := make([]string, 0)
	for _, parte := range strings.Split(raw, ",") {
		alias := Normalizar(parte)
		if alias == "" || alias == etiqueta || vistos[alias] {
			continue
		}
		vistos[alias] = true
		aliases = append(aliases, alias)
	}
	if len(aliases) > MaxAliases {
		return nil, fmt.Errorf("%w: máximo %d aliases, recibidos %d",
			ErrValidacion, MaxAliases, len(aliases))
	}
	sort.Strings(aliases)
	return aliases, nil
}

func DerivarModo(vendor, product string, aliases []string) (string, error) {
	switch {
	case vendor != "" && product != "":
		return ModoExact, nil
	case vendor != "" && product == "":
		return ModoVendor, nil
	case vendor == "" && product == "" && len(aliases) > 0:
		return ModoAlias, nil
	default:
		return "", fmt.Errorf("%w: se requiere proveedor y producto, o solo proveedor, o al menos un alias",
			ErrValidacion)
	}
}

func PrepararItem(input ItemInput) (Item, error) {
	label := Normalizar(input.Label)
	if label == "" {
		return Item{}, fmt.Errorf("%w: la etiqueta no puede estar vacía", ErrValidacion)
	}
	vendor := Normalizar(input.Vendor)
	product := Normalizar(input.Product)
	aliases, err := prepararAliases(input.Aliases, label)
	if err != nil {
		return Item{}, err
	}
	mode, err := DerivarModo(vendor, product, aliases)
	if err != nil {
		return Item{}, err
	}
	return Item{
		Label: label, Vendor: vendor, Product: product, Mode: mode, Aliases: aliases,
	}, nil
}

// Coincide decide si un producto satisface el ítem. Devuelve el motivo más
// específico que aplicó: exact, vendor o alias.
func Coincide(item Item, vendor, product string) (Match, bool) {
	vendor = Normalizar(vendor)
	product = Normalizar(product)
	if vendor == "" && product == "" {
		return Match{}, false
	}
	itemVendor := Normalizar(item.Vendor)
	itemProduct := Normalizar(item.Product)
	match := Match{Label: Normalizar(item.Label), Vendor: vendor, Product: product}

	if item.Mode == ModoExact && vendor == itemVendor && product == itemProduct {
		match.Mode = ModoExact
		return match, true
	}
	if item.Mode == ModoVendor && vendor == itemVendor {
		match.Mode = ModoVendor
		return match, true
	}
	for _, raw := range item.Aliases {
		alias := Normalizar(raw)
		if alias == vendor || (product != "" && alias == product) {
			match.Mode = ModoAlias
			match.Alias = alias
			return match, true
		}
	}
	return Match{}, false
}

func OrdenarMatches(matches []Match) []Match {
	salida := make([]Match, 0, len(matches))
	vistos := make(map[Match]bool)
	for _, match := range matches {
		if vistos[match] {
			continue
		}
		vistos[match] = true
		salida = append(salida, match)
	}
	sort.SliceStable(salida, func(i, j int) bool {
		if rangoMatch(salida[i].Mode) != rangoMatch(salida[j].Mode) {
			return rangoMatch(salida[i].Mode) < rangoMatch(salida[j].Mode)
		}
		if salida[i].Vendor != salida[j].Vendor {
			return salida[i].Vendor < salida[j].Vendor
		}
		if salida[i].Product != salida[j].Product {
			return salida[i].Product < salida[j].Product
		}
		if salida[i].Alias != salida[j].Alias {
			return salida[i].Alias < salida[j].Alias
		}
		return salida[i].Label < salida[j].Label
	})
	return salida
}

func rangoMatch(mode string) int {
	switch mode {
	case ModoExact:
		return 0
	case ModoVendor:
		return 1
	default:
		return 2
	}
}

func Etiquetas(matches []Match) []string {
	vistas := make(map[string]bool)
	labels := make([]string, 0)
	for _, match := range matches {
		if match.Label == "" || vistas[match.Label] {
			continue
		}
		vistas[match.Label] = true
		labels = append(labels, match.Label)
	}
	sort.Strings(labels)
	return labels
}
