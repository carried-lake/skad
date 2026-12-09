package cvesources

import (
	"fmt"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/nvd"
)

// DefaultOrder es el orden de consulta recomendado.
var DefaultOrder = []string{SourceCIRCL, SourceNVD, SourceEUVD}

// Config arma una cadena con las fuentes configuradas.
type Config struct {
	CIRCLBaseURL string
	EUVDBaseURL  string
	Timeout      time.Duration
	TTL          time.Duration
	Order        []string
	NVDAPIKey    string
	Cache        Cache
	Fixtures     *FixtureSet
	Now          func() time.Time
}

// Build crea la cadena ordenada. Con Fixtures activo no se crea ninguna fuente
// de red, ni siquiera NVD.
func Build(cfg Config) (*Chain, error) {
	order := cfg.Order
	if len(order) == 0 {
		order = DefaultOrder
	}

	byName := map[string]Source{}
	if cfg.Fixtures != nil {
		for _, source := range cfg.Fixtures.Sources() {
			byName[source.Name()] = source
		}
	} else {
		byName[SourceCIRCL] = NewCIRCL(cfg.CIRCLBaseURL, cfg.Timeout)
		byName[SourceEUVD] = NewEUVD(cfg.EUVDBaseURL, cfg.Timeout)
		byName[SourceNVD] = NewNVD(nvd.NewClient(cfg.NVDAPIKey), strings.TrimSpace(cfg.NVDAPIKey) != "")
	}

	sources := make([]Source, 0, len(order))
	for _, name := range order {
		source, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("cvesources: fuente desconocida en el orden: %s", name)
		}
		sources = append(sources, source)
	}

	return NewChain(Options{Sources: sources, Cache: cfg.Cache, TTL: cfg.TTL, Now: cfg.Now}), nil
}
