// Package ingest define el contrato del escaneo y su ingesta en el servidor.
package ingest

import (
	"errors"
	"time"

	"github.com/fabian/skad/internal/triage"
)

// ContractVersion es la versión actual del contrato de push.
const ContractVersion = 3

var (
	ErrContrato           = errors.New("ingest: contrato inválido")
	ErrVersionDesconocida = errors.New("ingest: contract_version desconocida")
	ErrHostInvalido       = errors.New("ingest: host inválido")
	ErrAgenteInvalido     = errors.New("ingest: agent_id inválido")
	ErrAgenteConflicto    = errors.New("ingest: conflicto de identidad host/agent_id")
	ErrFechaAusente       = errors.New("ingest: scanned_at inválido")
	ErrServicioInvalido   = errors.New("ingest: servicio inválido")
	ErrOSInvalido         = errors.New("ingest: metadato de SO inválido")
	ErrHallazgoInvalido   = errors.New("ingest: hallazgo inválido")
	ErrTriageInvalido     = errors.New("ingest: triage inválido")
	ErrStale              = errors.New("ingest: escaneo más antiguo que el último")
	ErrHostNoEncontrado   = errors.New("ingest: host sin escaneos")
	ErrEtiquetaConflicto  = errors.New("ingest: etiqueta en conflicto con un ítem manual")
	ErrScanItemReadOnly   = errors.New("ingest: los ítems de escaneo no se borran a mano")
)

// CPE es el equivalente NVD de un servicio.
type CPE struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

// Service es un servicio del escaneo con su CPE curado opcional.
type Service struct {
	Name    string `json:"name"`
	Kind    string `json:"kind,omitempty"`
	Version string `json:"version,omitempty"`
	Product string `json:"product,omitempty"`
	CPE     *CPE   `json:"cpe,omitempty"`
}

// Source es la fecha de la última actualización de una fuente del escáner.
type Source struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Finding es un CVE o un hallazgo de exposición reportado por el agente.
type Finding struct {
	Key            string   `json:"key"`
	Kind           string   `json:"kind,omitempty"`
	CVEID          string   `json:"cve_id"`
	Service        string   `json:"service"`
	Version        string   `json:"version"`
	FixedVersion   string   `json:"fixed_version,omitempty"`
	Severity       string   `json:"severity"`
	Evidence       string   `json:"evidence"`
	Source         string   `json:"source,omitempty"`
	Priority       string   `json:"priority,omitempty"`
	Exposed        bool     `json:"exposed,omitempty"`
	KEV            bool     `json:"kev,omitempty"`
	KEVDateAdded   string   `json:"kev_added,omitempty"`
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
}

// Payload es el JSON versionado que envía el agente al servidor.
type Payload struct {
	ContractVersion int             `json:"contract_version"`
	Host            string          `json:"host"`
	AgentID         string          `json:"agent_id"`
	ScannedAt       time.Time       `json:"scanned_at"`
	Services        []Service       `json:"services"`
	Sources         []Source        `json:"sources,omitempty"`
	Findings        []Finding       `json:"findings"`
	Triage          *[]triage.Entry `json:"triage,omitempty"`
	Distro          string          `json:"distro,omitempty"`
	OSName          string          `json:"os_name,omitempty"`
	OSVersion       string          `json:"os_version,omitempty"`
	OSBuild         string          `json:"os_build,omitempty"`
	OSArchitecture  string          `json:"os_architecture,omitempty"`
	PackageBackend  string          `json:"package_backend,omitempty"`
	PackageSource   string          `json:"package_source,omitempty"`
}

// Result resume la ingesta para el operador.
type Result struct {
	Host      string    `json:"host"`
	ScannedAt time.Time `json:"scanned_at"`
	Services  int       `json:"services"`
	Mapped    int       `json:"mapped"`
	Unmapped  int       `json:"unmapped"`
	Replaced  int       `json:"replaced"`
	Warnings  []string  `json:"warnings,omitempty"`
}

// ScanSummary es el último escaneo aceptado de un host para el panel.
type ScanSummary struct {
	Host            string    `json:"host"`
	ScannedAt       time.Time `json:"scanned_at"`
	ReceivedAt      time.Time `json:"received_at"`
	LastSeen        time.Time `json:"last_seen"`
	ContractVersion int       `json:"contract_version"`
	Services        int       `json:"services"`
	Mapped          int       `json:"mapped"`
	Unmapped        int       `json:"unmapped"`
	Distro          string    `json:"distro,omitempty"`
	OSName          string    `json:"os_name,omitempty"`
	OSVersion       string    `json:"os_version,omitempty"`
	OSBuild         string    `json:"os_build,omitempty"`
	OSArchitecture  string    `json:"os_architecture,omitempty"`
	PackageBackend  string    `json:"package_backend,omitempty"`
	PackageSource   string    `json:"package_source,omitempty"`
}

// ScanDetail suma los servicios del payload al último escaneo de un host.
type ScanDetail struct {
	ScanSummary
	Services []Service `json:"services"`
}
