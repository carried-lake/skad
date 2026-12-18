package watchlist

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	LimitePanel      = 25
	SeveridadSinDato = "SIN_DATO"
)

var ErrCursorPanel = errors.New("panel: cursor inválido")

// PanelFilter es el alcance de la tabla del panel. Desde y Hasta llegan ya
// convertidos a UTC por el handler; el cursor es opaco para el llamador.
type PanelFilter struct {
	Severidad string
	Host      string
	Desde     *time.Time
	Hasta     *time.Time
	Cursor    *PanelCursor
	Limite    int
}

// PanelCursor continúa el orden (ranking de severidad, fecha, cve_id). La
// fecha nula se distingue de una fecha ausente con FechaNula.
type PanelCursor struct {
	Rank      int          `json:"r"`
	Fecha     *time.Time   `json:"f,omitempty"`
	FechaNula bool         `json:"fn,omitempty"`
	CVEID     string       `json:"id"`
	Offset    int          `json:"o,omitempty"`
	Anterior  *PanelCursor `json:"a,omitempty"`
}

type Producto struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	CPE     string `json:"cpe,omitempty"`
}

type CVEDetalle struct {
	CVEID       string     `json:"cve_id"`
	Descripcion string     `json:"descripcion"`
	Severidad   string     `json:"severidad"`
	Fecha       *time.Time `json:"fecha_publicacion"`
	CVSS        *float64   `json:"cvss_score"`
	CVSSVector  string     `json:"cvss_vector,omitempty"`
	Productos   []Producto `json:"productos"`
	Matches     []Match    `json:"matches"`
}

type Cobertura struct {
	Total       int
	SinProducto int
	SinCPE      int
}

type SyncRun struct {
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Status     string     `json:"status"`
	Items      int        `json:"items"`
	Error      string     `json:"error,omitempty"`
}

// PrepararPanelFilter normaliza la severidad y acota el límite. No interpreta
// fechas: eso queda en la capa HTTP, que conoce la zona del panel.
func PrepararPanelFilter(filter PanelFilter) PanelFilter {
	filter.Severidad = strings.ToUpper(strings.TrimSpace(filter.Severidad))
	filter.Host = strings.ToLower(strings.TrimSpace(filter.Host))
	if filter.Limite <= 0 || filter.Limite > LimitePanel {
		filter.Limite = LimitePanel
	}
	return filter
}

func RangoSeveridad(severidad string) int {
	switch strings.ToUpper(strings.TrimSpace(severidad)) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}

func EsSeveridadSinDato(severidad string) bool {
	switch strings.ToUpper(strings.TrimSpace(severidad)) {
	case SeveridadSinDato, "SIN DATO", "SIN DATOS", "SIN SEVERIDAD", "UNKNOWN", "NONE":
		return true
	default:
		return false
	}
}

func CodificarCursorPanel(cursor PanelCursor) string {
	crudo, err := json.Marshal(cursor)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(crudo)
}

func DecodificarCursorPanel(raw string) (*PanelCursor, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	crudo, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: base64", ErrCursorPanel)
	}
	var cursor PanelCursor
	if err := json.Unmarshal(crudo, &cursor); err != nil {
		return nil, fmt.Errorf("%w: json", ErrCursorPanel)
	}
	if cursor.CVEID == "" {
		return nil, fmt.Errorf("%w: falta cve_id", ErrCursorPanel)
	}
	if cursor.FechaNula {
		cursor.Fecha = nil
	}
	return &cursor, nil
}
