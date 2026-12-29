// Package store define el contrato de persistencia local del escáner.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	auditmodel "github.com/fabian/skad/internal/audit/model"
	"github.com/fabian/skad/internal/triage"
)

// ErrNotFound indica que el registro pedido no existe.
var ErrNotFound = errors.New("store: registro no encontrado")

// Tipos de hallazgo y nombres de caché que comparten los backends.
const (
	FindingCVE      = "cve"
	FindingExposure = "exposure"

	CacheOSV   = "osv"
	CacheArch  = "arch-asa"
	CacheKEV   = "kev"
	CacheEPSS  = "epss"
	CacheCSIRT = "csirt"
)

// Finding es un hallazgo persistido; los campos alcanzan para el diff de C5.
type Finding struct {
	Key       string `json:"key"`
	Kind      string `json:"kind"`
	Severity  string `json:"severity"`
	Priority  string `json:"priority"`
	Exploited bool   `json:"exploited"`
	Service   string `json:"service"`
	Evidence  string `json:"evidence"`
}

// Source registra la fecha y el estado de una fuente del escaneo.
type Source struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	Status    string    `json:"status,omitempty"`
	// State guarda la frescura estructurada; es interno y no sale en JSON.
	State string `json:"-"`
}

// Scan es un escaneo completo: inventario, hallazgos y fuentes usadas.
type Scan struct {
	ID           int64                    `json:"id"`
	ScannedAt    time.Time                `json:"scanned_at"`
	VersionSkad  string                   `json:"version_skad,omitempty"`
	Inventory    json.RawMessage          `json:"inventory"`
	Findings     []Finding                `json:"findings"`
	Sources      []Source                 `json:"sources"`
	Observations []auditmodel.Observacion `json:"observations,omitempty"`
	Evaluations  []auditmodel.Evaluacion  `json:"evaluations,omitempty"`
}

// Cache guarda la última descarga de una fuente externa.
type Cache struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
	Payload   []byte    `json:"payload"`
}

// TriageEntry es el estado de triage guardado para una clave de hallazgo.
type TriageEntry struct {
	Key       string       `json:"key"`
	State     triage.State `json:"state"`
	Note      string       `json:"note,omitempty"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// Tipos de evento de la outbox.
const (
	EventAlerta  = "alerta"
	EventResumen = "resumen"
)

// OutboxEvent es un evento encolado para un canal del SIEM.
type OutboxEvent struct {
	ID          int64      `json:"id"`
	Key         string     `json:"key"`
	Kind        string     `json:"kind"`
	Channel     string     `json:"channel"`
	Payload     []byte     `json:"payload"`
	CreatedAt   time.Time  `json:"created_at"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"last_error,omitempty"`
}

// Store es la persistencia común entre la TUI (SQLite) y el servidor.
type Store interface {
	SaveScan(ctx context.Context, scan Scan) (int64, error)
	LatestScan(ctx context.Context) (*Scan, error)
	Scan(ctx context.Context, id int64) (*Scan, error)
	SaveCache(ctx context.Context, entry Cache) error
	Cache(ctx context.Context, name string) (*Cache, error)
	Triage(ctx context.Context, key string) (TriageEntry, error)
	TriageAll(ctx context.Context) (map[string]TriageEntry, error)
	SetTriage(ctx context.Context, entry TriageEntry) error
	EnqueueEvent(ctx context.Context, event OutboxEvent) (int64, error)
	PendingEvents(ctx context.Context, limit int) ([]OutboxEvent, error)
	MarkEventDelivered(ctx context.Context, id int64, at time.Time) error
	MarkEventFailed(ctx context.Context, id int64, reason string, at time.Time) error
	Close() error
}

// DefaultPath devuelve el archivo SQLite local del escáner.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("store: resolver el directorio de datos: %w", err)
	}
	path := defaultPath(runtime.GOOS, os.Getenv, home)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		legacy := legacyPath(runtime.GOOS, os.Getenv, home)
		if _, legacyErr := os.Stat(legacy); legacyErr == nil {
			return legacy, nil
		}
	}
	return path, nil
}

// defaultPath resuelve la ruta por SO; es pura para poder testear Windows.
func defaultPath(goos string, getenv func(string) string, home string) string {
	return dataPath(goos, getenv, home, "skad")
}

// legacyPath es la ruta previa al rename; solo se usa si el archivo existe.
func legacyPath(goos string, getenv func(string) string, home string) string {
	return dataPath(goos, getenv, home, "api-noticias-y-cves")
}

func dataPath(goos string, getenv func(string) string, home string, name string) string {
	if goos == "windows" {
		if dir := strings.TrimSpace(getenv("LocalAppData")); dir != "" {
			return filepath.Join(dir, name, "scans.db")
		}
		return filepath.Join(home, "AppData", "Local", name, "scans.db")
	}
	if dir := strings.TrimSpace(getenv("XDG_DATA_HOME")); dir != "" {
		return filepath.Join(dir, name, "scans.db")
	}
	return filepath.Join(home, ".local", "share", name, "scans.db")
}
