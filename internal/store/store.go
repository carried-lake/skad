// Package store define el contrato de persistencia local del escáner.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrNotFound indica que el registro pedido no existe.
var ErrNotFound = errors.New("store: registro no encontrado")

// Tipos de hallazgo y nombres de caché que comparten los backends.
const (
	FindingCVE      = "cve"
	FindingExposure = "exposure"

	CacheTrivy = "trivy"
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

// Source registra la fecha de la fuente que alimentó un escaneo.
type Source struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Scan es un escaneo completo: inventario, hallazgos y fuentes usadas.
type Scan struct {
	ID        int64           `json:"id"`
	ScannedAt time.Time       `json:"scanned_at"`
	Inventory json.RawMessage `json:"inventory"`
	Findings  []Finding       `json:"findings"`
	Sources   []Source        `json:"sources"`
}

// Cache guarda la última descarga de una fuente externa.
type Cache struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
	Payload   []byte    `json:"payload"`
}

// Store es la persistencia común entre la TUI (SQLite) y el servidor.
type Store interface {
	SaveScan(ctx context.Context, scan Scan) (int64, error)
	LatestScan(ctx context.Context) (*Scan, error)
	Scan(ctx context.Context, id int64) (*Scan, error)
	SaveCache(ctx context.Context, entry Cache) error
	Cache(ctx context.Context, name string) (*Cache, error)
	Close() error
}

// DefaultPath devuelve el archivo SQLite local del escáner.
func DefaultPath() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); dir != "" {
		return filepath.Join(dir, "api-noticias-y-cves", "scans.db"), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("store: resolver el directorio de datos: %w", err)
	}
	return filepath.Join(home, ".local", "share", "api-noticias-y-cves", "scans.db"), nil
}
