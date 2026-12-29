// Package sqlite implementa store.Store sobre un archivo SQLite sin CGO.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/triage"
)

var _ store.Store = (*Store)(nil)

const schemaScans = `CREATE TABLE IF NOT EXISTS scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scanned_at TEXT NOT NULL,
	version_skad TEXT NOT NULL DEFAULT '',
	inventory_json BLOB NOT NULL
)`

const schemaFindings = `CREATE TABLE IF NOT EXISTS scan_findings (
	scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	ordinal INTEGER NOT NULL,
	key TEXT NOT NULL,
	kind TEXT NOT NULL,
	severity TEXT NOT NULL,
	priority TEXT NOT NULL,
	exploited INTEGER NOT NULL DEFAULT 0,
	service TEXT NOT NULL DEFAULT '',
	evidence TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (scan_id, key)
)`

const schemaSources = `CREATE TABLE IF NOT EXISTS scan_sources (
	scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	ordinal INTEGER NOT NULL,
	name TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	PRIMARY KEY (scan_id, name)
)`

const schemaCache = `CREATE TABLE IF NOT EXISTS source_cache (
	name TEXT PRIMARY KEY,
	updated_at TEXT NOT NULL,
	payload BLOB NOT NULL
)`

const schemaIndex = `CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC, id DESC)`

const schemaCVECache = `CREATE TABLE IF NOT EXISTS cve_source_cache (
	cve_id TEXT PRIMARY KEY,
	fetched_at TEXT NOT NULL,
	record_json BLOB NOT NULL
)`

const schemaTriage = `CREATE TABLE IF NOT EXISTS triage_states (
	clave TEXT PRIMARY KEY,
	estado TEXT NOT NULL,
	nota TEXT NOT NULL DEFAULT '',
	actualizado_en TEXT NOT NULL
)`

const schemaOutbox = `CREATE TABLE IF NOT EXISTS alert_outbox (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	clave TEXT NOT NULL,
	tipo TEXT NOT NULL,
	canal TEXT NOT NULL,
	payload BLOB NOT NULL,
	creado_en TEXT NOT NULL,
	entregado_en TEXT,
	intentos INTEGER NOT NULL DEFAULT 0,
	ultimo_error TEXT NOT NULL DEFAULT '',
	UNIQUE (clave, canal)
)`

const schemaOutboxIndex = `CREATE INDEX IF NOT EXISTS idx_alert_outbox_pendientes
	ON alert_outbox (entregado_en, id)`

// Store envuelve la base SQLite local.
type Store struct {
	db *sql.DB
}

// Open abre o crea el archivo y aplica el esquema.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("sqlite: ruta vacía")
	}
	if err := ensureDir(path); err != nil {
		return nil, err
	}

	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: abrir %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: abrir %s: %w", path, err)
	}

	statements := []string{schemaScans, schemaFindings, schemaSources, schemaCache, schemaIndex, schemaTriage, schemaOutbox, schemaOutboxIndex, schemaWatchlist, schemaCVECache, schemaAgentIdentity}
	statements = append(statements, evidenceSchema...)
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			db.Close()
			return nil, fmt.Errorf("sqlite: aplicar esquema en %s: %w", path, err)
		}
	}
	if err := ensureVersionSkadColumn(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// SaveScan guarda el escaneo y sus relaciones en una transacción.
func (s *Store) SaveScan(ctx context.Context, scan store.Scan) (int64, error) {
	if scan.ScannedAt.IsZero() {
		return 0, errors.New("sqlite: scanned_at vacío")
	}
	if len(scan.Inventory) == 0 {
		return 0, errors.New("sqlite: inventario vacío")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("sqlite: iniciar escaneo: %w", err)
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx,
		`INSERT INTO scans (scanned_at, version_skad, inventory_json) VALUES (?, ?, ?)`,
		formatTime(scan.ScannedAt), scan.VersionSkad, []byte(scan.Inventory))
	if err != nil {
		return 0, fmt.Errorf("sqlite: guardar escaneo: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("sqlite: id del escaneo: %w", err)
	}

	for index, finding := range scan.Findings {
		if finding.Key == "" {
			return 0, errors.New("sqlite: hallazgo sin key")
		}
		exploited := 0
		if finding.Exploited {
			exploited = 1
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO scan_findings
				(scan_id, ordinal, key, kind, severity, priority, exploited, service, evidence)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, index, finding.Key, finding.Kind, finding.Severity, finding.Priority,
			exploited, finding.Service, finding.Evidence); err != nil {
			return 0, fmt.Errorf("sqlite: guardar hallazgo %s: %w", finding.Key, err)
		}
	}

	for index, source := range scan.Sources {
		if source.Name == "" {
			return 0, errors.New("sqlite: fuente sin nombre")
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO scan_sources (scan_id, ordinal, name, updated_at) VALUES (?, ?, ?, ?)`,
			id, index, source.Name, formatTime(source.UpdatedAt)); err != nil {
			return 0, fmt.Errorf("sqlite: guardar fuente %s: %w", source.Name, err)
		}
	}

	if err := saveEvidence(ctx, tx, id, scan.Observations, scan.Evaluations); err != nil {
		return 0, err
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("sqlite: confirmar escaneo: %w", err)
	}
	return id, nil
}

// LatestScan devuelve el escaneo más reciente.
func (s *Store) LatestScan(ctx context.Context) (*store.Scan, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, scanned_at, version_skad, inventory_json FROM scans ORDER BY id DESC LIMIT 1`)
	return scanFromRow(ctx, s.db, row)
}

// Scan devuelve un escaneo por id.
func (s *Store) Scan(ctx context.Context, id int64) (*store.Scan, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, scanned_at, version_skad, inventory_json FROM scans WHERE id = ?`, id)
	return scanFromRow(ctx, s.db, row)
}

func scanFromRow(ctx context.Context, db *sql.DB, row *sql.Row) (*store.Scan, error) {
	var (
		scan      store.Scan
		scannedAt string
		inventory []byte
	)
	if err := row.Scan(&scan.ID, &scannedAt, &scan.VersionSkad, &inventory); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, fmt.Errorf("sqlite: leer escaneo: %w", err)
	}

	parsed, err := parseTime(scannedAt)
	if err != nil {
		return nil, err
	}
	scan.ScannedAt = parsed
	scan.Inventory = append([]byte(nil), inventory...)

	if scan.Findings, err = loadFindings(ctx, db, scan.ID); err != nil {
		return nil, err
	}
	if scan.Sources, err = loadSources(ctx, db, scan.ID); err != nil {
		return nil, err
	}
	if scan.Observations, scan.Evaluations, err = loadEvidence(ctx, db, scan.ID); err != nil {
		return nil, err
	}
	return &scan, nil
}

func loadFindings(ctx context.Context, db *sql.DB, scanID int64) ([]store.Finding, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT key, kind, severity, priority, exploited, service, evidence
		 FROM scan_findings WHERE scan_id = ? ORDER BY ordinal`, scanID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer hallazgos: %w", err)
	}
	defer rows.Close()

	findings := []store.Finding{}
	for rows.Next() {
		var (
			finding   store.Finding
			exploited int
		)
		if err := rows.Scan(&finding.Key, &finding.Kind, &finding.Severity, &finding.Priority,
			&exploited, &finding.Service, &finding.Evidence); err != nil {
			return nil, fmt.Errorf("sqlite: escanear hallazgo: %w", err)
		}
		finding.Exploited = exploited != 0
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer hallazgos: %w", err)
	}
	return findings, nil
}

func loadSources(ctx context.Context, db *sql.DB, scanID int64) ([]store.Source, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT name, updated_at FROM scan_sources WHERE scan_id = ? ORDER BY ordinal`, scanID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer fuentes: %w", err)
	}
	defer rows.Close()

	sources := []store.Source{}
	for rows.Next() {
		var (
			source    store.Source
			updatedAt string
		)
		if err := rows.Scan(&source.Name, &updatedAt); err != nil {
			return nil, fmt.Errorf("sqlite: escanear fuente: %w", err)
		}
		parsed, err := parseTime(updatedAt)
		if err != nil {
			return nil, err
		}
		source.UpdatedAt = parsed
		sources = append(sources, source)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer fuentes: %w", err)
	}
	return sources, nil
}

// SaveCache inserta o reemplaza la caché de una fuente.
func (s *Store) SaveCache(ctx context.Context, entry store.Cache) error {
	if entry.Name == "" {
		return errors.New("sqlite: caché sin nombre")
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO source_cache (name, updated_at, payload) VALUES (?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET updated_at = excluded.updated_at, payload = excluded.payload`,
		entry.Name, formatTime(entry.UpdatedAt), entry.Payload); err != nil {
		return fmt.Errorf("sqlite: guardar caché %s: %w", entry.Name, err)
	}
	return nil
}

// Cache devuelve la caché de una fuente.
func (s *Store) Cache(ctx context.Context, name string) (*store.Cache, error) {
	var (
		entry     store.Cache
		updatedAt string
		payload   []byte
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT name, updated_at, payload FROM source_cache WHERE name = ?`, name).
		Scan(&entry.Name, &updatedAt, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer caché %s: %w", name, err)
	}

	parsed, err := parseTime(updatedAt)
	if err != nil {
		return nil, err
	}
	entry.UpdatedAt = parsed
	entry.Payload = append([]byte(nil), payload...)
	return &entry, nil
}

// Triage devuelve el estado guardado para una clave.
func (s *Store) Triage(ctx context.Context, key string) (store.TriageEntry, error) {
	var (
		entry     store.TriageEntry
		estado    string
		updatedAt string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT clave, estado, nota, actualizado_en FROM triage_states WHERE clave = ?`, key).
		Scan(&entry.Key, &estado, &entry.Note, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return store.TriageEntry{}, store.ErrNotFound
	}
	if err != nil {
		return store.TriageEntry{}, fmt.Errorf("sqlite: leer triage %s: %w", key, err)
	}
	entry.State = triage.State(estado)
	parsed, err := parseTime(updatedAt)
	if err != nil {
		return store.TriageEntry{}, err
	}
	entry.UpdatedAt = parsed
	return entry, nil
}

// TriageAll devuelve todos los estados guardados por clave.
func (s *Store) TriageAll(ctx context.Context) (map[string]store.TriageEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT clave, estado, nota, actualizado_en FROM triage_states`)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer triage: %w", err)
	}
	defer rows.Close()

	entries := make(map[string]store.TriageEntry)
	for rows.Next() {
		var (
			entry     store.TriageEntry
			estado    string
			updatedAt string
		)
		if err := rows.Scan(&entry.Key, &estado, &entry.Note, &updatedAt); err != nil {
			return nil, fmt.Errorf("sqlite: escanear triage: %w", err)
		}
		entry.State = triage.State(estado)
		parsed, err := parseTime(updatedAt)
		if err != nil {
			return nil, err
		}
		entry.UpdatedAt = parsed
		entries[entry.Key] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer triage: %w", err)
	}
	return entries, nil
}

// SetTriage valida y guarda el estado de una clave.
func (s *Store) SetTriage(ctx context.Context, entry store.TriageEntry) error {
	normalized, err := triage.Entry{
		Key:       entry.Key,
		State:     entry.State,
		Note:      entry.Note,
		UpdatedAt: entry.UpdatedAt,
	}.Normalize()
	if err != nil {
		return err
	}
	if entry.UpdatedAt.IsZero() {
		normalized.UpdatedAt = time.Now().UTC()
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO triage_states (clave, estado, nota, actualizado_en) VALUES (?, ?, ?, ?)
		 ON CONFLICT(clave) DO UPDATE SET estado = excluded.estado,
			nota = excluded.nota, actualizado_en = excluded.actualizado_en`,
		normalized.Key, string(normalized.State), normalized.Note,
		formatTime(normalized.UpdatedAt)); err != nil {
		return fmt.Errorf("sqlite: guardar triage %s: %w", normalized.Key, err)
	}
	return nil
}

// EnqueueEvent encola un evento por canal; repetir la clave no duplica.
func (s *Store) EnqueueEvent(ctx context.Context, event store.OutboxEvent) (int64, error) {
	if strings.TrimSpace(event.Key) == "" {
		return 0, errors.New("sqlite: evento sin clave")
	}
	if strings.TrimSpace(event.Kind) == "" {
		return 0, errors.New("sqlite: evento sin tipo")
	}
	if strings.TrimSpace(event.Channel) == "" {
		return 0, errors.New("sqlite: evento sin canal")
	}
	if len(event.Payload) == 0 {
		return 0, errors.New("sqlite: evento sin payload")
	}

	result, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_outbox (clave, tipo, canal, payload, creado_en)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(clave, canal) DO NOTHING`,
		event.Key, event.Kind, event.Channel, event.Payload, formatTime(event.CreatedAt))
	if err != nil {
		return 0, fmt.Errorf("sqlite: encolar evento %s: %w", event.Key, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlite: filas del evento %s: %w", event.Key, err)
	}
	if affected > 0 {
		return result.LastInsertId()
	}

	var id int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT id FROM alert_outbox WHERE clave = ? AND canal = ?`,
		event.Key, event.Channel).Scan(&id); err != nil {
		return 0, fmt.Errorf("sqlite: id del evento %s: %w", event.Key, err)
	}
	return id, nil
}

// PendingEvents devuelve los eventos sin entregar en orden de inserción.
func (s *Store) PendingEvents(ctx context.Context, limit int) ([]store.OutboxEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, clave, tipo, canal, payload, creado_en, entregado_en, intentos, ultimo_error
		 FROM alert_outbox WHERE entregado_en IS NULL ORDER BY id LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer pendientes: %w", err)
	}
	defer rows.Close()

	events := []store.OutboxEvent{}
	for rows.Next() {
		var (
			event       store.OutboxEvent
			createdAt   string
			deliveredAt *string
		)
		if err := rows.Scan(&event.ID, &event.Key, &event.Kind, &event.Channel,
			&event.Payload, &createdAt, &deliveredAt, &event.Attempts, &event.LastError); err != nil {
			return nil, fmt.Errorf("sqlite: escanear pendiente: %w", err)
		}
		parsed, err := parseTime(createdAt)
		if err != nil {
			return nil, err
		}
		event.CreatedAt = parsed
		if deliveredAt != nil {
			delivered, err := parseTime(*deliveredAt)
			if err != nil {
				return nil, err
			}
			event.DeliveredAt = &delivered
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer pendientes: %w", err)
	}
	return events, nil
}

// MarkEventDelivered marca un evento como entregado.
func (s *Store) MarkEventDelivered(ctx context.Context, id int64, at time.Time) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE alert_outbox SET entregado_en = ? WHERE id = ?`,
		formatTime(at), id); err != nil {
		return fmt.Errorf("sqlite: marcar evento %d entregado: %w", id, err)
	}
	return nil
}

// MarkEventFailed deja el evento pendiente y suma un intento fallido.
func (s *Store) MarkEventFailed(ctx context.Context, id int64, reason string, at time.Time) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE alert_outbox SET intentos = intentos + 1, ultimo_error = ?,
			entregado_en = NULL WHERE id = ?`, reason, id); err != nil {
		return fmt.Errorf("sqlite: marcar evento %d fallido: %w", id, err)
	}
	return nil
}

// Close cierra la base.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func ensureDir(path string) error {
	if path == ":memory:" {
		return nil
	}
	dir := filepath.Dir(path)
	if dir == "." || dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("sqlite: crear directorio %s: %w", dir, err)
	}
	return nil
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

func parseTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("sqlite: fecha inválida %q: %w", value, err)
	}
	return parsed, nil
}
