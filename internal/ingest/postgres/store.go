// Package postgres persiste escaneos y alimenta la watchlist en Postgres.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fabian/api-noticias-y-cves/internal/ingest"
	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
	watchlistpostgres "github.com/fabian/api-noticias-y-cves/internal/watchlist/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Store combina la watchlist del panel con la persistencia de escaneos.
type Store struct {
	*watchlistpostgres.Store
	db DB
}

func New(db DB) *Store {
	return &Store{Store: watchlistpostgres.New(db), db: db}
}

// IngestScan reemplaza en una transacción las entradas scan del host.
func (s *Store) IngestScan(ctx context.Context, payload ingest.Payload) (ingest.Result, error) {
	derivacion := ingest.Derive(payload)
	resultado := ingest.Result{
		Host:      payload.Host,
		ScannedAt: payload.ScannedAt,
		Services:  derivacion.Services,
		Mapped:    derivacion.Mapped,
		Unmapped:  derivacion.Unmapped,
		Replaced:  len(derivacion.Items),
		Warnings:  derivacion.Warnings,
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ingest.Result{}, fmt.Errorf("ingest: abrir transacción: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`,
		"scan:"+payload.Host); err != nil {
		return ingest.Result{}, fmt.Errorf("ingest: advisory lock: %w", err)
	}
	if err := revisarEscaneoPrevio(ctx, tx, payload); err != nil {
		return ingest.Result{}, err
	}
	if err := insertarEscaneo(ctx, tx, payload, resultado); err != nil {
		return ingest.Result{}, err
	}
	if err := revisarEtiquetasManuales(ctx, tx, derivacion.Items); err != nil {
		return ingest.Result{}, err
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM watchlist_items WHERE origin = 'scan' AND host = $1`,
		payload.Host); err != nil {
		return ingest.Result{}, fmt.Errorf("ingest: borrar entradas del host: %w", err)
	}
	if err := insertarItems(ctx, tx, derivacion.Items); err != nil {
		return ingest.Result{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return ingest.Result{}, fmt.Errorf("ingest: commit: %w", err)
	}
	return resultado, nil
}

func revisarEscaneoPrevio(ctx context.Context, tx pgx.Tx, payload ingest.Payload) error {
	var ultimo sql.NullTime
	if err := tx.QueryRow(ctx,
		`SELECT max(scanned_at) FROM scans WHERE host = $1`, payload.Host).
		Scan(&ultimo); err != nil {
		return fmt.Errorf("ingest: leer último escaneo: %w", err)
	}
	if ultimo.Valid && payload.ScannedAt.Before(ultimo.Time) {
		return fmt.Errorf("%w: %s tiene %s, recibido %s", ingest.ErrStale,
			payload.Host, ultimo.Time.UTC().Format("2006-01-02T15:04:05Z"),
			payload.ScannedAt.Format("2006-01-02T15:04:05Z"))
	}
	return nil
}

func insertarEscaneo(ctx context.Context, tx pgx.Tx, payload ingest.Payload,
	resultado ingest.Result) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("ingest: serializar payload: %w", err)
	}

	var scanID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO scans (host, scanned_at, contract_version, services,
		                   mapped, unmapped, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id`,
		payload.Host, payload.ScannedAt, payload.ContractVersion,
		resultado.Services, resultado.Mapped, resultado.Unmapped, raw).Scan(&scanID)
	if err != nil {
		return fmt.Errorf("ingest: insertar escaneo: %w", err)
	}

	for _, source := range payload.Sources {
		if _, err := tx.Exec(ctx, `
			INSERT INTO scan_sources (scan_id, name, updated_at)
			VALUES ($1, $2, $3)
			ON CONFLICT (scan_id, name)
			DO UPDATE SET updated_at = EXCLUDED.updated_at`,
			scanID, source.Name, source.UpdatedAt); err != nil {
			return fmt.Errorf("ingest: insertar fuente %s: %w", source.Name, err)
		}
	}
	return nil
}

func revisarEtiquetasManuales(ctx context.Context, tx pgx.Tx, items []ingest.Item) error {
	if len(items) == 0 {
		return nil
	}
	labels := make([]string, len(items))
	for i, item := range items {
		labels[i] = item.Label
	}

	var conflicto string
	err := tx.QueryRow(ctx, `
		SELECT label FROM watchlist_items
		WHERE origin = 'manual' AND label = ANY($1::text[])
		ORDER BY label LIMIT 1`, labels).Scan(&conflicto)
	if err == nil {
		return fmt.Errorf("%w: %s", ingest.ErrEtiquetaConflicto, conflicto)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("ingest: comprobar etiquetas manuales: %w", err)
	}
	return nil
}

func insertarItems(ctx context.Context, tx pgx.Tx, items []ingest.Item) error {
	for _, item := range items {
		_, err := tx.Exec(ctx, `
			INSERT INTO watchlist_items
				(label, vendor, product, match_mode, origin, host)
			VALUES ($1, $2, $3, $4, 'scan', $5)`,
			item.Label, item.Vendor, item.Product, item.Mode, item.Host)
		if err != nil {
			if esUnicidad(err) {
				return fmt.Errorf("%w: %s", ingest.ErrEtiquetaConflicto, item.Label)
			}
			return fmt.Errorf("ingest: insertar entrada %s: %w", item.Label, err)
		}
	}
	return nil
}

func esUnicidad(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Delete rechaza la baja manual de entradas generadas por un escaneo.
func (s *Store) Delete(ctx context.Context, id string) error {
	var origin string
	err := s.db.QueryRow(ctx,
		`SELECT origin FROM watchlist_items WHERE id = $1::uuid`, id).Scan(&origin)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %s", watchlist.ErrNoEncontrado, id)
	}
	if err != nil {
		return fmt.Errorf("ingest: leer origen del ítem: %w", err)
	}
	if origin == "scan" {
		return fmt.Errorf("%w: %s", ingest.ErrScanItemReadOnly, id)
	}
	return s.Store.Delete(ctx, id)
}

// UltimosEscaneos devuelve el último escaneo aceptado de cada host.
func (s *Store) UltimosEscaneos(ctx context.Context) ([]ingest.ScanSummary, error) {
	rows, err := s.db.Query(ctx, `
		SELECT host, scanned_at, received_at, contract_version,
		       services, mapped, unmapped
		FROM (
			SELECT DISTINCT ON (host)
			       host, scanned_at, received_at, contract_version,
			       services, mapped, unmapped
			FROM scans
			ORDER BY host, scanned_at DESC, id DESC
		) ultimos
		ORDER BY scanned_at DESC, host`)
	if err != nil {
		return nil, fmt.Errorf("ingest: últimos escaneos: %w", err)
	}
	defer rows.Close()

	resumenes := make([]ingest.ScanSummary, 0)
	for rows.Next() {
		var resumen ingest.ScanSummary
		if err := rows.Scan(&resumen.Host, &resumen.ScannedAt, &resumen.ReceivedAt,
			&resumen.ContractVersion, &resumen.Services, &resumen.Mapped,
			&resumen.Unmapped); err != nil {
			return nil, fmt.Errorf("ingest: leer escaneo: %w", err)
		}
		resumenes = append(resumenes, resumen)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: últimos escaneos: %w", err)
	}
	return resumenes, nil
}

// FuentesHost devuelve las fuentes del último escaneo del host.
func (s *Store) FuentesHost(ctx context.Context, host string) ([]ingest.Source, error) {
	rows, err := s.db.Query(ctx, `
		SELECT fs.name, fs.updated_at
		FROM scan_sources fs
		JOIN (
			SELECT id FROM scans
			WHERE host = $1
			ORDER BY scanned_at DESC, id DESC
			LIMIT 1
		) ultimo ON ultimo.id = fs.scan_id
		ORDER BY fs.name`, host)
	if err != nil {
		return nil, fmt.Errorf("ingest: fuentes del host: %w", err)
	}
	defer rows.Close()

	fuentes := make([]ingest.Source, 0)
	for rows.Next() {
		var fuente ingest.Source
		if err := rows.Scan(&fuente.Name, &fuente.UpdatedAt); err != nil {
			return nil, fmt.Errorf("ingest: leer fuente: %w", err)
		}
		fuentes = append(fuentes, fuente)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: fuentes del host: %w", err)
	}
	return fuentes, nil
}
