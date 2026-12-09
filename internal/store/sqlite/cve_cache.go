package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/cvesources"
)

// CVECache devuelve el registro cacheado de una CVE.
func (s *Store) CVECache(ctx context.Context, cveID string) (*cvesources.Record, error) {
	var fetchedAt string
	var raw []byte
	err := s.db.QueryRowContext(ctx,
		`SELECT fetched_at, record_json FROM cve_source_cache WHERE cve_id = ?`,
		cveID).Scan(&fetchedAt, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, cvesources.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer caché de %s: %w", cveID, err)
	}

	var record cvesources.Record
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("sqlite: decodificar caché de %s: %w", cveID, err)
	}
	if record.CVEID == "" {
		record.CVEID = cveID
	}
	if record.FetchedAt.IsZero() {
		if parsed, err := time.Parse(time.RFC3339Nano, fetchedAt); err == nil {
			record.FetchedAt = parsed.UTC()
		}
	}
	return &record, nil
}

// SaveCVECache guarda o reemplaza el registro de una CVE.
func (s *Store) SaveCVECache(ctx context.Context, record cvesources.Record) error {
	if record.CVEID == "" {
		return errors.New("sqlite: cve_id vacío")
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("sqlite: codificar caché de %s: %w", record.CVEID, err)
	}
	fetchedAt := record.FetchedAt
	if fetchedAt.IsZero() {
		fetchedAt = time.Now().UTC()
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO cve_source_cache (cve_id, fetched_at, record_json)
		 VALUES (?, ?, ?)
		 ON CONFLICT (cve_id) DO UPDATE SET
		     fetched_at = excluded.fetched_at,
		     record_json = excluded.record_json`,
		record.CVEID, fetchedAt.UTC().Format(time.RFC3339Nano), raw)
	if err != nil {
		return fmt.Errorf("sqlite: guardar caché de %s: %w", record.CVEID, err)
	}
	return nil
}
