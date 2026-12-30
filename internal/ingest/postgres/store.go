// Package postgres persiste escaneos y alimenta la watchlist en Postgres.
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/triage"
	"github.com/fabian/skad/internal/watchlist"
	watchlistpostgres "github.com/fabian/skad/internal/watchlist/postgres"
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
	if err := revisarIdentidad(ctx, tx, payload); err != nil {
		return ingest.Result{}, err
	}
	scanID, err := insertarEscaneo(ctx, tx, payload, resultado)
	if err != nil {
		return ingest.Result{}, err
	}
	if err := revisarEtiquetasManuales(ctx, tx, derivacion.Items); err != nil {
		return ingest.Result{}, err
	}
	if err := reemplazarHallazgos(ctx, tx, payload, scanID); err != nil {
		return ingest.Result{}, err
	}
	if payload.Triage != nil {
		if err := reemplazarTriage(ctx, tx, payload.Host, *payload.Triage); err != nil {
			return ingest.Result{}, err
		}
	}
	if _, err := tx.Exec(ctx, `
		UPDATE watchlist_items SET deleted_at = now()
		WHERE origin = 'scan' AND host = $1 AND deleted_at IS NULL`,
		payload.Host); err != nil {
		return ingest.Result{}, fmt.Errorf("ingest: reemplazar entradas del host: %w", err)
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

func revisarIdentidad(ctx context.Context, tx pgx.Tx, payload ingest.Payload) error {
	var ultimoAgente sql.NullString
	err := tx.QueryRow(ctx, `
		SELECT agent_id FROM scans
		WHERE host = $1
		ORDER BY scanned_at DESC, id DESC
		LIMIT 1`, payload.Host).Scan(&ultimoAgente)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("ingest: leer agent_id del host: %w", err)
	}
	if ultimoAgente.Valid && ultimoAgente.String != "" &&
		ultimoAgente.String != payload.AgentID {
		return fmt.Errorf("%w: %s ya está asociado al agente %s, recibido %s",
			ingest.ErrAgenteConflicto, payload.Host, ultimoAgente.String, payload.AgentID)
	}

	var otroHost string
	err = tx.QueryRow(ctx, `
		SELECT host FROM scans
		WHERE agent_id = $1 AND host <> $2
		LIMIT 1`, payload.AgentID, payload.Host).Scan(&otroHost)
	if err == nil {
		return fmt.Errorf("%w: el agente %s ya está asociado al host %s",
			ingest.ErrAgenteConflicto, payload.AgentID, otroHost)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("ingest: comprobar agent_id en otros hosts: %w", err)
	}
	return nil
}

func insertarEscaneo(ctx context.Context, tx pgx.Tx, payload ingest.Payload,
	resultado ingest.Result) (int64, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("ingest: serializar payload: %w", err)
	}

	var scanID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO scans (host, agent_id, scanned_at, contract_version,
		                   services, mapped, unmapped, payload,
		                   distro, os_name, os_version, os_build, os_architecture,
		                   package_backend, package_source)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
		        NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''),
		        NULLIF($13, ''), NULLIF($14, ''), NULLIF($15, ''))
		RETURNING id`,
		payload.Host, payload.AgentID, payload.ScannedAt, payload.ContractVersion,
		resultado.Services, resultado.Mapped, resultado.Unmapped, raw,
		payload.Distro, payload.OSName, payload.OSVersion, payload.OSBuild,
		payload.OSArchitecture, payload.PackageBackend, payload.PackageSource).Scan(&scanID)
	if err != nil {
		return 0, fmt.Errorf("ingest: insertar escaneo: %w", err)
	}

	for _, source := range payload.Sources {
		if _, err := tx.Exec(ctx, `
			INSERT INTO scan_sources (scan_id, name, updated_at)
			VALUES ($1, $2, $3)
			ON CONFLICT (scan_id, name)
			DO UPDATE SET updated_at = EXCLUDED.updated_at`,
			scanID, source.Name, source.UpdatedAt); err != nil {
			return 0, fmt.Errorf("ingest: insertar fuente %s: %w", source.Name, err)
		}
	}
	return scanID, nil
}

func reemplazarHallazgos(ctx context.Context, tx pgx.Tx, payload ingest.Payload,
	scanID int64) error {
	if _, err := tx.Exec(ctx, `DELETE FROM findings WHERE host = $1`, payload.Host); err != nil {
		return fmt.Errorf("ingest: limpiar hallazgos del host: %w", err)
	}
	if payload.ContractVersion < 3 {
		return nil
	}
	for _, finding := range payload.Findings {
		kind := strings.TrimSpace(finding.Kind)
		if kind == "" {
			kind = "cve"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO findings
				(host, scan_id, key, kind, cve_id, service, version,
				 fixed_version, severity, evidence, source, priority,
				 exposed, kev, kev_added, epss, epss_percentile)
			VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6, NULLIF($7, ''),
			        NULLIF($8, ''), $9, $10, NULLIF($11, ''), $12,
			        $13, $14, $15, $16, $17)`,
			payload.Host, scanID, finding.Key, kind, finding.CVEID, finding.Service,
			finding.Version, finding.FixedVersion, finding.Severity,
			finding.Evidence, finding.Source, finding.Priority,
			finding.Exposed, finding.KEV, finding.KEVDateAdded,
			valorFloatNulo(finding.EPSS), valorFloatNulo(finding.EPSSPercentile)); err != nil {
			return fmt.Errorf("ingest: insertar hallazgo %s: %w", finding.Key, err)
		}
	}
	return nil
}

func valorFloatNulo(valor *float64) any {
	if valor == nil {
		return nil
	}
	return *valor
}

type triageChange struct {
	Key       string
	FromState triage.State
	ToState   triage.State
	Note      string
	ChangedAt time.Time
}

func reemplazarTriage(ctx context.Context, tx pgx.Tx, host string, entries []triage.Entry) error {
	prev, err := leerTriageHostTx(ctx, tx, host)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM triage_states WHERE host = $1`, host); err != nil {
		return fmt.Errorf("ingest: limpiar triage del host: %w", err)
	}
	for _, entry := range entries {
		if _, err := tx.Exec(ctx, `
			INSERT INTO triage_states (host, key, state, note, updated_at)
			VALUES ($1, $2, $3, $4, $5)`,
			host, entry.Key, string(entry.State), entry.Note, entry.UpdatedAt); err != nil {
			return fmt.Errorf("ingest: guardar triage %s: %w", entry.Key, err)
		}
	}
	for _, cambio := range diffTriage(prev, entries) {
		if _, err := tx.Exec(ctx, `
			INSERT INTO triage_history (host, key, from_state, to_state, note, changed_at)
			VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6)`,
			host, cambio.Key, string(cambio.FromState), string(cambio.ToState),
			cambio.Note, cambio.ChangedAt); err != nil {
			return fmt.Errorf("ingest: registrar historial de triage %s: %w", cambio.Key, err)
		}
	}
	return nil
}

func leerTriageHostTx(ctx context.Context, tx pgx.Tx, host string) (map[string]triage.Entry, error) {
	rows, err := tx.Query(ctx, `
		SELECT key, state, note, updated_at
		FROM triage_states
		WHERE host = $1
		ORDER BY key`, host)
	if err != nil {
		return nil, fmt.Errorf("ingest: leer triage previo de %s: %w", host, err)
	}
	defer rows.Close()

	prev := make(map[string]triage.Entry)
	for rows.Next() {
		var entry triage.Entry
		var estado string
		if err := rows.Scan(&entry.Key, &estado, &entry.Note, &entry.UpdatedAt); err != nil {
			return nil, fmt.Errorf("ingest: leer triage previo: %w", err)
		}
		entry.State = triage.State(estado)
		prev[entry.Key] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: leer triage previo: %w", err)
	}
	return prev, nil
}

func diffTriage(prev map[string]triage.Entry, entries []triage.Entry) []triageChange {
	ordenadas := append([]triage.Entry(nil), entries...)
	sort.Slice(ordenadas, func(i, j int) bool { return ordenadas[i].Key < ordenadas[j].Key })

	cambios := make([]triageChange, 0)
	for _, entry := range ordenadas {
		anterior, existe := prev[entry.Key]
		if existe && anterior.State == entry.State && anterior.Note == entry.Note {
			continue
		}
		cambio := triageChange{
			Key:       entry.Key,
			ToState:   entry.State,
			Note:      entry.Note,
			ChangedAt: entry.UpdatedAt,
		}
		if existe {
			cambio.FromState = anterior.State
		}
		cambios = append(cambios, cambio)
	}
	return cambios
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
		WHERE origin = 'manual' AND deleted_at IS NULL
		  AND label = ANY($1::text[])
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
	err := s.db.QueryRow(ctx, `
		SELECT origin FROM watchlist_items
		WHERE id = $1::uuid AND deleted_at IS NULL`, id).Scan(&origin)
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

const columnasResumen = `
	s.host, s.scanned_at, s.received_at, s.contract_version,
	s.services, s.mapped, s.unmapped,
	COALESCE(s.distro, ''), COALESCE(s.os_name, ''), COALESCE(s.os_version, ''),
	COALESCE(s.os_build, ''), COALESCE(s.os_architecture, ''),
	COALESCE(s.package_backend, ''), COALESCE(s.package_source, ''),
	COALESCE(hs.last_seen, s.received_at)`

func escanearResumen(scanner interface{ Scan(...any) error }, resumen *ingest.ScanSummary) error {
	return scanner.Scan(&resumen.Host, &resumen.ScannedAt, &resumen.ReceivedAt,
		&resumen.ContractVersion, &resumen.Services, &resumen.Mapped,
		&resumen.Unmapped, &resumen.Distro, &resumen.OSName, &resumen.OSVersion,
		&resumen.OSBuild, &resumen.OSArchitecture, &resumen.PackageBackend,
		&resumen.PackageSource, &resumen.LastSeen)
}

// HallazgosHost devuelve los hallazgos vigentes del último escaneo del host.
func (s *Store) HallazgosHost(ctx context.Context, host string) ([]ingest.Finding, error) {
	rows, err := s.db.Query(ctx, `
	SELECT key, COALESCE(kind, 'cve'), COALESCE(cve_id, ''), service, COALESCE(version, ''),
	       COALESCE(fixed_version, ''), severity, evidence, COALESCE(source, ''),
	       COALESCE(priority, ''), exposed, kev, COALESCE(kev_added, ''),
	       epss, epss_percentile
	FROM findings
	WHERE host = $1
	ORDER BY key`, host)
	if err != nil {
		return nil, fmt.Errorf("ingest: hallazgos del host: %w", err)
	}
	defer rows.Close()

	hallazgos := make([]ingest.Finding, 0)
	for rows.Next() {
		var finding ingest.Finding
		var epss, percentile sql.NullFloat64
		if err := rows.Scan(&finding.Key, &finding.Kind, &finding.CVEID, &finding.Service,
			&finding.Version, &finding.FixedVersion, &finding.Severity,
			&finding.Evidence, &finding.Source, &finding.Priority, &finding.Exposed,
			&finding.KEV, &finding.KEVDateAdded, &epss, &percentile); err != nil {
			return nil, fmt.Errorf("ingest: leer hallazgo: %w", err)
		}
		if epss.Valid {
			valor := epss.Float64
			finding.EPSS = &valor
		}
		if percentile.Valid {
			valor := percentile.Float64
			finding.EPSSPercentile = &valor
		}
		hallazgos = append(hallazgos, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: hallazgos del host: %w", err)
	}
	return hallazgos, nil
}

// UltimosEscaneos devuelve el último escaneo aceptado de cada host.
func (s *Store) UltimosEscaneos(ctx context.Context) ([]ingest.ScanSummary, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+columnasResumen+`
		FROM (
			SELECT DISTINCT ON (host)
			       host, scanned_at, received_at, contract_version,
			       services, mapped, unmapped,
			       distro, os_name, os_version, os_build, os_architecture,
			       package_backend, package_source
			FROM scans
			ORDER BY host, scanned_at DESC, id DESC
		) s
		LEFT JOIN host_status hs ON hs.host = s.host
		ORDER BY s.scanned_at DESC, s.host`)
	if err != nil {
		return nil, fmt.Errorf("ingest: últimos escaneos: %w", err)
	}
	defer rows.Close()

	resumenes := make([]ingest.ScanSummary, 0)
	for rows.Next() {
		var resumen ingest.ScanSummary
		if err := escanearResumen(rows, &resumen); err != nil {
			return nil, fmt.Errorf("ingest: leer escaneo: %w", err)
		}
		resumenes = append(resumenes, resumen)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: últimos escaneos: %w", err)
	}
	return resumenes, nil
}

// DetalleMaquina devuelve el último escaneo de un host con sus servicios.
func (s *Store) DetalleMaquina(ctx context.Context, host string) (ingest.ScanDetail, error) {
	var resumen ingest.ScanSummary
	var crudo []byte
	row := s.db.QueryRow(ctx, `
		SELECT `+columnasResumen+`, s.payload
		FROM scans s
		LEFT JOIN host_status hs ON hs.host = s.host
		WHERE s.host = $1
		ORDER BY s.scanned_at DESC, s.id DESC
		LIMIT 1`, host)
	err := row.Scan(
		&resumen.Host, &resumen.ScannedAt, &resumen.ReceivedAt,
		&resumen.ContractVersion, &resumen.Services, &resumen.Mapped,
		&resumen.Unmapped, &resumen.Distro, &resumen.OSName, &resumen.OSVersion,
		&resumen.OSBuild, &resumen.OSArchitecture, &resumen.PackageBackend,
		&resumen.PackageSource, &resumen.LastSeen, &crudo)
	if errors.Is(err, pgx.ErrNoRows) {
		return ingest.ScanDetail{}, fmt.Errorf("%w: %s", ingest.ErrHostNoEncontrado, host)
	}
	if err != nil {
		return ingest.ScanDetail{}, fmt.Errorf("ingest: detalle del host: %w", err)
	}

	var payload ingest.Payload
	if err := json.Unmarshal(crudo, &payload); err != nil {
		return ingest.ScanDetail{}, fmt.Errorf("ingest: decodificar servicios de %s: %w", host, err)
	}
	servicios := payload.Services
	if servicios == nil {
		servicios = []ingest.Service{}
	}
	return ingest.ScanDetail{ScanSummary: resumen, Services: servicios}, nil
}

// TouchHostSeen registra el último contacto autenticado de un host.
func (s *Store) TouchHostSeen(ctx context.Context, host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return fmt.Errorf("ingest: host vacío para last_seen")
	}
	if _, err := s.db.Exec(ctx, `
		INSERT INTO host_status (host, last_seen)
		VALUES ($1, now())
		ON CONFLICT (host) DO UPDATE SET last_seen = now()`, host); err != nil {
		return fmt.Errorf("ingest: actualizar last_seen de %s: %w", host, err)
	}
	return nil
}

// ActividadReciente combina los últimos escaneos y cambios de triage del servidor.
func (s *Store) ActividadReciente(ctx context.Context, limite int) ([]ingest.Actividad, error) {
	if limite <= 0 {
		return []ingest.Actividad{}, nil
	}

	scans, err := s.scansRecientes(ctx, limite)
	if err != nil {
		return nil, err
	}
	triaje, err := s.triajeReciente(ctx, limite)
	if err != nil {
		return nil, err
	}

	actividad := append(scans, triaje...)
	sort.SliceStable(actividad, func(i, j int) bool {
		if !actividad[i].Fecha.Equal(actividad[j].Fecha) {
			return actividad[i].Fecha.After(actividad[j].Fecha)
		}
		if actividad[i].Tipo != actividad[j].Tipo {
			return actividad[i].Tipo > actividad[j].Tipo
		}
		if actividad[i].Host != actividad[j].Host {
			return actividad[i].Host < actividad[j].Host
		}
		return actividad[i].Clave < actividad[j].Clave
	})
	if len(actividad) > limite {
		actividad = actividad[:limite]
	}
	return actividad, nil
}

func (s *Store) scansRecientes(ctx context.Context, limite int) ([]ingest.Actividad, error) {
	rows, err := s.db.Query(ctx, `
		SELECT host, received_at, services, mapped
		FROM scans
		ORDER BY received_at DESC, id DESC
		LIMIT $1`, limite)
	if err != nil {
		return nil, fmt.Errorf("ingest: scans recientes: %w", err)
	}
	defer rows.Close()

	actividad := make([]ingest.Actividad, 0, limite)
	for rows.Next() {
		var item ingest.Actividad
		item.Tipo = ingest.ActividadScan
		if err := rows.Scan(&item.Host, &item.Fecha, &item.Servicios, &item.Mapeados); err != nil {
			return nil, fmt.Errorf("ingest: leer scan reciente: %w", err)
		}
		actividad = append(actividad, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: scans recientes: %w", err)
	}
	return actividad, nil
}

func (s *Store) triajeReciente(ctx context.Context, limite int) ([]ingest.Actividad, error) {
	rows, err := s.db.Query(ctx, `
		SELECT host, received_at, key, from_state, to_state, note
		FROM triage_history
		ORDER BY received_at DESC, id DESC
		LIMIT $1`, limite)
	if err != nil {
		return nil, fmt.Errorf("ingest: triage reciente: %w", err)
	}
	defer rows.Close()

	actividad := make([]ingest.Actividad, 0, limite)
	for rows.Next() {
		var item ingest.Actividad
		var desde sql.NullString
		item.Tipo = ingest.ActividadTriaje
		if err := rows.Scan(&item.Host, &item.Fecha, &item.Clave, &desde,
			&item.EstadoNuevo, &item.Nota); err != nil {
			return nil, fmt.Errorf("ingest: leer triage reciente: %w", err)
		}
		if desde.Valid {
			item.EstadoAnterior = desde.String
		}
		actividad = append(actividad, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: triage reciente: %w", err)
	}
	return actividad, nil
}

// TriageHost devuelve el snapshot de triage reflejado para un host.
func (s *Store) TriageHost(ctx context.Context, host string) (map[string]triage.Entry, error) {
	rows, err := s.db.Query(ctx, `
		SELECT key, state, note, updated_at
		FROM triage_states
		WHERE host = $1
		ORDER BY key`, host)
	if err != nil {
		return nil, fmt.Errorf("ingest: triage del host: %w", err)
	}
	defer rows.Close()

	entries := make(map[string]triage.Entry)
	for rows.Next() {
		var entry triage.Entry
		var estado string
		if err := rows.Scan(&entry.Key, &estado, &entry.Note, &entry.UpdatedAt); err != nil {
			return nil, fmt.Errorf("ingest: leer triage: %w", err)
		}
		entry.State = triage.State(estado)
		entries[entry.Key] = entry
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("ingest: triage del host: %w", err)
	}
	return entries, nil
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
