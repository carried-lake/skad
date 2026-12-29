package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/fabian/skad/internal/audit"
)

const schemaAuditObservations = `CREATE TABLE IF NOT EXISTS audit_observations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	secuencia INTEGER NOT NULL UNIQUE,
	host TEXT NOT NULL,
	capturada_en TEXT NOT NULL,
	chequeo_id TEXT NOT NULL,
	metodo TEXT NOT NULL,
	salida TEXT NOT NULL,
	codigo_salida INTEGER NOT NULL DEFAULT 0,
	version_skad TEXT NOT NULL,
	politica_redaccion TEXT NOT NULL,
	hash_anterior TEXT NOT NULL DEFAULT '',
	hash TEXT NOT NULL
)`

const schemaAuditEvaluations = `CREATE TABLE IF NOT EXISTS audit_evaluations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	secuencia INTEGER NOT NULL UNIQUE,
	clave TEXT NOT NULL,
	host TEXT NOT NULL,
	evaluada_en TEXT NOT NULL,
	control_id TEXT NOT NULL,
	regla_id TEXT NOT NULL,
	regla_version INTEGER NOT NULL,
	catalogo_version TEXT NOT NULL,
	estado TEXT NOT NULL,
	cobertura TEXT NOT NULL,
	evidencia_hashes_json TEXT NOT NULL,
	datos_faltantes_json TEXT NOT NULL,
	titulo TEXT NOT NULL,
	sujeto TEXT NOT NULL,
	hash_anterior TEXT NOT NULL DEFAULT '',
	hash TEXT NOT NULL,
	UNIQUE (scan_id, clave)
)`

var evidenceSchema = []string{
	schemaAuditObservations,
	schemaAuditEvaluations,
	`CREATE INDEX IF NOT EXISTS idx_audit_observations_scan ON audit_observations(scan_id)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_observations_fecha ON audit_observations(capturada_en)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_evaluations_scan ON audit_evaluations(scan_id)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_evaluations_fecha ON audit_evaluations(evaluada_en)`,
	`CREATE TRIGGER IF NOT EXISTS audit_observations_no_update
	 BEFORE UPDATE ON audit_observations
	 BEGIN SELECT RAISE(ABORT, 'audit_observations es append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS audit_observations_no_delete
	 BEFORE DELETE ON audit_observations
	 BEGIN SELECT RAISE(ABORT, 'audit_observations es append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS audit_evaluations_no_update
	 BEFORE UPDATE ON audit_evaluations
	 BEGIN SELECT RAISE(ABORT, 'audit_evaluations es append-only'); END`,
	`CREATE TRIGGER IF NOT EXISTS audit_evaluations_no_delete
	 BEFORE DELETE ON audit_evaluations
	 BEGIN SELECT RAISE(ABORT, 'audit_evaluations es append-only'); END`,
}

func ensureVersionSkadColumn(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(scans)`)
	if err != nil {
		return fmt.Errorf("sqlite: inspeccionar scans: %w", err)
	}
	defer rows.Close()
	hasColumn := false
	for rows.Next() {
		var (
			cid        int
			name       string
			ctype      string
			notNull    int
			defaultV   sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &defaultV, &primaryKey); err != nil {
			return fmt.Errorf("sqlite: leer columnas de scans: %w", err)
		}
		if name == "version_skad" {
			hasColumn = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlite: recorrer columnas de scans: %w", err)
	}
	if hasColumn {
		return nil
	}
	if _, err := db.ExecContext(ctx,
		`ALTER TABLE scans ADD COLUMN version_skad TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("sqlite: agregar scans.version_skad: %w", err)
	}
	return nil
}

func lastChainHead(ctx context.Context, tx *sql.Tx) (int64, string, error) {
	var (
		secuencia int64
		hash      string
	)
	err := tx.QueryRowContext(ctx, `SELECT secuencia, hash FROM (
		SELECT secuencia, hash FROM audit_observations
		UNION ALL
		SELECT secuencia, hash FROM audit_evaluations
	) ORDER BY secuencia DESC LIMIT 1`).Scan(&secuencia, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("sqlite: leer cabeza de cadena: %w", err)
	}
	return secuencia, hash, nil
}

func saveEvidence(ctx context.Context, tx *sql.Tx, scanID int64, observations []audit.Observacion, evaluations []audit.Evaluacion) error {
	secuencia, hashAnterior, err := lastChainHead(ctx, tx)
	if err != nil {
		return err
	}
	for _, obs := range observations {
		if err := audit.ValidarObservacion(obs); err != nil {
			return err
		}
		obs.EscaneoID = scanID
		obs.Secuencia = secuencia + 1
		enc := audit.EncadenarObservacion(hashAnterior, obs)
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_observations
				(scan_id, secuencia, host, capturada_en, chequeo_id, metodo, salida,
				 codigo_salida, version_skad, politica_redaccion, hash_anterior, hash)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scanID, obs.Secuencia, enc.Host, formatTime(enc.CapturadaEn), enc.ChequeoID,
			enc.Metodo, enc.Salida, enc.CodigoSalida, enc.VersionSkad, enc.PoliticaRedaccion,
			enc.HashAnterior, enc.Hash); err != nil {
			return fmt.Errorf("sqlite: guardar observación %s: %w", enc.ChequeoID, err)
		}
		secuencia = obs.Secuencia
		hashAnterior = enc.Hash
	}
	for _, ev := range evaluations {
		if err := audit.ValidarEvaluacion(ev); err != nil {
			return err
		}
		ev.ID = 0
		audit.CompletarEvaluacion(&ev, scanID)
		ev.Secuencia = secuencia + 1
		enc := audit.EncadenarEvaluacion(hashAnterior, ev)
		hashes, err := json.Marshal(enc.EvidenciaHashes)
		if err != nil {
			return fmt.Errorf("sqlite: serializar evidencia de evaluación: %w", err)
		}
		faltantes, err := json.Marshal(enc.DatosFaltantes)
		if err != nil {
			return fmt.Errorf("sqlite: serializar datos faltantes: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_evaluations
				(scan_id, secuencia, clave, host, evaluada_en, control_id, regla_id,
				 regla_version, catalogo_version, estado, cobertura, evidencia_hashes_json,
				 datos_faltantes_json, titulo, sujeto, hash_anterior, hash)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scanID, enc.Secuencia, enc.Clave, enc.Host, formatTime(enc.EvaluadaEn),
			enc.ControlID, enc.ReglaID, enc.ReglaVersion, enc.CatalogoVersion,
			string(enc.Estado), string(enc.Cobertura), string(hashes), string(faltantes),
			enc.Titulo, enc.Sujeto, enc.HashAnterior, enc.Hash); err != nil {
			return fmt.Errorf("sqlite: guardar evaluación %s: %w", enc.Clave, err)
		}
		secuencia = enc.Secuencia
		hashAnterior = enc.Hash
	}
	return nil
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func loadObservationsFrom(ctx context.Context, q queryer, where string, args ...any) ([]audit.Observacion, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, scan_id, secuencia, host, capturada_en,
		chequeo_id, metodo, salida, codigo_salida, version_skad, politica_redaccion,
		hash_anterior, hash FROM audit_observations `+where+` ORDER BY secuencia`, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer observaciones: %w", err)
	}
	defer rows.Close()
	out := []audit.Observacion{}
	for rows.Next() {
		var (
			obs       audit.Observacion
			capturada string
		)
		if err := rows.Scan(&obs.ID, &obs.EscaneoID, &obs.Secuencia, &obs.Host, &capturada,
			&obs.ChequeoID, &obs.Metodo, &obs.Salida, &obs.CodigoSalida, &obs.VersionSkad,
			&obs.PoliticaRedaccion, &obs.HashAnterior, &obs.Hash); err != nil {
			return nil, fmt.Errorf("sqlite: escanear observación: %w", err)
		}
		parsed, err := parseTime(capturada)
		if err != nil {
			return nil, err
		}
		obs.CapturadaEn = parsed
		out = append(out, obs)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer observaciones: %w", err)
	}
	return out, nil
}

func loadEvaluationsFrom(ctx context.Context, q queryer, where string, args ...any) ([]audit.Evaluacion, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, scan_id, secuencia, clave, host, evaluada_en,
		control_id, regla_id, regla_version, catalogo_version, estado, cobertura,
		evidencia_hashes_json, datos_faltantes_json, titulo, sujeto, hash_anterior, hash
		FROM audit_evaluations `+where+` ORDER BY secuencia`, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: leer evaluaciones: %w", err)
	}
	defer rows.Close()
	out := []audit.Evaluacion{}
	for rows.Next() {
		var (
			ev        audit.Evaluacion
			evaluada  string
			estado    string
			cobertura string
			hashes    string
			faltantes string
		)
		if err := rows.Scan(&ev.ID, &ev.EscaneoID, &ev.Secuencia, &ev.Clave, &ev.Host,
			&evaluada, &ev.ControlID, &ev.ReglaID, &ev.ReglaVersion, &ev.CatalogoVersion,
			&estado, &cobertura, &hashes, &faltantes, &ev.Titulo, &ev.Sujeto,
			&ev.HashAnterior, &ev.Hash); err != nil {
			return nil, fmt.Errorf("sqlite: escanear evaluación: %w", err)
		}
		parsed, err := parseTime(evaluada)
		if err != nil {
			return nil, err
		}
		ev.EvaluadaEn = parsed
		ev.Estado = audit.Estado(estado)
		ev.Cobertura = audit.Cobertura(cobertura)
		if err := json.Unmarshal([]byte(hashes), &ev.EvidenciaHashes); err != nil {
			return nil, fmt.Errorf("sqlite: leer hashes de evaluación: %w", err)
		}
		if ev.EvidenciaHashes == nil {
			ev.EvidenciaHashes = []string{}
		}
		if err := json.Unmarshal([]byte(faltantes), &ev.DatosFaltantes); err != nil {
			return nil, fmt.Errorf("sqlite: leer datos faltantes: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: recorrer evaluaciones: %w", err)
	}
	return out, nil
}

func loadEvidence(ctx context.Context, db *sql.DB, scanID int64) ([]audit.Observacion, []audit.Evaluacion, error) {
	observations, err := loadObservationsFrom(ctx, db, `WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, nil, err
	}
	evaluations, err := loadEvaluationsFrom(ctx, db, `WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, nil, err
	}
	return observations, evaluations, nil
}

// EvidenciasPorFecha devuelve observaciones y evaluaciones en un rango inclusivo.
func (s *Store) EvidenciasPorFecha(ctx context.Context, desde, hasta time.Time) ([]audit.Observacion, []audit.Evaluacion, error) {
	obsWhere := "WHERE 1=1"
	obsArgs := []any{}
	if !desde.IsZero() {
		obsWhere += " AND capturada_en >= ?"
		obsArgs = append(obsArgs, formatTime(desde))
	}
	if !hasta.IsZero() {
		obsWhere += " AND capturada_en <= ?"
		obsArgs = append(obsArgs, formatTime(hasta))
	}
	observations, err := loadObservationsFrom(ctx, s.db, obsWhere, obsArgs...)
	if err != nil {
		return nil, nil, err
	}
	evalWhere := "WHERE 1=1"
	evalArgs := []any{}
	if !desde.IsZero() {
		evalWhere += " AND evaluada_en >= ?"
		evalArgs = append(evalArgs, formatTime(desde))
	}
	if !hasta.IsZero() {
		evalWhere += " AND evaluada_en <= ?"
		evalArgs = append(evalArgs, formatTime(hasta))
	}
	evaluations, err := loadEvaluationsFrom(ctx, s.db, evalWhere, evalArgs...)
	if err != nil {
		return nil, nil, err
	}
	return observations, evaluations, nil
}

// VerificarCadena recalcula la cadena de integridad sin modificar registros.
func (s *Store) VerificarCadena(ctx context.Context) (*audit.Rotura, error) {
	observations, err := loadObservationsFrom(ctx, s.db, "")
	if err != nil {
		return nil, err
	}
	evaluations, err := loadEvaluationsFrom(ctx, s.db, "")
	if err != nil {
		return nil, err
	}
	registros := make([]audit.Registro, 0, len(observations)+len(evaluations))
	for i := range observations {
		obs := observations[i]
		registros = append(registros, audit.Registro{
			Tipo: "observacion", ID: obs.ID, HashAnterior: obs.HashAnterior,
			Hash: obs.Hash, Observacion: &obs,
		})
	}
	for i := range evaluations {
		ev := evaluations[i]
		registros = append(registros, audit.Registro{
			Tipo: "evaluacion", ID: ev.ID, HashAnterior: ev.HashAnterior,
			Hash: ev.Hash, Evaluacion: &ev,
		})
	}
	sort.SliceStable(registros, func(i, j int) bool {
		return secuenciaRegistro(registros[i]) < secuenciaRegistro(registros[j])
	})
	return audit.VerificarCadena(registros), nil
}

func secuenciaRegistro(registro audit.Registro) int64 {
	if registro.Observacion != nil {
		return registro.Observacion.Secuencia
	}
	if registro.Evaluacion != nil {
		return registro.Evaluacion.Secuencia
	}
	return 0
}
