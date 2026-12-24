package handlers

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/fabian/skad/internal/models"
	"github.com/fabian/skad/internal/voz"
)

type metadatosCVE struct {
	CVEID     string
	Severidad string
	Producto  string
}

type hallazgoCVE struct {
	CVEID        string
	Host         string
	Exposed      bool
	KEV          bool
	KEVAdded     string
	EPSS         *float64
	FixedVersion string
	ScannedAt    time.Time
}

func fechaDia(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02")
}

func esNoticiaHN(fuente string) bool {
	value := strings.ToLower(strings.TrimSpace(fuente))
	return value == "" || strings.Contains(value, "hacker news")
}

func fechaNoticia(noticia models.Noticia) string {
	if noticia.FechaPublicacion != nil && !noticia.FechaPublicacion.IsZero() {
		return fechaDia(*noticia.FechaPublicacion)
	}
	return fechaDia(noticia.CreadoEn)
}

func esVigente(h hallazgoCVE, now time.Time, staleAfter time.Duration) bool {
	if h.ScannedAt.IsZero() {
		return false
	}
	return now.Sub(h.ScannedAt) <= staleAfter
}

func masReciente(actual, candidato hallazgoCVE) hallazgoCVE {
	if actual.Host == "" || candidato.ScannedAt.After(actual.ScannedAt) ||
		(candidato.ScannedAt.Equal(actual.ScannedAt) && candidato.Host < actual.Host) {
		return candidato
	}
	return actual
}

func clasificarHallazgos(hallazgos []hallazgoCVE, now time.Time, staleAfter time.Duration,
	positiva func(hallazgoCVE) bool) (voz.EstadoFuente, hallazgoCVE, bool, bool) {
	var (
		frescoPositivo   hallazgoCVE
		viejoPositivo    hallazgoCVE
		frescoCualquiera hallazgoCVE
		viejoCualquiera  hallazgoCVE
	)
	for _, h := range hallazgos {
		vigente := esVigente(h, now, staleAfter)
		if vigente {
			frescoCualquiera = masReciente(frescoCualquiera, h)
			if positiva(h) {
				frescoPositivo = masReciente(frescoPositivo, h)
			}
			continue
		}
		viejoCualquiera = masReciente(viejoCualquiera, h)
		if positiva(h) {
			viejoPositivo = masReciente(viejoPositivo, h)
		}
	}
	if frescoPositivo.Host != "" {
		return voz.Vigente, frescoPositivo, true, true
	}
	if viejoPositivo.Host != "" {
		return voz.Respaldo, viejoPositivo, true, true
	}
	if frescoCualquiera.Host != "" {
		return voz.Vigente, frescoCualquiera, false, true
	}
	if viejoCualquiera.Host != "" {
		return voz.Respaldo, viejoCualquiera, false, true
	}
	return voz.Caida, hallazgoCVE{}, false, false
}

func construirEvidencia(meta metadatosCVE, hallazgos []hallazgoCVE,
	noticia models.Noticia, now time.Time, staleAfter time.Duration) voz.Evidencia {
	if staleAfter <= 0 {
		staleAfter = 24 * time.Hour
	}
	ev := voz.Evidencia{
		CVEID:               meta.CVEID,
		Severidad:           meta.Severidad,
		Producto:            meta.Producto,
		Claves:              clavesServidor,
		ExpuestoFuente:      voz.Caida,
		ActualizacionFuente: voz.Caida,
		KEVFuente:           voz.Caida,
		EPSSFuente:          voz.Caida,
		CSIRTFuente:         voz.Caida,
		NVDFuente:           voz.Caida,
	}

	est, elegido, positiva, hay := clasificarHallazgos(hallazgos, now, staleAfter,
		func(h hallazgoCVE) bool { return h.Exposed })
	if hay {
		ev.ExpuestoFuente = est
		ev.ExpuestoFecha = fechaDia(elegido.ScannedAt)
		if positiva {
			ev.Escucha = "red"
		} else {
			ev.Escucha = "loopback"
		}
	}

	est, elegido, positiva, hay = clasificarHallazgos(hallazgos, now, staleAfter,
		func(h hallazgoCVE) bool { return strings.TrimSpace(h.FixedVersion) != "" })
	if hay {
		ev.ActualizacionFuente = est
		ev.ActualizacionFecha = fechaDia(elegido.ScannedAt)
		if positiva {
			ev.Afecta = true
			ev.FixedVersion = elegido.FixedVersion
		}
	}

	est, elegido, positiva, hay = clasificarHallazgos(hallazgos, now, staleAfter,
		func(h hallazgoCVE) bool { return h.KEV })
	if hay {
		ev.KEVFuente = est
		ev.KEVFecha = fechaDia(elegido.ScannedAt)
		if positiva {
			ev.KEV = true
			ev.KEVFechaAlta = elegido.KEVAdded
		}
	}

	est, elegido, positiva, hay = clasificarHallazgos(hallazgos, now, staleAfter,
		func(h hallazgoCVE) bool { return h.EPSS != nil })
	if hay {
		ev.EPSSFuente = est
		if positiva {
			ev.EPSSFecha = fechaDia(elegido.ScannedAt)
			ev.EPSS = elegido.EPSS
		}
	}

	if esNoticiaHN(noticia.Fuente) {
		ev.HNFuente = voz.Vigente
		ev.HNMenciones = 1
		ev.HNFecha = fechaNoticia(noticia)
	}

	return ev
}

func (h *NoticiasHandler) ahora() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *NoticiasHandler) staleAfter() time.Duration {
	if h.HostStaleAfter <= 0 {
		return 24 * time.Hour
	}
	return h.HostStaleAfter
}

func idsUnicos(noticias []models.Noticia) []string {
	seen := make(map[string]bool)
	out := make([]string, 0)
	for _, noticia := range noticias {
		for _, id := range extraerCVEs(noticia.Titulo, noticia.URL) {
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func (h *NoticiasHandler) cargarMetadatos(ctx context.Context, ids []string) (map[string]metadatosCVE, error) {
	out := make(map[string]metadatosCVE, len(ids))
	rows, err := h.Pool.Query(ctx, `
		SELECT cve_id, COALESCE(severidad, ''), COALESCE(producto, '')
		FROM cves
		WHERE cve_id = ANY($1::text[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id        string
			severidad string
			producto  string
		)
		if err := rows.Scan(&id, &severidad, &producto); err != nil {
			return nil, err
		}
		out[strings.ToLower(id)] = metadatosCVE{
			CVEID:     strings.ToUpper(id),
			Severidad: severidad,
			Producto:  producto,
		}
	}
	return out, rows.Err()
}

func (h *NoticiasHandler) cargarHallazgos(ctx context.Context, ids []string) (map[string][]hallazgoCVE, error) {
	out := make(map[string][]hallazgoCVE, len(ids))
	rows, err := h.Pool.Query(ctx, `
		SELECT DISTINCT ON (lower(f.cve_id), f.host)
		       lower(f.cve_id), f.host, f.exposed, f.kev, f.kev_added,
		       f.epss, f.fixed_version, s.scanned_at
		FROM findings f
		JOIN scans s ON s.id = f.scan_id
		WHERE lower(f.cve_id) = ANY($1::text[])
		ORDER BY lower(f.cve_id), f.host, s.scanned_at DESC, f.id DESC`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id           string
			host         string
			exposed      bool
			kev          bool
			kevAdded     string
			epss         sql.NullFloat64
			fixedVersion sql.NullString
			scannedAt    time.Time
		)
		if err := rows.Scan(&id, &host, &exposed, &kev, &kevAdded,
			&epss, &fixedVersion, &scannedAt); err != nil {
			return nil, err
		}
		hallazgo := hallazgoCVE{
			CVEID:     strings.ToUpper(id),
			Host:      host,
			Exposed:   exposed,
			KEV:       kev,
			KEVAdded:  kevAdded,
			ScannedAt: scannedAt,
		}
		if epss.Valid {
			value := epss.Float64
			hallazgo.EPSS = &value
		}
		if fixedVersion.Valid {
			hallazgo.FixedVersion = fixedVersion.String
		}
		out[strings.ToLower(id)] = append(out[strings.ToLower(id)], hallazgo)
	}
	return out, rows.Err()
}

func (h *NoticiasHandler) vocesPagina(ctx context.Context, noticias []models.Noticia) ([][]voz.Interpretacion, error) {
	ids := idsUnicos(noticias)
	if len(ids) == 0 {
		return nil, nil
	}
	metas, err := h.cargarMetadatos(ctx, ids)
	if err != nil {
		return nil, err
	}
	hallazgos, err := h.cargarHallazgos(ctx, ids)
	if err != nil {
		return nil, err
	}
	now := h.ahora()
	staleAfter := h.staleAfter()
	out := make([][]voz.Interpretacion, len(noticias))
	for i, noticia := range noticias {
		cves := extraerCVEs(noticia.Titulo, noticia.URL)
		voces := make([]voz.Interpretacion, 0, len(cves))
		for _, id := range cves {
			key := strings.ToLower(id)
			meta, ok := metas[key]
			if !ok {
				meta = metadatosCVE{CVEID: id}
			}
			if meta.CVEID == "" {
				meta.CVEID = id
			}
			ev := construirEvidencia(meta, hallazgos[key], noticia, now, staleAfter)
			voces = append(voces, voz.Interpretar(ev))
		}
		out[i] = voces
	}
	return out, nil
}
