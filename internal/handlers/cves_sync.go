package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fabian/skad/internal/cvesources"
	"github.com/fabian/skad/internal/nvd"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	cnaEnrichWorkers        = 8
	cnaSourceTimeoutDefault = 20 * time.Second
)

// cveSyncDB es el subconjunto del pool que necesita el sync de CVEs. Permite
// inyectar un doble en los tests sin exigir una base real.
type cveSyncDB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// cveSource es el subconjunto del cliente NVD que usa el sync.
type cveSource interface {
	GetRecent(ctx context.Context, since time.Time, maxResults int) ([]nvd.CVE, error)
	GetByID(ctx context.Context, cveID string) (*nvd.CVE, error)
}

// cveRateLimiter lo implementa el cliente NVD para que el backfill respete el
// mismo espaciado entre requests que el sync normal.
type cveRateLimiter interface {
	Delay() time.Duration
}

// SyncResponse es la respuesta observable del sync de CVEs.
type SyncResponse struct {
	Sincronizados int            `json:"sincronizados"`
	Fuentes       map[string]int `json:"fuentes,omitempty"`
	Degradado     bool           `json:"degradado"`
	Avisos        []string       `json:"avisos,omitempty"`
}

type CVESyncHandler struct {
	Pool   cveSyncDB
	Client cveSource
	// Chain resuelve metadatos por la cadena de fuentes; nil usa solo NVD.
	Chain *cvesources.Chain
	// CNA enriquece productos CVE 5.x; nil usa CIRCL de Chain.
	CNA cvesources.Source
	// SourceTimeout acota cada request a fuentes CVE.
	SourceTimeout time.Duration
	Days          int

	mu       sync.Mutex
	reportMu sync.Mutex
	report   SyncResponse
}

// Report devuelve una copia del último reporte de fuentes.
func (h *CVESyncHandler) Report() SyncResponse {
	h.reportMu.Lock()
	defer h.reportMu.Unlock()
	out := h.report
	if out.Fuentes != nil {
		out.Fuentes = copyCounts(out.Fuentes)
	}
	out.Avisos = append([]string{}, out.Avisos...)
	return out
}

func (h *CVESyncHandler) resetReport() {
	h.reportMu.Lock()
	defer h.reportMu.Unlock()
	h.report = SyncResponse{Fuentes: make(map[string]int)}
}

func (h *CVESyncHandler) addSource(name string, count int) {
	if name == "" || count == 0 {
		return
	}
	h.reportMu.Lock()
	defer h.reportMu.Unlock()
	if h.report.Fuentes == nil {
		h.report.Fuentes = make(map[string]int)
	}
	h.report.Fuentes[name] += count
}

func (h *CVESyncHandler) markDegraded(warning string) {
	h.reportMu.Lock()
	defer h.reportMu.Unlock()
	h.report.Degradado = true
	for _, current := range h.report.Avisos {
		if current == warning {
			return
		}
	}
	if warning != "" {
		h.report.Avisos = append(h.report.Avisos, warning)
	}
}

func (h *CVESyncHandler) setSynced(count int) {
	h.reportMu.Lock()
	defer h.reportMu.Unlock()
	h.report.Sincronizados = count
}

func copyCounts(source map[string]int) map[string]int {
	out := make(map[string]int, len(source))
	for name, count := range source {
		out[name] = count
	}
	return out
}

func (h *CVESyncHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}

	_, err := h.Run(r.Context())
	if errors.Is(err, ErrSyncEnCurso) {
		http.Error(w, "Ya hay una sincronización de CVEs en curso", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("sincronizar cves", "error", err)
		http.Error(w, "Error interno", http.StatusInternalServerError)
		return
	}

	writeSyncResponse(w, h.Report())
}

func writeSyncResponse(w http.ResponseWriter, report SyncResponse) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

func (h *CVESyncHandler) Run(ctx context.Context) (int, error) {
	if !h.mu.TryLock() {
		return 0, ErrSyncEnCurso
	}
	defer h.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	runID := h.iniciarSyncRun(ctx)
	h.resetReport()
	sincronizados, err := h.ejecutarSync(ctx)
	h.setSynced(sincronizados)
	h.finalizarSyncRun(ctx, runID, sincronizados, err)
	return sincronizados, err
}

func (h *CVESyncHandler) ejecutarSync(ctx context.Context) (int, error) {
	days := h.Days
	if days <= 0 {
		days = 7
	}
	since := time.Now().UTC().AddDate(0, 0, -days)

	cves, err := h.Client.GetRecent(ctx, since, 0)
	if err != nil {
		if h.Chain == nil {
			return 0, err
		}
		return h.syncFallback(ctx, since, err)
	}
	h.addSource(cvesources.SourceNVD, len(cves))
	h.enriquecerProductosCNA(ctx, cves)
	sincronizados, err := h.persist(ctx, cves)
	if err == nil {
		h.enriquecerFaltantesExistentes(ctx)
	}
	return sincronizados, err
}

// enriquecerProductosCNA completa las CVEs nuevas con los productos affected del
// registro oficial CVE 5.x sin esperar a que NVD publique CPE.
func (h *CVESyncHandler) fuenteCNA() cvesources.Source {
	if h.CNA != nil {
		return h.CNA
	}
	if h.Chain == nil {
		return nil
	}
	for _, fuente := range h.Chain.Sources() {
		if fuente.Name() == cvesources.SourceCIRCL {
			return fuente
		}
	}
	return nil
}

// presupuestoEnriquecimientoCNA cubre todas las olas de requests con holgura
// para que CVE_SOURCE_TIMEOUT se aplique antes de cancelar el lote.
func (h *CVESyncHandler) presupuestoEnriquecimientoCNA(cantidad int) time.Duration {
	timeout := h.SourceTimeout
	if timeout <= 0 {
		timeout = cnaSourceTimeoutDefault
	}
	if cantidad < 1 {
		cantidad = 1
	}
	olas := (cantidad + cnaEnrichWorkers - 1) / cnaEnrichWorkers
	return time.Duration(olas+1) * timeout
}

func (h *CVESyncHandler) enriquecerProductosCNA(ctx context.Context, cves []nvd.CVE) {
	if h.Pool == nil || len(cves) == 0 {
		return
	}
	fuente := h.fuenteCNA()
	if fuente == nil {
		return
	}
	ids := idsCVEUnicos(cves)
	conProductos, err := h.cvesConProductos(ctx, ids)
	if err != nil {
		slog.Warn("sync cves: no se pudieron consultar CVEs con productos", "error", err)
		return
	}
	for _, cve := range cves {
		if len(cve.Products) == 0 {
			continue
		}
		if id := strings.ToLower(strings.TrimSpace(cve.ID)); id != "" {
			conProductos[id] = true
		}
	}
	faltantes := idsSinProductos(ids, conProductos)
	if len(faltantes) == 0 {
		return
	}
	ctxCNA, cancel := context.WithTimeout(ctx, h.presupuestoEnriquecimientoCNA(len(faltantes)))
	defer cancel()
	productos := resolverProductosCNA(ctxCNA, fuente, faltantes, cnaEnrichWorkers)
	if ctxCNA.Err() != nil {
		slog.Warn("sync cves: enriquecimiento CNA incompleto", "error", ctxCNA.Err(),
			"cves", len(faltantes), "resueltas", len(productos))
	}
	agregadas := 0
	for i := range cves {
		id := strings.ToLower(strings.TrimSpace(cves[i].ID))
		items := productos[id]
		if len(items) == 0 {
			continue
		}
		if agregarProductosCNA(&cves[i], items, fuente.Name()) {
			agregadas++
		}
	}
	h.addSource(fuente.Name(), agregadas)
}

func (h *CVESyncHandler) enriquecerFaltantesExistentes(ctx context.Context) {
	if h.Pool == nil {
		return
	}
	fuente := h.fuenteCNA()
	if fuente == nil {
		return
	}
	ids, err := h.idsSinProductosEnBase(ctx, 500)
	if err != nil {
		slog.Warn("sync cves: no se pudieron listar CVEs sin productos", "error", err)
		return
	}
	if len(ids) == 0 {
		return
	}
	ctxCNA, cancel := context.WithTimeout(ctx, h.presupuestoEnriquecimientoCNA(len(ids)))
	defer cancel()
	productos := resolverProductosCNA(ctxCNA, fuente, ids, cnaEnrichWorkers)
	if ctxCNA.Err() != nil {
		slog.Warn("sync cves: enriquecimiento CNA de existentes incompleto", "error", ctxCNA.Err(),
			"cves", len(ids), "resueltas", len(productos))
	}
	agregadas, err := h.guardarProductosCNA(ctx, productos)
	if err != nil {
		slog.Warn("sync cves: no se pudieron guardar productos CNA", "error", err)
		return
	}
	h.addSource(fuente.Name(), agregadas)
}

func (h *CVESyncHandler) idsSinProductosEnBase(ctx context.Context, limite int) ([]string, error) {
	rows, err := h.Pool.Query(ctx, `
		SELECT c.cve_id FROM cves c
		WHERE NOT EXISTS (SELECT 1 FROM cve_products p WHERE p.cve_id = c.cve_id)
		ORDER BY c.fecha_publicacion DESC NULLS LAST, c.cve_id
		LIMIT $1`, limite)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (h *CVESyncHandler) guardarProductosCNA(ctx context.Context, productos map[string][]cvesources.Product) (int, error) {
	if len(productos) == 0 {
		return 0, nil
	}
	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("iniciar transacción de productos CNA: %w", err)
	}
	defer tx.Rollback(ctx)

	agregadas := 0
	for id, lista := range productos {
		var cve nvd.CVE
		if !agregarProductosCNA(&cve, lista, cvesources.SourceCIRCL) {
			continue
		}
		for _, producto := range cve.Products {
			vendor := normalizarProducto(producto.Vendor)
			nombre := normalizarProducto(producto.Product)
			if vendor == "" || nombre == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO cve_products (cve_id, vendor, product, cpe)
				VALUES ($1, $2, $3, $4)
				ON CONFLICT (cve_id, vendor, product)
				DO UPDATE SET cpe = COALESCE(EXCLUDED.cpe, cve_products.cpe)`,
				id, vendor, nombre, producto.CPE); err != nil {
				return 0, fmt.Errorf("guardar productos de %s: %w", id, err)
			}
		}
		agregadas++
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("confirmar productos CNA: %w", err)
	}
	return agregadas, nil
}

func idsCVEUnicos(cves []nvd.CVE) []string {
	ids := make([]string, 0, len(cves))
	vistos := make(map[string]bool, len(cves))
	for _, cve := range cves {
		id := strings.ToLower(strings.TrimSpace(cve.ID))
		if id == "" || vistos[id] {
			continue
		}
		vistos[id] = true
		ids = append(ids, id)
	}
	return ids
}

func (h *CVESyncHandler) cvesConProductos(ctx context.Context, ids []string) (map[string]bool, error) {
	rows, err := h.Pool.Query(ctx, `
		SELECT c.cve_id FROM cves c
		WHERE c.cve_id = ANY($1::text[])
		  AND EXISTS (SELECT 1 FROM cve_products p WHERE p.cve_id = c.cve_id)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	conProductos := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		conProductos[strings.ToLower(strings.TrimSpace(id))] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return conProductos, nil
}

func idsSinProductos(ids []string, conProductos map[string]bool) []string {
	faltantes := make([]string, 0, len(ids))
	for _, id := range ids {
		if !conProductos[id] {
			faltantes = append(faltantes, id)
		}
	}
	return faltantes
}

func resolverProductosCNA(ctx context.Context, fuente cvesources.Source, ids []string, concurrencia int) map[string][]cvesources.Product {
	if concurrencia <= 0 {
		concurrencia = 4
	}
	resultados := make(map[string][]cvesources.Product)
	var mu sync.Mutex
	var wg sync.WaitGroup
	guard := make(chan struct{}, concurrencia)
	fallos := 0

	lanzar := func(id string) bool {
		select {
		case <-ctx.Done():
			return false
		case guard <- struct{}{}:
		}
		wg.Add(1)
		go func(cveID string) {
			defer wg.Done()
			defer func() { <-guard }()
			record, err := fuente.ByID(ctx, cveID)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if !errors.Is(err, cvesources.ErrNotFound) {
					fallos++
				}
				return
			}
			if len(record.Products) > 0 {
				resultados[cveID] = append([]cvesources.Product(nil), record.Products...)
			}
		}(id)
		return true
	}
	for _, id := range ids {
		if !lanzar(id) {
			break
		}
	}
	wg.Wait()
	if fallos > 0 {
		slog.Warn("sync cves: productos CNA incompletos", "fallos", fallos, "cves", len(ids))
	}
	return resultados
}

func agregarProductosCNA(cve *nvd.CVE, productos []cvesources.Product, fuente string) bool {
	vistos := make(map[string]bool, len(cve.Products)+len(productos))
	for _, producto := range cve.Products {
		vistos[claveProducto(producto.Vendor, producto.Product)] = true
	}
	agregado := false
	for _, producto := range productos {
		clave := claveProducto(producto.Vendor, producto.Product)
		if clave == "" || vistos[clave] {
			continue
		}
		vistos[clave] = true
		cve.Products = append(cve.Products, nvd.Product{
			Vendor: producto.Vendor, Product: producto.Product, CPE: producto.CPE,
		})
		if cve.Vendor == "" && cve.Product == "" {
			cve.Vendor, cve.Product = producto.Vendor, producto.Product
		}
		agregado = true
	}
	if !agregado {
		return false
	}
	if cve.Provenance == nil {
		source := strings.ToLower(strings.TrimSpace(cve.Source))
		if source == "" {
			source = cvesources.SourceNVD
		}
		cve.Provenance = provenanceFromCVE(*cve, source)
	}
	cve.Provenance["products"] = fuente
	return true
}

func claveProducto(vendor, product string) string {
	vendor = normalizarProducto(vendor)
	product = normalizarProducto(product)
	if vendor == "" || product == "" {
		return ""
	}
	return vendor + "\x00" + product
}

// syncFallback usa el listado de CIRCL cuando NVD no responde y resuelve cada
// CVE por la cadena.
func (h *CVESyncHandler) syncFallback(ctx context.Context, since time.Time, nvdErr error) (int, error) {
	ids, source, err := h.Chain.List(ctx, since)
	if err != nil {
		return 0, errors.Join(nvdErr, fmt.Errorf("respaldo de listado: %w", err))
	}
	h.markDegraded("NVD no disponible: " + nvdErr.Error())

	records, statuses, warnings := h.Chain.ResolveMany(ctx, ids, 4)
	for _, status := range statuses {
		if status.Status == cvesources.StatusUnavailable {
			h.markDegraded("fuente " + status.Name + " no disponible")
		}
	}
	for _, warning := range warnings {
		h.markDegraded(warning)
	}

	cves := make([]nvd.CVE, 0, len(records))
	counts := make(map[string]int)
	for _, record := range records {
		cves = append(cves, cveFromRecord(record))
		origin := record.Provenance["description"]
		if origin == "" {
			origin = source
		}
		counts[origin]++
	}
	for name, count := range counts {
		h.addSource(name, count)
	}
	return h.persist(ctx, cves)
}

// cveFromRecord adapta un registro de la cadena al modelo de persistencia.
func cveFromRecord(record cvesources.Record) nvd.CVE {
	source := record.Provenance["description"]
	if source == "" {
		source = record.Provenance["severity"]
	}
	if source == "" {
		source = cvesources.SourceCIRCL
	}
	products := make([]nvd.Product, 0, len(record.Products))
	vendor, product := "", ""
	for _, item := range record.Products {
		products = append(products, nvd.Product{Vendor: item.Vendor, Product: item.Product, CPE: item.CPE})
		if vendor == "" {
			vendor, product = item.Vendor, item.Product
		}
	}
	return nvd.CVE{
		ID:           record.CVEID,
		Description:  record.Description,
		Severity:     record.Severity,
		Vendor:       vendor,
		Product:      product,
		Products:     products,
		CVSSScore:    record.CVSSScore,
		CVSSVector:   record.CVSSVector,
		Published:    record.Published,
		LastModified: record.Updated,
		Source:       source,
		Provenance:   record.Provenance,
	}
}

// iniciarSyncRun deja una fila en sync_runs. Si la escritura falla, el sync
// sigue: la frescura del panel es secundaria frente a la ingesta.
func (h *CVESyncHandler) iniciarSyncRun(ctx context.Context) int64 {
	if h.Pool == nil {
		return 0
	}
	var id int64
	err := h.Pool.QueryRow(ctx, `
		INSERT INTO sync_runs (kind, started_at, status, error)
		VALUES ('cves', now(), 'error', 'en curso')
		RETURNING id`).Scan(&id)
	if err != nil {
		slog.Warn("sync cves: no se pudo registrar el inicio", "error", err)
		return 0
	}
	return id
}

func (h *CVESyncHandler) finalizarSyncRun(ctx context.Context, id int64, items int, syncErr error) {
	if h.Pool == nil || id == 0 {
		return
	}
	estado, mensaje := "ok", ""
	if syncErr != nil {
		estado, mensaje = "error", syncErr.Error()
	}
	// El cierre se registra aunque el sync se haya cancelado por apagado.
	ctxCierre, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := h.Pool.Exec(ctxCierre, `
		UPDATE sync_runs
		SET finished_at = now(), status = $2, items = $3, error = NULLIF($4, '')
		WHERE id = $1`, id, estado, items, mensaje); err != nil {
		slog.Warn("sync cves: no se pudo registrar el cierre", "error", err)
	}
}

// persist guarda los CVEs por lotes. Cada lote es atómico: si una fila falla,
// se revierte el lote completo y no se cuenta ninguna como sincronizada. Ante
// el primer lote fallido se detiene el sync para no seguir golpeando la base
// con un error que probablemente sea sistémico.
func (h *CVESyncHandler) persist(ctx context.Context, cves []nvd.CVE) (int, error) {
	const batchSize = 500

	sincronizados := 0
	for start := 0; start < len(cves); start += batchSize {
		end := start + batchSize
		if end > len(cves) {
			end = len(cves)
		}

		persistidos, err := h.persistBatch(ctx, cves[start:end])
		sincronizados += persistidos
		if err != nil {
			return sincronizados, err
		}
	}

	return sincronizados, nil
}

// persistBatch hace upsert de cada CVE y reemplaza sus productos en una sola
// transacción. Se usa un único pgx.Batch por lote; opCVEIDs permite saber a qué
// CVE pertenece la sentencia que falló.
func (h *CVESyncHandler) persistBatch(ctx context.Context, cves []nvd.CVE) (int, error) {
	batch := &pgx.Batch{}
	opCVEIDs := make([]string, 0, len(cves)*2)
	validas := 0

	for _, cve := range cves {
		id := strings.ToLower(strings.TrimSpace(cve.ID))
		if id == "" {
			continue
		}

		actualizado := cve.LastModified
		if actualizado.IsZero() {
			actualizado = time.Now().UTC()
		}
		source := strings.ToLower(strings.TrimSpace(cve.Source))
		if source == "" {
			source = cvesources.SourceNVD
		}
		provenance := cve.Provenance
		if len(provenance) == 0 {
			provenance = provenanceFromCVE(cve, source)
		}
		provenanceJSON := encodeProvenance(provenance)

		batch.Queue(
			`INSERT INTO cves (cve_id, descripcion, severidad, producto, vendor, product, cvss_score, cvss_vector, fecha_publicacion, updated_at, source, source_updated_at, provenance)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			 ON CONFLICT (cve_id) DO UPDATE SET
			     descripcion = EXCLUDED.descripcion,
			     severidad = EXCLUDED.severidad,
			     producto = EXCLUDED.producto,
			     vendor = EXCLUDED.vendor,
			     product = EXCLUDED.product,
			     cvss_score = EXCLUDED.cvss_score,
			     cvss_vector = EXCLUDED.cvss_vector,
			     fecha_publicacion = EXCLUDED.fecha_publicacion,
			     updated_at = EXCLUDED.updated_at,
			     source = EXCLUDED.source,
			     source_updated_at = EXCLUDED.source_updated_at,
			     provenance = EXCLUDED.provenance`,
			id, cve.Description, normalizarSeveridad(cve.Severity), cve.Product,
			normalizarProducto(cve.Vendor), normalizarProducto(cve.Product),
			cve.CVSSScore, cve.CVSSVector, cve.Published, actualizado,
			source, actualizado, provenanceJSON)
		opCVEIDs = append(opCVEIDs, id)

		batch.Queue(
			`INSERT INTO cve_source_attempts (cve_id, source, fetched_at, status, fields)
			 VALUES ($1, $2, $3, $4, $5)
			 ON CONFLICT (cve_id, source) DO UPDATE SET
			     fetched_at = EXCLUDED.fetched_at,
			     status = EXCLUDED.status,
			     fields = EXCLUDED.fields`,
			id, source, actualizado, cvesources.StatusOK, provenanceJSON)
		opCVEIDs = append(opCVEIDs, id)

		// Los productos solo se reemplazan cuando la fuente los aporta para no
		// perder los productos CNA guardados de una sync anterior.
		if len(cve.Products) > 0 {
			batch.Queue(`DELETE FROM cve_products WHERE cve_id = $1`, id)
			opCVEIDs = append(opCVEIDs, id)
		}

		for _, product := range cve.Products {
			vendor := normalizarProducto(product.Vendor)
			nombre := normalizarProducto(product.Product)
			if vendor == "" || nombre == "" {
				continue
			}
			batch.Queue(
				`INSERT INTO cve_products (cve_id, vendor, product, cpe)
				 VALUES ($1, $2, $3, $4)
				 ON CONFLICT (cve_id, vendor, product) DO UPDATE SET cpe = EXCLUDED.cpe`,
				id, vendor, nombre, product.CPE)
			opCVEIDs = append(opCVEIDs, id)
		}

		validas++
	}

	if validas == 0 {
		return 0, nil
	}

	tx, err := h.Pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("iniciar transacción: %w", err)
	}
	defer tx.Rollback(ctx)

	var batchErr error
	results := tx.SendBatch(ctx, batch)
	for i := 0; i < len(opCVEIDs); i++ {
		if _, err := results.Exec(); err != nil {
			slog.Error("sincronizar cves: upsert", "cve_id", opCVEIDs[i], "error", err)
			batchErr = fmt.Errorf("persistir %s: %w", opCVEIDs[i], err)
			break
		}
	}
	if err := results.Close(); err != nil && batchErr == nil {
		batchErr = fmt.Errorf("cerrar batch: %w", err)
	}
	if batchErr != nil {
		return 0, batchErr
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("confirmar lote: %w", err)
	}
	return validas, nil
}

// resolverCVEBackfill intenta NVD, luego CNA configurado y por último Chain.
func (h *CVESyncHandler) resolverCVEBackfill(ctx context.Context, id string) (*nvd.CVE, error) {
	cve, err := h.Client.GetByID(ctx, id)
	if err == nil && cve != nil {
		if len(cve.Products) == 0 && h.CNA != nil {
			h.agregarProductosBackfill(ctx, cve, id)
		}
		return cve, nil
	}
	if h.CNA != nil {
		if resuelta, cnaErr := h.resolverCNA(ctx, id); cnaErr == nil && resuelta != nil {
			return resuelta, nil
		}
	}
	if h.Chain != nil {
		record, chainErr := h.Chain.Resolve(ctx, id)
		if chainErr == nil {
			resuelta := cveFromRecord(record)
			return &resuelta, nil
		}
		if err == nil {
			err = chainErr
		}
	}
	return cve, err
}

// agregarProductosBackfill completa productos por CNA y cae a Chain si falla.
func (h *CVESyncHandler) agregarProductosBackfill(ctx context.Context, cve *nvd.CVE, id string) {
	if len(cve.Products) > 0 || h.CNA == nil {
		return
	}
	if record, err := h.CNA.ByID(ctx, id); err == nil && len(record.Products) > 0 {
		agregarProductosCNA(cve, record.Products, h.CNA.Name())
		return
	}
	if h.Chain == nil {
		return
	}
	resuelto, err := h.Chain.Resolve(ctx, id)
	if err != nil || len(resuelto.Products) == 0 {
		return
	}
	fuente := resuelto.Provenance["products"]
	if fuente == "" {
		fuente = resuelto.Provenance["description"]
	}
	if fuente == "" {
		fuente = cvesources.SourceCIRCL
	}
	agregarProductosCNA(cve, resuelto.Products, fuente)
}

func (h *CVESyncHandler) resolverCNA(ctx context.Context, id string) (*nvd.CVE, error) {
	if h.CNA == nil {
		return nil, cvesources.ErrNotFound
	}
	record, err := h.CNA.ByID(ctx, id)
	if err != nil {
		return nil, err
	}
	fusion := cvesources.Record{CVEID: id}
	cvesources.Merge(&fusion, record, h.CNA.Name())
	if fusion.CVEID == "" {
		fusion.CVEID = id
	}
	resuelta := cveFromRecord(fusion)
	if resuelta.ID == "" {
		resuelta.ID = id
	}
	return &resuelta, nil
}

// Backfill enriquece CVEs viejas que todavía no tienen vendor/product. Consulta
// NVD por id, reutiliza el upsert transaccional y no se detiene si una fila
// falla: devuelve el conteo y un error agregado al final.
func (h *CVESyncHandler) Backfill(ctx context.Context, limit int) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if limit <= 0 {
		limit = 100
	}

	rows, err := h.Pool.Query(ctx,
		`SELECT cve_id
		 FROM cves
		 WHERE vendor IS NULL
		   AND product IS NULL
		   AND producto IS NOT NULL
		   AND btrim(producto) <> ''
		 ORDER BY fecha_publicacion DESC NULLS LAST, id DESC
		 LIMIT $1`, limit)
	if err != nil {
		return 0, fmt.Errorf("seleccionar CVEs para backfill: %w", err)
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, fmt.Errorf("leer CVE para backfill: %w", err)
		}
		if strings.TrimSpace(id) != "" {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("recorrer CVEs para backfill: %w", err)
	}
	// Cerrar antes de abrir transacciones: con un pool pequeño, una fila
	// abierta retiene una conexión que Begin podría necesitar.
	rows.Close()

	delay := time.Duration(0)
	if limitado, ok := h.Client.(cveRateLimiter); ok {
		delay = limitado.Delay()
	}

	enriquecidas := 0
	var errs []error
	for i, id := range ids {
		if i > 0 && delay > 0 {
			select {
			case <-ctx.Done():
				errs = append(errs, ctx.Err())
				return enriquecidas, errors.Join(errs...)
			case <-time.After(delay):
			}
		}

		cve, err := h.resolverCVEBackfill(ctx, id)
		if err != nil {
			slog.Error("backfill cve: consultar fuentes", "cve_id", id, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
			continue
		}
		if cve == nil {
			err := fmt.Errorf("NVD no devolvió datos")
			slog.Warn("backfill cve: sin datos", "cve_id", id)
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
			continue
		}
		if cve.ID == "" {
			cve.ID = id
		}

		n, err := h.persistBatch(ctx, []nvd.CVE{*cve})
		if err != nil {
			slog.Error("backfill cve: persistir", "cve_id", id, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
			continue
		}
		enriquecidas += n
	}

	return enriquecidas, errors.Join(errs...)
}

// normalizarProducto unifica mayúsculas y espacios para que el matching y el
// backfill comparen la misma representación.
func encodeProvenance(provenance map[string]string) []byte {
	raw, err := json.Marshal(provenance)
	if err != nil {
		return []byte("{}")
	}
	return raw
}

func provenanceFromCVE(cve nvd.CVE, source string) map[string]string {
	out := map[string]string{"description": source, "severity": source}
	if cve.CVSSScore != nil {
		out["cvss"] = source
	}
	if len(cve.Products) > 0 {
		out["products"] = source
	}
	return out
}

func normalizarProducto(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}
