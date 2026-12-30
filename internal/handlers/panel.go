package handlers

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/fabian/skad/internal/cvesync"
	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/triage"
	"github.com/fabian/skad/internal/watchlist"
)

//go:embed templates/*.html
var panelTemplatesFS embed.FS

//go:embed static/panel.css
var panelCSS []byte

//go:embed static/panel-live.js
var panelLiveJS []byte

//go:embed static/ping/*.svg
var pingAssetsFS embed.FS

var pingAssetsPermitidos = map[string]bool{
	"ping-isotipo.svg":    true,
	"ping-al-dia.svg":     true,
	"ping-tranquilo.svg":  true,
	"ping-alerta.svg":     true,
	"ping-escaneando.svg": true,
}

// PanelStore es el subconjunto del store que consume el panel.
type PanelStore interface {
	List(ctx context.Context) ([]watchlist.Item, error)
	Create(ctx context.Context, input watchlist.ItemInput) (watchlist.Item, error)
	Delete(ctx context.Context, id string) error
	MatchesPanel(ctx context.Context, filter watchlist.PanelFilter) (watchlist.MatchResult, error)
	DetalleCVE(ctx context.Context, cveID string) (watchlist.CVEDetalle, error)
	ContarMatchesEtiqueta(ctx context.Context, id string) (int, error)
	CoberturaCVEs(ctx context.Context) (watchlist.Cobertura, error)
	UltimaSync(ctx context.Context) (*watchlist.SyncRun, error)
	UltimosEscaneos(ctx context.Context) ([]ingest.ScanSummary, error)
	FuentesHost(ctx context.Context, host string) ([]ingest.Source, error)
	DetalleMaquina(ctx context.Context, host string) (ingest.ScanDetail, error)
	HallazgosHost(ctx context.Context, host string) ([]ingest.Finding, error)
	TriageHost(ctx context.Context, host string) (map[string]triage.Entry, error)
	ActividadReciente(ctx context.Context, limite int) ([]ingest.Actividad, error)
}

const limiteActividadReciente = 10

// PanelSyncer dispara una ingesta manual desde el panel.
type PanelSyncer interface {
	Run(ctx context.Context) (int, error)
}

type PanelHandler struct {
	Store                 PanelStore
	Syncer                PanelSyncer
	Timezone              *time.Location
	PanelSince            *time.Time
	HostStaleAfter        time.Duration
	MostrarDetalleTecnico bool

	home     *template.Template
	detail   *template.Template
	confirm  *template.Template
	notFound *template.Template
	syncPage *template.Template
	maquinas *template.Template
	maquina  *template.Template

	syncMu          sync.Mutex
	syncRunning     bool
	syncDone        bool
	syncErr         error
	syncNuevos      int
	syncNuevosStack int
}

type panelFiltros struct {
	Severidad string
	Desde     string
	Hasta     string
}

type panelForm struct {
	Label      string
	Vendor     string
	Product    string
	Aliases    string
	ReturnTo   string
	FocusField string
	ErrorForm  bool
}

type panelItemView struct {
	ID          string
	Label       string
	Mode        string
	ModeTexto   string
	Matches     int
	BajaURL     string
	OriginTexto string
	EsScan      bool
	Host        string
}

type panelFuenteView struct {
	Name  string
	Fecha string
}

type panelScanView struct {
	Host           string
	Edad           string
	UltimoContacto string
	SinReportar    bool
	Mapped         int
	Unmapped       int
	Sources        []panelFuenteView
}

type panelRow struct {
	CVEID          string
	Descripcion    string
	Etiquetas      []string
	EtiquetasTitle string
	EtiquetasExtra int
	SeveridadTexto string
	SeveridadClase string
	CVSS           string
	CVSSValor      float64
	Fecha          string
	DetalleURL     string
}

type panelHomeView struct {
	Title             string
	NavActual         string
	Verdict           string
	CSRF              string
	EsLogin           bool
	Total             int
	Criticas          int
	Altas             int
	Medias            int
	Bajas             int
	SinSeveridad      int
	PctCriticas       int
	PctAltas          int
	PctMedias         int
	PctBajas          int
	PctSinSeveridad   int
	Ocultos           int
	CVEsSincronizados int
	CruceParcial      bool
	SinCruce          bool
	MensajeCruce      string
	Rows              []panelRow
	Filtros           panelFiltros
	FiltrosActivos    bool
	FiltroInvalido    bool
	TotalesError      bool
	ResultadosCount   string
	NextCursor        string
	NextURL           string
	PreviousURL       string
	SinceLabel        string
	DivisorEn         int
	Watchlist         []panelItemView
	Scans             []panelScanView
	Actividad         []panelActividadView
	Form              panelForm
	FormErrors        map[string]string
	Error             string
	ErrorDetail       string
	ErrorFormLink     string
	Aviso             string
	ReturnTo          string
	Ping              MascotaView
	SyncEnCurso       bool
}

type panelSyncView struct {
	Title          string
	NavActual      string
	Verdict        string
	CSRF           string
	EsLogin        bool
	Error          string
	ErrorDetail    string
	Aviso          string
	ReturnTo       string
	SyncRefreshURL string
	Ping           MascotaView
}

type panelMatchView struct {
	Label       string
	ModoTexto   string
	CPE         string
	Explicacion string
}

type panelMetricaView struct {
	Nombre string
	Valor  string
}

type panelDetalleView struct {
	Title          string
	NavActual      string
	Error          string
	ErrorDetail    string
	Aviso          string
	CSRF           string
	EsLogin        bool
	NoEncontrado   bool
	CVEID          string
	Descripcion    string
	SeveridadTexto string
	SeveridadClase string
	CVSS           string
	CVSSVector     string
	Fecha          string
	NVDURL         string
	VolverURL      string
	Productos      []watchlist.Producto
	ProductosExtra int
	Matches        []panelMatchView
	Metricas       []panelMetricaView
}

type panelBajaView struct {
	Title       string
	NavActual   string
	Error       string
	ErrorDetail string
	Aviso       string
	CSRF        string
	EsLogin     bool
	Label       string
	ID          string
	Matches     int
	ReturnTo    string
}

// PanelDesactivado responde 404 con la instrucción para activar el panel.
func PanelDesactivado(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprint(w, `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Panel desactivado</title></head><body><h1>El panel está desactivado</h1><p>Pon <code>PANEL_ENABLED=true</code> en tu .env y reinicia.</p></body></html>`)
}

// NoEncontrado responde una página HTML en español para rutas inexistentes.
func (h *PanelHandler) NoEncontrado(w http.ResponseWriter, r *http.Request) {
	h.render(w, h.notFound, "layout", panelNoEncontradoView{
		Title: "Página no encontrada", NavActual: "panel", EsLogin: false,
		Ruta: r.URL.Path, CSRF: csrfDe(r),
	}, http.StatusNotFound)
}

type panelNoEncontradoView struct {
	Title       string
	NavActual   string
	EsLogin     bool
	Ruta        string
	CSRF        string
	Error       string
	ErrorDetail string
	Aviso       string
}

func NewPanelHandler(store PanelStore, syncer PanelSyncer, tz *time.Location, since *time.Time,
	staleAfter time.Duration) *PanelHandler {
	if tz == nil {
		tz = time.UTC
	}
	if staleAfter <= 0 {
		staleAfter = 24 * time.Hour
	}
	funcs := template.FuncMap{"add": func(a, b int) int { return a + b }}
	return &PanelHandler{
		Store: store, Syncer: syncer, Timezone: tz, PanelSince: since,
		HostStaleAfter: staleAfter, MostrarDetalleTecnico: true,
		home:     template.Must(template.New("panel").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/mascota.html", "templates/panel.html")),
		detail:   template.Must(template.New("cve").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/cve.html")),
		confirm:  template.Must(template.New("baja").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/delete.html")),
		notFound: template.Must(template.New("404").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/noencontrado.html")),
		syncPage: template.Must(template.New("sync").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/mascota.html", "templates/sync.html")),
		maquinas: template.Must(template.New("maquinas").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/maquinas.html")),
		maquina:  template.Must(template.New("maquina").Funcs(funcs).ParseFS(panelTemplatesFS, "templates/layout.html", "templates/maquina.html")),
	}
}

func (h *PanelHandler) Home(w http.ResponseWriter, r *http.Request) {
	aviso := avisoDePanel(r.URL.Query())
	filtro, _, err := h.parseFiltros(r)
	if err != nil {
		h.renderHome(w, r, nil, panelForm{ReturnTo: r.URL.RequestURI()},
			map[string]string{}, "", "", aviso, http.StatusBadRequest, err)
		return
	}
	h.renderHome(w, r, &filtro, panelForm{ReturnTo: r.URL.RequestURI()},
		map[string]string{}, "", "", aviso, http.StatusOK, nil)
}

func (h *PanelHandler) CSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(panelCSS)
}

func (h *PanelHandler) LiveScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(panelLiveJS)
}

// PingAsset sirve los SVG de Ping con allowlist para no exponer rutas arbitrarias.
func (h *PanelHandler) PingAsset(w http.ResponseWriter, r *http.Request) {
	archivo := r.PathValue("archivo")
	if !pingAssetsPermitidos[archivo] {
		http.NotFound(w, r)
		return
	}
	contenido, err := fs.ReadFile(pingAssetsFS, "static/ping/"+archivo)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(contenido)
}

func (h *PanelHandler) CrearWatchlist(w http.ResponseWriter, r *http.Request) {
	if !parseFormPanel(w, r) {
		return
	}
	returnTo := rutaRetorno(r.FormValue("return_to"))
	form := panelForm{
		Label: r.FormValue("label"), Vendor: r.FormValue("vendor"),
		Product: r.FormValue("product"), Aliases: r.FormValue("aliases"),
		ReturnTo: returnTo,
	}

	item, err := h.Store.Create(r.Context(), watchlist.ItemInput{
		Label: form.Label, Vendor: form.Vendor, Product: form.Product, Aliases: form.Aliases,
	})
	switch {
	case err == nil:
		coincidencias, _ := h.Store.ContarMatchesEtiqueta(r.Context(), item.ID)
		http.Redirect(w, r, urlConAvisoEtiqueta(returnTo, item.Label, coincidencias), http.StatusSeeOther)
	case errors.Is(err, watchlist.ErrValidacion), errors.Is(err, watchlist.ErrEtiquetaDuplicada):
		errores := erroresAlta(err)
		form.ErrorForm = true
		form.FocusField = campoEnfocarAlta(errores)
		mensaje := "No se pudo agregar la etiqueta: " + primerErrorAlta(errores)
		h.renderHome(w, r, nil, form, errores, mensaje, err.Error(), "", http.StatusUnprocessableEntity, nil)
	default:
		form.ErrorForm = true
		h.renderHome(w, r, nil, form, map[string]string{}, "No se pudo guardar en la base", err.Error(), "", http.StatusInternalServerError, nil)
	}
}

func (h *PanelHandler) ConfirmarBaja(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	items, err := h.Store.List(r.Context())
	if err != nil {
		h.renderHome(w, r, nil, panelForm{ReturnTo: "/"}, map[string]string{}, "No se pudo leer la base de datos", err.Error(), "", http.StatusInternalServerError, nil)
		return
	}
	label := ""
	for _, item := range items {
		if item.ID == id {
			label = item.Label
			break
		}
	}
	if label == "" {
		http.NotFound(w, r)
		return
	}
	matches, err := h.Store.ContarMatchesEtiqueta(r.Context(), id)
	if err != nil {
		h.renderHome(w, r, nil, panelForm{ReturnTo: "/"}, map[string]string{}, "No se pudo contar los matches", err.Error(), "", http.StatusInternalServerError, nil)
		return
	}
	vista := panelBajaView{
		Title: "Quitar " + label, NavActual: "panel", Label: label, ID: id, Matches: matches,
		CSRF:     csrfDe(r),
		ReturnTo: rutaRetorno(r.URL.Query().Get("return_to")),
	}
	h.render(w, h.confirm, "layout", vista, http.StatusOK)
}

func (h *PanelHandler) BorrarWatchlist(w http.ResponseWriter, r *http.Request) {
	if !parseFormPanel(w, r) {
		return
	}
	returnTo := rutaRetorno(r.FormValue("return_to"))
	err := h.Store.Delete(r.Context(), strings.TrimSpace(r.PathValue("id")))
	if errors.Is(err, watchlist.ErrNoEncontrado) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		h.renderHome(w, r, nil, panelForm{ReturnTo: returnTo}, map[string]string{}, "No se pudo quitar la etiqueta", err.Error(), "", http.StatusInternalServerError, nil)
		return
	}
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (h *PanelHandler) Detalle(w http.ResponseWriter, r *http.Request) {
	detalle, err := h.Store.DetalleCVE(r.Context(), r.PathValue("cve_id"))
	if errors.Is(err, watchlist.ErrNoEncontrado) {
		vista := panelDetalleView{
			Title: "CVE no encontrado", NavActual: "panel",
			CVEID:        strings.ToUpper(strings.TrimSpace(r.PathValue("cve_id"))),
			NoEncontrado: true, CSRF: csrfDe(r),
			VolverURL: rutaRetornoCves(r.URL.Query().Get("return_to")),
		}
		h.render(w, h.detail, "layout", vista, http.StatusNotFound)
		return
	}
	if err != nil {
		vista := panelDetalleView{
			Title: "Error", NavActual: "panel",
			Error: "No se pudo leer el CVE", ErrorDetail: h.detalleSeguro(err.Error()),
			CSRF:      csrfDe(r),
			VolverURL: rutaRetornoCves(r.URL.Query().Get("return_to")),
		}
		h.render(w, h.detail, "layout", vista, http.StatusInternalServerError)
		return
	}

	productos := detalle.Productos
	extra := 0
	if len(productos) > 10 {
		extra = len(productos) - 10
		productos = productos[:10]
	}
	matches := make([]panelMatchView, 0, len(detalle.Matches))
	for _, match := range detalle.Matches {
		cpe := strings.TrimSuffix(match.Vendor+"/"+match.Product, "/")
		matches = append(matches, panelMatchView{
			Label: match.Label, ModoTexto: modoMatchTexto(match.Mode),
			CPE: cpe, Explicacion: explicacionMatch(match, cpe),
		})
	}
	cveID := strings.ToUpper(detalle.CVEID)
	vista := panelDetalleView{
		Title: cveID, NavActual: "panel", CVEID: cveID, Descripcion: detalle.Descripcion,
		CSRF:           csrfDe(r),
		SeveridadTexto: severidadTexto(detalle.Severidad), SeveridadClase: severidadClase(detalle.Severidad),
		CVSS: formatoCVSS(detalle.CVSS), CVSSVector: detalle.CVSSVector,
		Fecha:     h.formatoFecha(detalle.Fecha),
		NVDURL:    "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(cveID),
		VolverURL: rutaRetornoCves(r.URL.Query().Get("return_to")),
		Productos: productos, ProductosExtra: extra, Matches: matches,
		Metricas: metricasCVSS(detalle.CVSSVector),
	}
	h.render(w, h.detail, "layout", vista, http.StatusOK)
}

type panelSyncEstado struct {
	running bool
	done    bool
	err     error
	nuevos  int
	stack   int
}

func (h *PanelHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if !parseFormPanel(w, r) {
		return
	}
	returnTo := rutaRetorno(r.FormValue("return_to"))
	if h.Syncer == nil {
		h.renderHome(w, r, nil, panelForm{ReturnTo: returnTo}, map[string]string{}, "La sync no está disponible", "", "", http.StatusServiceUnavailable, nil)
		return
	}
	if !h.iniciarSyncPanel() {
		http.Redirect(w, r, urlSyncEstado(returnTo), http.StatusSeeOther)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	go h.ejecutarSyncPanel(ctx)
	http.Redirect(w, r, urlSyncEstado(returnTo), http.StatusSeeOther)
}

func (h *PanelHandler) SyncStatus(w http.ResponseWriter, r *http.Request) {
	returnTo := rutaRetorno(r.URL.Query().Get("return_to"))
	estado := h.tomarEstadoSyncPanel()
	switch {
	case estado.running:
		vista := panelSyncView{
			Title: "Sincronizando CVEs", NavActual: "panel", Verdict: "Sync en curso", CSRF: csrfDe(r),
			ReturnTo: returnTo, SyncRefreshURL: urlSyncEstado(returnTo),
			Ping: mascotaSync(),
		}
		h.render(w, h.syncPage, "layout", vista, http.StatusOK)
	case estado.done && estado.err != nil:
		if errors.Is(estado.err, ErrSyncEnCurso) || errors.Is(estado.err, cvesync.ErrSyncEnCurso) {
			h.renderHome(w, r, nil, panelForm{ReturnTo: returnTo}, map[string]string{}, "", "", "Ya hay una sincronización de CVEs en curso", http.StatusConflict, nil)
			return
		}
		h.renderHome(w, r, nil, panelForm{ReturnTo: returnTo}, map[string]string{}, "La sync falló", estado.err.Error(), "", http.StatusBadGateway, nil)
	case estado.done:
		http.Redirect(w, r, urlConAvisoSync(returnTo, estado.nuevos, estado.stack), http.StatusSeeOther)
	default:
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
	}
}

func (h *PanelHandler) iniciarSyncPanel() bool {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	if h.syncRunning {
		return false
	}
	h.syncRunning = true
	h.syncDone = false
	h.syncErr = nil
	h.syncNuevos = 0
	h.syncNuevosStack = 0
	return true
}

func (h *PanelHandler) finalizarSyncPanel(err error, nuevos, stack int) {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	h.syncRunning = false
	h.syncDone = true
	h.syncErr = err
	h.syncNuevos = nuevos
	h.syncNuevosStack = stack
}

func (h *PanelHandler) tomarEstadoSyncPanel() panelSyncEstado {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	estado := panelSyncEstado{
		running: h.syncRunning,
		done:    h.syncDone,
		err:     h.syncErr,
		nuevos:  h.syncNuevos,
		stack:   h.syncNuevosStack,
	}
	if h.syncDone {
		h.syncDone = false
		h.syncErr = nil
		h.syncNuevos = 0
		h.syncNuevosStack = 0
	}
	return estado
}

func (h *PanelHandler) syncEnCurso() bool {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	return h.syncRunning
}

func (h *PanelHandler) ejecutarSyncPanel(ctx context.Context) {
	defer func() {
		if recuperado := recover(); recuperado != nil {
			slog.Error("panel: pánico en sync", "panic", recuperado)
			h.finalizarSyncPanel(errors.New("error interno de la sincronización"), 0, 0)
		}
	}()
	totalAntes, matchesAntes, okAntes := h.medirPanelSync(ctx)
	_, err := h.Syncer.Run(ctx)
	nuevos, stack := 0, 0
	if err == nil {
		totalDespues, matchesDespues, okDespues := h.medirPanelSync(ctx)
		if okAntes && okDespues {
			if totalDespues > totalAntes {
				nuevos = totalDespues - totalAntes
			}
			if matchesDespues > matchesAntes {
				stack = matchesDespues - matchesAntes
			}
		}
	}
	h.finalizarSyncPanel(err, nuevos, stack)
}

func (h *PanelHandler) medirPanelSync(ctx context.Context) (int, int, bool) {
	if h.Store == nil {
		return 0, 0, false
	}
	cobertura, err := h.Store.CoberturaCVEs(ctx)
	if err != nil {
		return 0, 0, false
	}
	matches, err := h.Store.MatchesPanel(ctx, watchlist.PanelFilter{})
	if err != nil {
		return 0, 0, false
	}
	return cobertura.Total, matches.Total, true
}

// RedirigirWatchlist evita un 405 si el navegador queda en GET /watchlist
// después de un envío fallido.
func (h *PanelHandler) RedirigirWatchlist(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *PanelHandler) renderHome(w http.ResponseWriter, r *http.Request, filtro *watchlist.PanelFilter, form panelForm,
	formErrors map[string]string, errorMsg, errorDetail, aviso string, status int, filtroErr error) {
	if strings.TrimSpace(form.ReturnTo) == "" {
		form.ReturnTo = r.URL.RequestURI()
	} else {
		form.ReturnTo = rutaRetorno(form.ReturnTo)
	}
	if filtro == nil {
		filtro = &watchlist.PanelFilter{}
	}
	if filtroErr != nil {
		vista, err := h.construirHome(r.Context(), watchlist.PanelFilter{}, form.ReturnTo, form, formErrors)
		if err != nil {
			errorMsg, errorDetail, status = "No se pudo leer la base de datos. Revisa que Postgres esté arriba y recarga.", err.Error(), http.StatusInternalServerError
			if vista.Title == "" {
				vista = panelHomeView{
					Title: "Panel de CVEs", Form: form, FormErrors: formErrors,
					ReturnTo: form.ReturnTo, TotalesError: true,
				}
			}
		} else {
			q := r.URL.Query()
			vista.Filtros = panelFiltros{
				Severidad: strings.ToUpper(strings.TrimSpace(q.Get("severidad"))),
				Desde:     strings.TrimSpace(q.Get("desde")),
				Hasta:     strings.TrimSpace(q.Get("hasta")),
			}
			vista.FiltrosActivos = filtrosPanelActivos(vista.Filtros)
			vista.FiltroInvalido = true
			vista.ResultadosCount = ""
			vista.NextCursor = ""
			vista.NextURL = ""
			vista.PreviousURL = ""
			errorMsg, errorDetail = filtroErr.Error(), ""
		}
		vista.CSRF = csrfDe(r)
		vista.NavActual = "panel"
		vista.Error, vista.ErrorDetail, vista.Aviso = errorMsg, h.detalleSeguro(errorDetail), aviso
		h.render(w, h.home, "layout", vista, status)
		return
	}
	vista, err := h.construirHome(r.Context(), *filtro, form.ReturnTo, form, formErrors)
	if err != nil {
		errorMsg, errorDetail, status = "No se pudo leer la base de datos. Revisa que Postgres esté arriba y recarga.", err.Error(), http.StatusInternalServerError
		if vista.Title == "" {
			vista = panelHomeView{
				Title: "Panel de CVEs", Form: form, FormErrors: formErrors,
				ReturnTo: form.ReturnTo, TotalesError: true,
			}
		}
	}
	if form.ErrorForm {
		vista.ErrorFormLink = "#alta"
	}
	vista.CSRF = csrfDe(r)
	vista.NavActual = "panel"
	vista.Error, vista.ErrorDetail, vista.Aviso = errorMsg, h.detalleSeguro(errorDetail), aviso
	h.render(w, h.home, "layout", vista, status)
}

func (h *PanelHandler) construirHomeBase(ctx context.Context, filtro watchlist.PanelFilter, returnTo string,
	form panelForm, formErrors map[string]string) (panelHomeView, *watchlist.SyncRun, error) {
	filtro = watchlist.PrepararPanelFilter(filtro)

	items, err := h.Store.List(ctx)
	if err != nil {
		return panelHomeView{}, nil, err
	}
	cobertura, err := h.Store.CoberturaCVEs(ctx)
	if err != nil {
		return panelHomeView{}, nil, err
	}
	ultima, err := h.Store.UltimaSync(ctx)
	if err != nil {
		return panelHomeView{}, nil, err
	}
	escaneos, err := h.Store.UltimosEscaneos(ctx)
	if err != nil {
		return panelHomeView{}, nil, err
	}
	scanViews, err := h.construirEscaneos(ctx, escaneos)
	if err != nil {
		return panelHomeView{}, nil, err
	}
	actividad, err := h.Store.ActividadReciente(ctx, limiteActividadReciente)
	if err != nil {
		return panelHomeView{}, nil, err
	}

	watchlistView := make([]panelItemView, 0, len(items))
	for _, item := range items {
		total, err := h.Store.ContarMatchesEtiqueta(ctx, item.ID)
		if err != nil {
			return panelHomeView{}, nil, err
		}
		esScan := item.Origin == "scan"
		origen := "manual"
		bajaURL := ""
		if esScan {
			origen = "scan · " + item.Host
		} else {
			bajaURL = "/watchlist/" + url.PathEscape(item.ID) + "/delete?return_to=" + url.QueryEscape(returnTo)
		}
		watchlistView = append(watchlistView, panelItemView{
			ID: item.ID, Label: item.Label, Mode: item.Mode,
			ModeTexto: modoMatchTexto(item.Mode), Matches: total,
			BajaURL: bajaURL, OriginTexto: origen, EsScan: esScan, Host: item.Host,
		})
	}

	vista := panelHomeView{
		Title: "Panel de CVEs", Ocultos: cobertura.SinProducto,
		CVEsSincronizados: cobertura.Total,
		Filtros: panelFiltros{
			Severidad: filtro.Severidad,
			Desde:     h.formatoParamFecha(filtro.Desde),
			Hasta:     h.formatoParamFecha(filtro.Hasta),
		},
		Watchlist: watchlistView,
		Scans:     scanViews,
		Actividad: h.construirActividadView(actividad, time.Now()),
		Form:      form, FormErrors: formErrors, ReturnTo: returnTo,
	}
	if h.PanelSince != nil {
		vista.SinceLabel = h.PanelSince.In(h.Timezone).Format("2006-01-02")
	}
	vista.SyncEnCurso = h.syncEnCurso()
	return vista, ultima, nil
}

func (h *PanelHandler) construirHome(ctx context.Context, filtro watchlist.PanelFilter, returnTo string,
	form panelForm, formErrors map[string]string) (panelHomeView, error) {
	filtro = watchlist.PrepararPanelFilter(filtro)
	vista, ultima, err := h.construirHomeBase(ctx, filtro, returnTo, form, formErrors)
	if err != nil {
		return panelHomeView{}, err
	}
	vista.Verdict = estadoSync(ultima, h.Timezone)
	if vista.SyncEnCurso {
		vista.Verdict = "Sync en curso"
	}
	totales, err := h.Store.MatchesPanel(ctx, watchlist.PanelFilter{})
	if err != nil {
		vista.TotalesError = true
		return vista, err
	}
	aplicarTotales(&vista, totales)
	matches := totales
	if !filtroPanelSinRestricciones(filtro) {
		matches, err = h.Store.MatchesPanel(ctx, filtro)
		if err != nil {
			return vista, err
		}
	}
	vista.NextCursor = siguienteCursorPanel(matches.Items, matches.Total, filtro.Limite, filtro.Cursor)
	if vista.NextCursor != "" {
		vista.NextURL = urlPanelPagina(vista.Filtros, vista.NextCursor)
	}
	if filtro.Cursor != nil {
		anterior := ""
		if filtro.Cursor.Anterior != nil {
			anterior = watchlist.CodificarCursorPanel(*filtro.Cursor.Anterior)
		}
		vista.PreviousURL = urlPanelPagina(vista.Filtros, anterior)
	}

	rows := make([]panelRow, 0, len(matches.Items))
	for i, item := range matches.Items {
		if vista.SinceLabel != "" && vista.DivisorEn == 0 &&
			(item.Fecha == nil || item.Fecha.Before(*h.PanelSince)) {
			vista.DivisorEn = i + 1
		}
		rows = append(rows, h.filaCVE(item, returnTo))
	}
	vista.Rows = rows
	vista.FiltrosActivos = filtrosPanelActivos(vista.Filtros)
	vista.ResultadosCount = textoResultados(len(rows), matches.Total, inicioPaginaPanel(filtro), vista.Filtros)
	return vista, nil
}

func (h *PanelHandler) filaCVE(item watchlist.CVEMatch, returnTo string) panelRow {
	etiquetas := item.Labels
	extra := 0
	if len(etiquetas) > 3 {
		extra = len(etiquetas) - 3
		etiquetas = etiquetas[:3]
	}
	return panelRow{
		CVEID: strings.ToUpper(item.CVEID), Descripcion: item.Descripcion,
		Etiquetas: etiquetas, EtiquetasTitle: strings.Join(item.Labels, ", "),
		EtiquetasExtra: extra,
		SeveridadTexto: severidadTexto(item.Severidad), SeveridadClase: severidadClase(item.Severidad),
		CVSS: formatoCVSS(item.CVSS), CVSSValor: valorCVSS(item.CVSS),
		Fecha: h.formatoFecha(item.Fecha),
		DetalleURL: "/cves/" + url.PathEscape(item.CVEID) +
			"?return_to=" + url.QueryEscape(returnTo),
	}
}

func aplicarTotales(vista *panelHomeView, totales watchlist.MatchResult) {
	vista.Total = totales.Total
	vista.Criticas = totales.Criticas
	vista.Altas = totales.Altas
	vista.Medias = totales.Medias
	vista.Bajas = totales.Bajas
	vista.SinSeveridad = totales.SinSeveridad
	vista.PctCriticas, vista.PctAltas, vista.PctMedias, vista.PctBajas, vista.PctSinSeveridad =
		porcentajesSeveridad(totales)
	vista.CruceParcial = vista.CVEsSincronizados > 0 && vista.Ocultos > 0
	vista.SinCruce = totales.Total == 0 && (len(vista.Watchlist) == 0 ||
		vista.CVEsSincronizados == 0 || vista.Ocultos > 0)
	vista.MensajeCruce = mensajeSinCruce(vista)
	vista.Ping = mascotaResumen(*vista)
}

func mensajeSinCruce(vista *panelHomeView) string {
	switch {
	case vista.CVEsSincronizados == 0 && len(vista.Watchlist) == 0:
		return "Todavía no hay CVEs sincronizados ni etiquetas en tu stack."
	case len(vista.Watchlist) == 0:
		return fmt.Sprintf("Agrega una etiqueta para cruzar tu stack con los %d CVEs sincronizados.",
			vista.CVEsSincronizados)
	case vista.CVEsSincronizados == 0:
		return "Todavía no hay CVEs sincronizados. Prueba «Sincronizar ahora»."
	default:
		return fmt.Sprintf(
			"Ninguno de los %d CVEs sincronizados coincidió con tus etiquetas. Revisa proveedor, producto y aliases.",
			vista.CVEsSincronizados)
	}
}

func filtroPanelSinRestricciones(filtro watchlist.PanelFilter) bool {
	return filtro.Severidad == "" && filtro.Desde == nil && filtro.Hasta == nil && filtro.Cursor == nil
}

func filtrosPanelActivos(filtros panelFiltros) bool {
	return filtros.Severidad != "" || filtros.Desde != "" || filtros.Hasta != ""
}

func textoResultados(mostrados, filtrados, inicio int, filtros panelFiltros) string {
	var texto string
	if inicio > 1 && mostrados > 0 {
		fin := inicio + mostrados - 1
		texto = fmt.Sprintf("Mostrando %d a %d de %d", inicio, fin, filtrados)
	} else {
		texto = fmt.Sprintf("Mostrando %d de %d", mostrados, filtrados)
	}
	partes := descripcionFiltros(filtros)
	if len(partes) == 0 {
		return texto
	}
	return texto + " · " + strings.Join(partes, " · ")
}

func inicioPaginaPanel(filtro watchlist.PanelFilter) int {
	if filtro.Cursor == nil {
		return 1
	}
	offset := filtro.Cursor.Offset
	if offset <= 0 {
		offset = filtro.Limite
	}
	if offset < 0 {
		offset = 0
	}
	return offset + 1
}

func urlPanelPagina(filtros panelFiltros, cursor string) string {
	partes := make([]string, 0, 4)
	if filtros.Severidad != "" {
		partes = append(partes, "severidad="+url.QueryEscape(filtros.Severidad))
	}
	if filtros.Desde != "" {
		partes = append(partes, "desde="+url.QueryEscape(filtros.Desde))
	}
	if filtros.Hasta != "" {
		partes = append(partes, "hasta="+url.QueryEscape(filtros.Hasta))
	}
	if cursor != "" {
		partes = append(partes, "cursor="+url.QueryEscape(cursor))
	}
	if len(partes) == 0 {
		return "/#cves"
	}
	return "/?" + strings.Join(partes, "&") + "#cves"
}

func descripcionFiltros(filtros panelFiltros) []string {
	partes := make([]string, 0, 3)
	if filtros.Severidad != "" {
		partes = append(partes, severidadFiltroTexto(filtros.Severidad))
	}
	switch {
	case filtros.Desde != "" && filtros.Hasta != "":
		partes = append(partes, filtros.Desde+" a "+filtros.Hasta)
	case filtros.Desde != "":
		partes = append(partes, "desde "+filtros.Desde)
	case filtros.Hasta != "":
		partes = append(partes, "hasta "+filtros.Hasta)
	}
	return partes
}

func severidadFiltroTexto(severidad string) string {
	if watchlist.EsSeveridadSinDato(severidad) {
		return "sin severidad"
	}
	switch strings.ToUpper(strings.TrimSpace(severidad)) {
	case "CRITICAL":
		return "críticas"
	case "HIGH":
		return "altas"
	case "MEDIUM":
		return "medias"
	case "LOW":
		return "bajas"
	default:
		return strings.ToLower(strings.TrimSpace(severidad))
	}
}

func (h *PanelHandler) construirEscaneos(ctx context.Context, resumenes []ingest.ScanSummary) ([]panelScanView, error) {
	ahora := time.Now()
	vistas := make([]panelScanView, 0, len(resumenes))
	for _, resumen := range resumenes {
		fuentes, err := h.Store.FuentesHost(ctx, resumen.Host)
		if err != nil {
			return nil, err
		}
		origenes := make([]panelFuenteView, 0, len(fuentes))
		for _, fuente := range fuentes {
			origenes = append(origenes, panelFuenteView{
				Name:  fuente.Name,
				Fecha: fuente.UpdatedAt.In(h.Timezone).Format("2006-01-02"),
			})
		}
		contacto, sinReportar := h.contactoHost(resumen, ahora)
		vistas = append(vistas, panelScanView{
			Host:           resumen.Host,
			Edad:           "Escaneado " + edadRelativa(ahora.Sub(resumen.ScannedAt), h.Timezone),
			UltimoContacto: contacto,
			SinReportar:    sinReportar,
			Mapped:         resumen.Mapped,
			Unmapped:       resumen.Unmapped,
			Sources:        origenes,
		})
	}
	return vistas, nil
}

func (h *PanelHandler) parseFiltros(r *http.Request) (watchlist.PanelFilter, panelFiltros, error) {
	q := r.URL.Query()
	vista := panelFiltros{
		Severidad: strings.ToUpper(strings.TrimSpace(q.Get("severidad"))),
		Desde:     strings.TrimSpace(q.Get("desde")),
		Hasta:     strings.TrimSpace(q.Get("hasta")),
	}
	if vista.Severidad != "" && watchlist.RangoSeveridad(vista.Severidad) == 0 &&
		!watchlist.EsSeveridadSinDato(vista.Severidad) {
		return watchlist.PanelFilter{}, vista,
			fmt.Errorf("Severidad inválida (%q): usa CRITICAL, HIGH, MEDIUM, LOW o SIN_DATO", vista.Severidad)
	}

	desde, err := h.parseFechaPanel(vista.Desde, false)
	if err != nil {
		return watchlist.PanelFilter{}, vista, fmt.Errorf("Desde inválido (%q): %w", vista.Desde, err)
	}
	hasta, err := h.parseFechaPanel(vista.Hasta, true)
	if err != nil {
		return watchlist.PanelFilter{}, vista, fmt.Errorf("Hasta inválido (%q): %w", vista.Hasta, err)
	}
	if desde != nil && hasta != nil && desde.After(*hasta) {
		return watchlist.PanelFilter{}, vista,
			fmt.Errorf("Rango de fechas inválido: desde no puede ser posterior a hasta")
	}
	cursor, err := watchlist.DecodificarCursorPanel(q.Get("cursor"))
	if err != nil {
		return watchlist.PanelFilter{}, vista, fmt.Errorf("Cursor inválido: %w", err)
	}
	return watchlist.PanelFilter{
		Severidad: vista.Severidad, Desde: desde, Hasta: hasta, Cursor: cursor,
		Limite: watchlist.LimitePanel,
	}, vista, nil
}

// parseFechaPanel interpreta fechas de filtro. Una fecha sin hora cubre el día
// completo en la zona del panel; el resto se respeta como instante.
func (h *PanelHandler) parseFechaPanel(raw string, hasta bool) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) == len("2006-01-02") {
		local, err := time.ParseInLocation("2006-01-02", raw, h.Timezone)
		if err != nil {
			return nil, errors.New("Formato no reconocido: usa YYYY-MM-DD o RFC3339")
		}
		anio, mes, dia := local.Date()
		if hasta {
			local = time.Date(anio, mes, dia, 23, 59, 59, 999999999, h.Timezone)
		}
		utc := local.UTC()
		return &utc, nil
	}
	t, err := parseFecha(raw)
	if err != nil {
		return nil, err
	}
	utc := t.UTC()
	return &utc, nil
}

func (h *PanelHandler) formatoFecha(fecha *time.Time) string {
	if fecha == nil {
		return "sin fecha"
	}
	return fecha.In(h.Timezone).Format("2006-01-02")
}

func (h *PanelHandler) formatoParamFecha(fecha *time.Time) string {
	if fecha == nil {
		return ""
	}
	return fecha.In(h.Timezone).Format("2006-01-02")
}

func parseFormPanel(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		var grande *http.MaxBytesError
		if errors.As(err, &grande) {
			http.Error(w, "Formulario demasiado grande", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "Formulario inválido", http.StatusBadRequest)
		return false
	}
	return true
}

func (h *PanelHandler) detalleSeguro(detalle string) string {
	if detalle == "" || h.MostrarDetalleTecnico {
		return detalle
	}
	slog.Warn("panel: detalle técnico ocultado por bind público", "detalle", detalle)
	return ""
}

func (h *PanelHandler) render(w http.ResponseWriter, tmpl *template.Template, nombre string, data any, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := tmpl.ExecuteTemplate(w, nombre, data); err != nil {
		slog.Error("panel: render", "error", err)
	}
}

func siguienteCursorPanel(items []watchlist.CVEMatch, total, limite int, actual *watchlist.PanelCursor) string {
	if len(items) == 0 || len(items) < limite || len(items) >= total {
		return ""
	}
	ultima := items[len(items)-1]
	offset := 0
	if actual != nil {
		offset = actual.Offset
		if offset <= 0 {
			offset = limite
		}
	}
	if offset+len(items) >= total {
		return ""
	}
	siguiente := watchlist.PanelCursor{
		Rank: watchlist.RangoSeveridad(ultima.Severidad), Fecha: ultima.Fecha,
		FechaNula: ultima.Fecha == nil, CVEID: ultima.CVEID,
		Offset: offset + len(items),
	}
	if actual != nil {
		anterior := *actual
		siguiente.Anterior = &anterior
	}
	return watchlist.CodificarCursorPanel(siguiente)
}

func estadoSync(ultima *watchlist.SyncRun, tz *time.Location) string {
	ahora := time.Now()
	switch {
	case ultima == nil:
		return "Nunca se sincronizó"
	case ultima.FinishedAt == nil && time.Since(ultima.StartedAt) < time.Hour:
		return "Sync en curso"
	case ultima.FinishedAt == nil:
		return "La última sync quedó incompleta " + edadRelativa(ahora.Sub(ultima.StartedAt), tz)
	case ultima.Status == "ok":
		return fmt.Sprintf("Última sync %s (%d)",
			edadRelativa(ahora.Sub(ultima.StartedAt), tz), ultima.Items)
	default:
		return "La última sync falló " + edadRelativa(ahora.Sub(ultima.StartedAt), tz)
	}
}

func edadRelativa(d time.Duration, _ *time.Location) string {
	if d < time.Minute {
		return "hace 0 min"
	}
	if d < time.Hour {
		return fmt.Sprintf("hace %d min", int(d.Minutes()))
	}
	if d < 24*time.Hour {
		return fmt.Sprintf("hace %d h", int(d.Hours()))
	}
	return fmt.Sprintf("hace %d días", int(d.Hours()/24))
}

func severidadTexto(severidad string) string {
	switch strings.ToUpper(strings.TrimSpace(severidad)) {
	case "CRITICAL", "CRITICA", "CRÍTICA":
		return "Crítica"
	case "HIGH", "ALTA":
		return "Alta"
	case "MEDIUM", "MEDIA":
		return "Media"
	case "LOW", "BAJA":
		return "Baja"
	default:
		return "Sin severidad"
	}
}

func severidadClase(severidad string) string {
	switch strings.ToUpper(strings.TrimSpace(severidad)) {
	case "CRITICAL", "CRITICA", "CRÍTICA":
		return "sev-critical"
	case "HIGH", "ALTA":
		return "sev-high"
	case "MEDIUM", "MEDIA":
		return "sev-medium"
	case "LOW", "BAJA":
		return "sev-low"
	default:
		return "sev-none"
	}
}

func modoMatchTexto(modo string) string {
	switch modo {
	case watchlist.ModoExact:
		return "coincidencia exacta"
	case watchlist.ModoVendor:
		return "todo el proveedor"
	case watchlist.ModoAlias:
		return "por alias"
	default:
		return modo
	}
}

func formatoCVSS(score *float64) string {
	if score == nil {
		return "—"
	}
	return fmt.Sprintf("%.1f", *score)
}

func valorCVSS(score *float64) float64 {
	if score == nil {
		return 0
	}
	if *score < 0 {
		return 0
	}
	if *score > 10 {
		return 10
	}
	return *score
}

func porcentajesSeveridad(matches watchlist.MatchResult) (int, int, int, int, int) {
	total := matches.Total
	if total <= 0 {
		total = matches.Criticas + matches.Altas + matches.Medias + matches.Bajas + matches.SinSeveridad
	}
	if total <= 0 {
		return 0, 0, 0, 0, 0
	}
	return porcentajeParte(matches.Criticas, total),
		porcentajeParte(matches.Altas, total),
		porcentajeParte(matches.Medias, total),
		porcentajeParte(matches.Bajas, total),
		porcentajeParte(matches.SinSeveridad, total)
}

func porcentajeParte(parte, total int) int {
	if parte <= 0 || total <= 0 {
		return 0
	}
	pct := (parte*100 + total/2) / total
	if pct < 1 {
		return 1
	}
	return pct
}

func explicacionMatch(match watchlist.Match, cpe string) string {
	switch match.Mode {
	case watchlist.ModoExact:
		return fmt.Sprintf("Tu etiqueta %s tiene coincidencia exacta con %s.", match.Label, cpe)
	case watchlist.ModoVendor:
		return fmt.Sprintf("Tu etiqueta %s coincide con todo el proveedor %s.", match.Label, cpe)
	case watchlist.ModoAlias:
		if match.Alias != "" {
			return fmt.Sprintf("Tu etiqueta %s coincide por alias %s con %s.",
				match.Label, match.Alias, cpe)
		}
		return fmt.Sprintf("Tu etiqueta %s coincide por alias con %s.", match.Label, cpe)
	default:
		return fmt.Sprintf("Tu etiqueta %s coincide con %s.", match.Label, cpe)
	}
}

var definicionesMetricasCVSS = []struct {
	clave   string
	nombre  string
	valores map[string]string
}{
	{"AV", "Vector de ataque", map[string]string{"N": "Red", "A": "Adyacente", "L": "Local", "P": "Físico"}},
	{"AC", "Complejidad", map[string]string{"L": "Baja", "H": "Alta"}},
	{"PR", "Privilegios", map[string]string{"N": "Ninguno", "L": "Bajo", "H": "Alto"}},
	{"UI", "Interacción del usuario", map[string]string{"N": "Ninguna", "R": "Requerida"}},
	{"S", "Alcance", map[string]string{"U": "Sin cambios", "C": "Cambia"}},
	{"C", "Confidencialidad", map[string]string{"N": "Nula", "L": "Baja", "H": "Alta"}},
	{"I", "Integridad", map[string]string{"N": "Nula", "L": "Baja", "H": "Alta"}},
	{"A", "Disponibilidad", map[string]string{"N": "Nula", "L": "Baja", "H": "Alta"}},
}

func metricasCVSS(vector string) []panelMetricaView {
	valores := make(map[string]string)
	for _, parte := range strings.Split(strings.TrimSpace(vector), "/") {
		clave, valor, ok := strings.Cut(parte, ":")
		if !ok {
			continue
		}
		valores[strings.ToUpper(strings.TrimSpace(clave))] =
			strings.ToUpper(strings.TrimSpace(valor))
	}
	resultado := make([]panelMetricaView, 0, len(definicionesMetricasCVSS))
	for _, definicion := range definicionesMetricasCVSS {
		valor, ok := valores[definicion.clave]
		if !ok {
			continue
		}
		texto, ok := definicion.valores[valor]
		if !ok {
			continue
		}
		resultado = append(resultado, panelMetricaView{Nombre: definicion.nombre, Valor: texto})
	}
	return resultado
}

// rutaRetorno acepta solo rutas relativas del mismo origen. Cualquier intento
// de open redirect cae en "/".
func rutaRetorno(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.Contains(raw, "\\") {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" {
		return "/"
	}
	return u.RequestURI()
}

func rutaRetornoCves(raw string) string {
	base := rutaRetorno(raw)
	if i := strings.Index(base, "#"); i >= 0 {
		base = base[:i]
	}
	return base + "#cves"
}

func detalleValidacion(err error) string {
	raw := strings.TrimSpace(err.Error())
	prefijo := watchlist.ErrValidacion.Error() + ": "
	return mayusculaInicial(strings.TrimPrefix(raw, prefijo))
}

func erroresAlta(err error) map[string]string {
	if errors.Is(err, watchlist.ErrEtiquetaDuplicada) {
		return map[string]string{"label": "Ya tienes una etiqueta con ese nombre"}
	}
	detalle := detalleValidacion(err)
	if detalle == "" {
		return map[string]string{"label": "Revisa la etiqueta y los datos del ítem"}
	}
	minuscula := strings.ToLower(detalle)
	switch {
	case strings.Contains(minuscula, "se requiere proveedor"):
		return map[string]string{"campos": detalle}
	case strings.Contains(minuscula, "aliases"):
		return map[string]string{"aliases": detalle}
	default:
		return map[string]string{"label": detalle}
	}
}

func campoEnfocarAlta(errores map[string]string) string {
	for _, campo := range []string{"label", "campos", "vendor", "product", "aliases"} {
		if errores[campo] != "" {
			if campo == "campos" {
				return "vendor"
			}
			return campo
		}
	}
	return "label"
}

func primerErrorAlta(errores map[string]string) string {
	for _, campo := range []string{"label", "campos", "vendor", "product", "aliases"} {
		if mensaje := errores[campo]; mensaje != "" {
			return mensaje
		}
	}
	return "Revisa la etiqueta y los datos del ítem"
}

func plural(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func mayusculaInicial(value string) string {
	if value == "" {
		return value
	}
	runes := []rune(value)
	runes[0] = unicode.ToUpper(runes[0])
	return string(runes)
}

func urlConAvisoSync(returnTo string, nuevos, stack int) string {
	u, err := url.Parse(returnTo)
	if err != nil {
		return fmt.Sprintf("/?aviso=sync-ok&nuevos=%d&stack=%d", nuevos, stack)
	}
	q := u.Query()
	q.Set("aviso", "sync-ok")
	q.Set("nuevos", strconv.Itoa(nuevos))
	q.Set("stack", strconv.Itoa(stack))
	u.RawQuery = q.Encode()
	return u.String()
}

func urlSyncEstado(returnTo string) string {
	q := url.Values{}
	q.Set("return_to", returnTo)
	return "/panel/sync?" + q.Encode()
}

func urlConAvisoEtiqueta(returnTo, etiqueta string, coincidencias int) string {
	u, err := url.Parse(returnTo)
	if err != nil {
		return "/?aviso=etiqueta-agregada"
	}
	q := u.Query()
	q.Set("aviso", "etiqueta-agregada")
	q.Set("etiqueta", watchlist.Normalizar(etiqueta))
	q.Set("matches", strconv.Itoa(coincidencias))
	u.RawQuery = q.Encode()
	return u.String()
}

func avisoDePanel(q url.Values) string {
	switch q.Get("aviso") {
	case "sync-ok":
		nuevos, errNuevos := strconv.Atoi(q.Get("nuevos"))
		stack, errStack := strconv.Atoi(q.Get("stack"))
		if errNuevos == nil && errStack == nil && nuevos >= 0 && stack >= 0 {
			return fmt.Sprintf("Sincronización de CVEs completada: %d %s · %d %s en tu stack",
				nuevos, plural(nuevos, "nuevo", "nuevos"),
				stack, plural(stack, "nuevo", "nuevos"))
		}
		return "Sincronización de CVEs completada"
	case "etiqueta-agregada":
		etiqueta := strings.TrimSpace(q.Get("etiqueta"))
		if etiqueta == "" {
			return "Etiqueta agregada"
		}
		if n, err := strconv.Atoi(q.Get("matches")); err == nil && n > 0 {
			if n == 1 {
				return fmt.Sprintf("Agregaste %s · 1 CVE coincide", etiqueta)
			}
			return fmt.Sprintf("Agregaste %s · %d CVEs coinciden", etiqueta, n)
		}
		return fmt.Sprintf("Agregaste %s · todavía no hay CVEs para ese producto", etiqueta)
	default:
		return ""
	}
}
