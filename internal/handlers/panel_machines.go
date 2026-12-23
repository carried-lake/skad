package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/watchlist"
)

type panelMaquinasView struct {
	Title       string
	NavActual   string
	CSRF        string
	EsLogin     bool
	Error       string
	ErrorDetail string
	Aviso       string
	Maquinas    []panelMaquinaFilaView
}

type panelMaquinaFilaView struct {
	Host          string
	URL           string
	SO            string
	UltimoEscaneo string
	Mapped        int
	Unmapped      int
	CVEsTexto     string
}

// Maquinas lista los hosts escaneados con el último escaneo de cada uno.
func (h *PanelHandler) Maquinas(w http.ResponseWriter, r *http.Request) {
	resumenes, err := h.Store.UltimosEscaneos(r.Context())
	if err != nil {
		h.renderMaquinasError(w, r, "No se pudo leer la base de datos. Revisa que Postgres esté arriba y recarga.", err)
		return
	}
	ordenados := append([]ingest.ScanSummary(nil), resumenes...)
	sort.SliceStable(ordenados, func(i, j int) bool {
		if !ordenados[i].ScannedAt.Equal(ordenados[j].ScannedAt) {
			return ordenados[i].ScannedAt.After(ordenados[j].ScannedAt)
		}
		return ordenados[i].Host < ordenados[j].Host
	})

	ahora := time.Now()
	filas := make([]panelMaquinaFilaView, 0, len(ordenados))
	for _, resumen := range ordenados {
		cvesTexto, err := h.textoMaquina(r.Context(), resumen)
		if err != nil {
			h.renderMaquinasError(w, r, "No se pudo leer la base de datos. Revisa que Postgres esté arriba y recarga.", err)
			return
		}
		ultimo := h.formatoFechaHora(resumen.ScannedAt) + " · " +
			edadRelativa(ahora.Sub(resumen.ScannedAt), h.Timezone)
		filas = append(filas, panelMaquinaFilaView{
			Host: resumen.Host, URL: "/maquinas/" + resumen.Host,
			SO: resumenSOTexto(resumen), UltimoEscaneo: ultimo,
			Mapped: resumen.Mapped, Unmapped: resumen.Unmapped,
			CVEsTexto: cvesTexto,
		})
	}

	vista := panelMaquinasView{
		Title: "Máquinas", NavActual: "maquinas", Maquinas: filas,
		CSRF: csrfDe(r),
	}
	h.render(w, h.maquinas, "layout", vista, http.StatusOK)
}

func (h *PanelHandler) renderMaquinasError(w http.ResponseWriter, r *http.Request,
	mensaje string, err error) {
	vista := panelMaquinasView{
		Title: "Máquinas", NavActual: "maquinas", CSRF: csrfDe(r),
		Error: mensaje, ErrorDetail: err.Error(),
	}
	h.render(w, h.maquinas, "layout", vista, http.StatusInternalServerError)
}

func resumenSOTexto(resumen ingest.ScanSummary) string {
	nombre := strings.TrimSpace(resumen.OSName)
	version := strings.TrimSpace(resumen.OSVersion)
	partes := make([]string, 0, 2)
	if nombre != "" {
		partes = append(partes, nombre)
	}
	if version != "" {
		partes = append(partes, version)
	}
	if len(partes) == 0 {
		return "SO no informado"
	}
	return strings.Join(partes, " ")
}

func (h *PanelHandler) textoMaquina(ctx context.Context, resumen ingest.ScanSummary) (string, error) {
	if resumen.ContractVersion >= 3 {
		hallazgos, err := h.Store.HallazgosHost(ctx, resumen.Host)
		if err != nil {
			return "", err
		}
		return textoConteoHallazgos(hallazgos), nil
	}
	matches, err := h.Store.MatchesPanel(ctx, watchlist.PanelFilter{Host: resumen.Host})
	if err != nil {
		return "", err
	}
	return textoConteoCVEs(matches), nil
}

func textoConteoCVEs(matches watchlist.MatchResult) string {
	return fmt.Sprintf("%d %s · %d %s · %d %s",
		matches.Total, plural(matches.Total, "CVE", "CVEs"),
		matches.Criticas, plural(matches.Criticas, "crítica", "críticas"),
		matches.Altas, plural(matches.Altas, "alta", "altas"))
}

func textoConteoHallazgos(hallazgos []ingest.Finding) string {
	criticas, altas := 0, 0
	for _, finding := range hallazgos {
		switch priority.ParseSeverity(finding.Severity) {
		case priority.SeverityCritica:
			criticas++
		case priority.SeverityAlta:
			altas++
		}
	}
	return fmt.Sprintf("%d %s · %d %s · %d %s",
		len(hallazgos), plural(len(hallazgos), "hallazgo", "hallazgos"),
		criticas, plural(criticas, "crítica", "críticas"),
		altas, plural(altas, "alta", "altas"))
}

func (h *PanelHandler) formatoFechaHora(fecha time.Time) string {
	return fecha.In(h.Timezone).Format("2006-01-02 15:04")
}

type panelMaquinaView struct {
	Title           string
	NavActual       string
	CSRF            string
	EsLogin         bool
	Error           string
	ErrorDetail     string
	Aviso           string
	NoEncontrado    bool
	Host            string
	SO              string
	FamiliaBackend  string
	Build           string
	Arquitectura    string
	UltimoEscaneo   string
	Mapped          int
	Unmapped        int
	Fuentes         []panelFuenteView
	Tecnologias     []panelTecnologiaView
	EsV3            bool
	Hallazgos       []panelHallazgoView
	CVEs            []panelRow
	ResultadosCount string
	NextURL         string
	PreviousURL     string
}

type panelHallazgoView struct {
	CVEID          string
	Servicio       string
	Version        string
	FixedVersion   string
	SeveridadTexto string
	SeveridadClase string
	Evidencia      string
}

type panelTecnologiaView struct {
	Nombre   string
	Tipo     string
	Version  string
	Producto string
	CPE      string
}

// Maquina muestra el detalle de un host escaneado.
func (h *PanelHandler) Maquina(w http.ResponseWriter, r *http.Request) {
	host, err := ingest.NormalizarHost(r.PathValue("host"))
	if err != nil {
		h.renderMaquinaNoEncontrada(w, r)
		return
	}
	detalle, err := h.Store.DetalleMaquina(r.Context(), host)
	if errors.Is(err, ingest.ErrHostNoEncontrado) {
		h.renderMaquinaNoEncontrada(w, r)
		return
	}
	if err != nil {
		h.renderMaquinaError(w, r, host, err)
		return
	}
	fuentes, err := h.Store.FuentesHost(r.Context(), host)
	if err != nil {
		h.renderMaquinaError(w, r, host, err)
		return
	}
	vista := h.construirMaquinaVista(r, host, detalle, fuentes)
	if detalle.ContractVersion >= 3 {
		hallazgos, err := h.Store.HallazgosHost(r.Context(), host)
		if err != nil {
			h.renderMaquinaError(w, r, host, err)
			return
		}
		vista.EsV3 = true
		vista.Hallazgos = construirHallazgosVista(hallazgos)
		vista.ResultadosCount = textoConteoHallazgos(hallazgos)
		h.render(w, h.maquina, "layout", vista, http.StatusOK)
		return
	}
	cursor, err := watchlist.DecodificarCursorPanel(r.URL.Query().Get("cursor"))
	if err != nil {
		h.renderMaquinaCursorInvalido(w, r, host, err)
		return
	}
	filtro := watchlist.PanelFilter{
		Host: host, Cursor: cursor, Limite: watchlist.LimitePanel,
	}
	matches, err := h.Store.MatchesPanel(r.Context(), filtro)
	if err != nil {
		h.renderMaquinaError(w, r, host, err)
		return
	}

	h.aplicarCVEsMaquina(&vista, r, host, matches, filtro)
	h.render(w, h.maquina, "layout", vista, http.StatusOK)
}

func construirHallazgosVista(hallazgos []ingest.Finding) []panelHallazgoView {
	ordenados := append([]ingest.Finding(nil), hallazgos...)
	sort.SliceStable(ordenados, func(i, j int) bool {
		si := priority.ParseSeverity(ordenados[i].Severity)
		sj := priority.ParseSeverity(ordenados[j].Severity)
		if si != sj {
			return si > sj
		}
		if ordenados[i].CVEID != ordenados[j].CVEID {
			return ordenados[i].CVEID < ordenados[j].CVEID
		}
		if ordenados[i].Service != ordenados[j].Service {
			return ordenados[i].Service < ordenados[j].Service
		}
		return ordenados[i].Key < ordenados[j].Key
	})
	vistas := make([]panelHallazgoView, 0, len(ordenados))
	for _, finding := range ordenados {
		vistas = append(vistas, panelHallazgoView{
			CVEID:          finding.CVEID,
			Servicio:       valorODash(finding.Service),
			Version:        valorODash(finding.Version),
			FixedVersion:   valorODash(finding.FixedVersion),
			SeveridadTexto: severidadTexto(finding.Severity),
			SeveridadClase: severidadClase(finding.Severity),
			Evidencia:      finding.Evidence,
		})
	}
	return vistas
}

func (h *PanelHandler) aplicarCVEsMaquina(vista *panelMaquinaView, r *http.Request,
	host string, matches watchlist.MatchResult, filtro watchlist.PanelFilter) {
	returnTo := r.URL.RequestURI()
	filas := make([]panelRow, 0, len(matches.Items))
	for _, item := range matches.Items {
		filas = append(filas, h.filaCVE(item, returnTo))
	}
	vista.CVEs = filas
	vista.ResultadosCount = textoResultados(len(filas), matches.Total,
		inicioPaginaPanel(filtro), panelFiltros{})
	if siguiente := siguienteCursorPanel(matches.Items, matches.Total,
		watchlist.LimitePanel, filtro.Cursor); siguiente != "" {
		vista.NextURL = urlMaquinaPagina(host, siguiente)
	}
	if filtro.Cursor != nil {
		anterior := ""
		if filtro.Cursor.Anterior != nil {
			anterior = watchlist.CodificarCursorPanel(*filtro.Cursor.Anterior)
		}
		vista.PreviousURL = urlMaquinaPagina(host, anterior)
	}
}

func urlMaquinaPagina(host, cursor string) string {
	base := "/maquinas/" + url.PathEscape(host)
	if cursor == "" {
		return base
	}
	return base + "?cursor=" + url.QueryEscape(cursor)
}

func (h *PanelHandler) renderMaquinaCursorInvalido(w http.ResponseWriter, r *http.Request,
	host string, err error) {
	vista := panelMaquinaView{
		Title: host, NavActual: "maquinas", CSRF: csrfDe(r), Host: host,
		Error: fmt.Sprintf("Cursor inválido: %v", err),
	}
	h.render(w, h.maquina, "layout", vista, http.StatusBadRequest)
}

func (h *PanelHandler) construirMaquinaVista(r *http.Request, host string,
	detalle ingest.ScanDetail, fuentes []ingest.Source) panelMaquinaView {
	fuenteViews := make([]panelFuenteView, 0, len(fuentes))
	for _, fuente := range fuentes {
		fuenteViews = append(fuenteViews, panelFuenteView{
			Name:  fuente.Name,
			Fecha: fuente.UpdatedAt.In(h.Timezone).Format("2006-01-02"),
		})
	}
	tecnologias := make([]panelTecnologiaView, 0, len(detalle.Services))
	for _, service := range detalle.Services {
		cpe := "Sin mapear"
		if service.CPE != nil {
			cpe = service.CPE.Vendor + "/" + service.CPE.Product
		}
		tecnologias = append(tecnologias, panelTecnologiaView{
			Nombre: service.Name, Tipo: valorODash(service.Kind),
			Version: valorODash(service.Version), Producto: valorODash(service.Product),
			CPE: cpe,
		})
	}
	ahora := time.Now()
	return panelMaquinaView{
		Title: host, NavActual: "maquinas", CSRF: csrfDe(r),
		Host: host, SO: resumenSOTexto(detalle.ScanSummary),
		FamiliaBackend: familiaBackendTexto(detalle.ScanSummary),
		Build:          valorODash(detalle.OSBuild),
		Arquitectura:   valorODash(detalle.OSArchitecture),
		UltimoEscaneo: h.formatoFechaHora(detalle.ScannedAt) + " · " +
			edadRelativa(ahora.Sub(detalle.ScannedAt), h.Timezone),
		Mapped: detalle.Mapped, Unmapped: detalle.Unmapped,
		Fuentes: fuenteViews, Tecnologias: tecnologias,
	}
}

func (h *PanelHandler) renderMaquinaNoEncontrada(w http.ResponseWriter, r *http.Request) {
	vista := panelMaquinaView{
		Title: "Máquina no encontrada", NavActual: "maquinas", CSRF: csrfDe(r),
		NoEncontrado: true,
	}
	h.render(w, h.maquina, "layout", vista, http.StatusNotFound)
}

func (h *PanelHandler) renderMaquinaError(w http.ResponseWriter, r *http.Request,
	host string, err error) {
	vista := panelMaquinaView{
		Title: host, NavActual: "maquinas", CSRF: csrfDe(r), Host: host,
		Error:       "No se pudo leer la base de datos. Revisa que Postgres esté arriba y recarga.",
		ErrorDetail: err.Error(),
	}
	h.render(w, h.maquina, "layout", vista, http.StatusInternalServerError)
}

func familiaBackendTexto(resumen ingest.ScanSummary) string {
	partes := make([]string, 0, 2)
	if distro := strings.TrimSpace(resumen.Distro); distro != "" {
		partes = append(partes, distro)
	}
	if backend := strings.TrimSpace(resumen.PackageBackend); backend != "" {
		partes = append(partes, backend)
	}
	if len(partes) == 0 {
		return "—"
	}
	return strings.Join(partes, "/")
}

func valorODash(valor string) string {
	valor = strings.TrimSpace(valor)
	if valor == "" {
		return "—"
	}
	return valor
}
