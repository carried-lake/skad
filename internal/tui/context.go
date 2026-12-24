package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/fabian/skad/internal/cvecontext"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/voz"
)

// ContextLoader carga el contexto externo de un CVE. Se inyecta por Options
// para poder testear la TUI sin red.
type ContextLoader interface {
	LoadHN(ctx context.Context, cveID string) (cvecontext.HNResult, error)
	LoadNVD(ctx context.Context, cveID string) (cvecontext.NVDResult, error)
}

// contextState guarda el resultado y el estado de cada fuente por CVE.
type contextState struct {
	hn         cvecontext.HNResult
	nvd        cvecontext.NVDResult
	hnLoading  bool
	nvdLoading bool
	hnErr      error
	nvdErr     error
}

type contextMsg struct {
	seq    int
	cveID  string
	source string
	hn     cvecontext.HNResult
	nvd    cvecontext.NVDResult
	err    error
}

// requestContext cancela la carga anterior y pide ambas fuentes en paralelo.
func (m Model) requestContext() (Model, tea.Cmd) {
	if m.opts.Context == nil {
		return m, nil
	}
	candidate, ok := m.selectedCandidate()
	if !ok || candidate.CVEID == "" {
		return m.cancelContext(), nil
	}
	cveID := candidate.CVEID

	if m.contextCancel != nil {
		m.contextCancel()
	}
	m.contextSeq++
	seq := m.contextSeq
	ctx, cancel := context.WithCancel(m.ctx)
	m.contextCancel = cancel
	if m.res != nil {
		m.res.cancel = cancel
	}

	m = m.setContextState(cveID, contextState{hnLoading: true, nvdLoading: true})
	return m, tea.Batch(
		contextHNCmd(ctx, m.opts.Context, seq, cveID),
		contextNVDCmd(ctx, m.opts.Context, seq, cveID),
	)
}

func contextHNCmd(ctx context.Context, loader ContextLoader, seq int, cveID string) tea.Cmd {
	return func() tea.Msg {
		result, err := loader.LoadHN(ctx, cveID)
		return contextMsg{seq: seq, cveID: cveID, source: "hn", hn: result, err: err}
	}
}

func contextNVDCmd(ctx context.Context, loader ContextLoader, seq int, cveID string) tea.Cmd {
	return func() tea.Msg {
		result, err := loader.LoadNVD(ctx, cveID)
		return contextMsg{seq: seq, cveID: cveID, source: "nvd", nvd: result, err: err}
	}
}

// cancelContext aborta la carga vigente, por ejemplo al pasar a un hallazgo
// sin CVE, e invalida sus respuestas.
func (m Model) cancelContext() Model {
	if m.contextCancel == nil {
		return m
	}
	m.contextCancel()
	m.contextCancel = nil
	m.contextSeq++
	return m
}

// setContextState copia el mapa para conservar la pureza de Update.
func (m Model) setContextState(cveID string, state contextState) Model {
	contexts := make(map[string]contextState, len(m.contexts)+1)
	for key, value := range m.contexts {
		contexts[key] = value
	}
	contexts[cveID] = state
	m.contexts = contexts
	return m
}

func (m Model) applyContext(msg contextMsg) Model {
	state := m.contexts[msg.cveID]
	switch msg.source {
	case "hn":
		state.hnLoading = false
		state.hn = msg.hn
		state.hnErr = msg.err
	case "nvd":
		state.nvdLoading = false
		state.nvd = msg.nvd
		state.nvdErr = msg.err
	}
	return m.setContextState(msg.cveID, state)
}

// handleContextMsg descarta respuestas de secuencias o selecciones anteriores.
func (m Model) handleContextMsg(msg contextMsg) (Model, tea.Cmd) {
	if msg.seq != m.contextSeq {
		return m, nil
	}
	candidate, ok := m.selectedCandidate()
	if !ok || candidate.CVEID != msg.cveID {
		return m, nil
	}
	return m.applyContext(msg), nil
}

// movePriorityWithContext pide el contexto solo si el hallazgo cambió.
func (m Model) movePriorityWithContext(delta int) (Model, tea.Cmd) {
	before, hadBefore := m.selectedCandidate()
	m = m.movePriority(delta)
	after, hasAfter := m.selectedCandidate()
	if !hasAfter || (hadBefore && after.Key == before.Key) {
		return m, nil
	}
	return m.requestContext()
}

func fechaCorta(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.Format("2006-01-02")
}

func (m Model) estadoFuente(nombre string) voz.EstadoFuente {
	for _, source := range m.sources {
		if source.Name != nombre {
			continue
		}
		if source.State != "" {
			return voz.EstadoFuente(source.State)
		}
		return voz.Vigente
	}
	return voz.Caida
}

func (m Model) estadoHN(state contextState) voz.EstadoFuente {
	if m.opts.Context == nil || state.hnErr != nil {
		return voz.Caida
	}
	if state.hnLoading {
		return voz.Cargando
	}
	if state.hn.Status != "" {
		return voz.EstadoFuente(state.hn.Status)
	}
	return voz.Vigente
}

func (m Model) estadoNVD(state contextState) voz.EstadoFuente {
	if m.opts.Context == nil || state.nvdErr != nil {
		return voz.Caida
	}
	if state.nvdLoading {
		return voz.Cargando
	}
	if state.nvd.Status != "" {
		return voz.EstadoFuente(state.nvd.Status)
	}
	return voz.Vigente
}

func (m Model) ambitoEscucha(producto string, candidate priority.Candidate) string {
	rank := map[string]int{"": 0, "loopback": 1, "red": 2, "todas": 3}
	scope := ""
	for _, service := range m.services {
		if !strings.EqualFold(strings.TrimSpace(service.Product), strings.TrimSpace(producto)) {
			continue
		}
		for _, listening := range service.Listening {
			value := strings.ToLower(strings.TrimSpace(listening.Scope))
			if rank[value] > rank[scope] {
				scope = value
			}
		}
	}
	if scope == "" {
		if idx := strings.LastIndex(candidate.Port, "/"); idx >= 0 {
			value := strings.ToLower(strings.TrimSpace(candidate.Port[idx+1:]))
			if rank[value] > 0 {
				scope = value
			}
		}
	}
	if scope == "" && candidate.Exposed {
		scope = "red"
	}
	return scope
}

func (m Model) interpretacionSeleccion() (voz.Interpretacion, bool) {
	ev, ok := m.evidenciaSeleccion()
	if !ok {
		return voz.Interpretacion{}, false
	}
	return voz.Interpretar(ev), true
}

func (m Model) evidenciaSeleccion() (voz.Evidencia, bool) {
	candidate, ok := m.selectedCandidate()
	if !ok || candidate.CVEID == "" {
		return voz.Evidencia{}, false
	}
	state, hasState := m.contexts[candidate.CVEID]
	if !hasState && m.opts.Context != nil {
		state = contextState{hnLoading: true, nvdLoading: true}
	}

	ev := voz.Evidencia{
		CVEID:        candidate.CVEID,
		Severidad:    candidate.Severity,
		Producto:     candidate.Service,
		FechaEscaneo: fechaCorta(m.scannedAt),
		Escucha:      m.ambitoEscucha(candidate.Service, candidate),
		Afecta:       candidate.Status == "" || strings.EqualFold(candidate.Status, "afecta"),
		FixedVersion: candidate.FixedVersion,

		KEVFuente:    m.estadoFuente("kev"),
		KEV:          candidate.KEV,
		KEVFechaAlta: candidate.KEVDateAdded,

		CSIRTFuente: m.estadoFuente("csirt"),
		EPSSFuente:  m.estadoFuente("epss"),
		EPSS:        candidate.EPSS,

		HNFuente:  m.estadoHN(state),
		NVDFuente: m.estadoNVD(state),
	}

	for _, source := range m.sources {
		switch source.Name {
		case "kev":
			ev.KEVFecha = fechaCorta(source.UpdatedAt)
		case "csirt":
			ev.CSIRTFecha = fechaCorta(source.UpdatedAt)
		case "epss":
			ev.EPSSFecha = fechaCorta(source.UpdatedAt)
		}
	}
	if len(candidate.Alerts) > 0 {
		alert := candidate.Alerts[0]
		ev.CSIRT = &voz.AlertaCSIRT{
			Code: alert.Code, Title: alert.Title, Date: alert.Date, URL: alert.URL,
		}
	}
	ev.HNMenciones = len(state.hn.Mentions)
	ev.HNFecha = fechaCorta(state.hn.UpdatedAt)
	if ev.HNFecha == "" && len(state.hn.Mentions) > 0 {
		ev.HNFecha = state.hn.Mentions[0].Date
	}
	ev.NVDFecha = fechaCorta(state.nvd.UpdatedAt)
	ev.ProveedorConocido = state.nvd.VendorAdvisoryKnown
	ev.Proveedor = state.nvd.VendorAdvisory
	ev.ProveedorURL = state.nvd.VendorAdvisoryURL
	if !ev.ProveedorConocido && len(state.nvd.References) > 0 {
		ev.ProveedorConocido = true
		for _, ref := range state.nvd.References {
			for _, tag := range ref.Tags {
				if strings.EqualFold(strings.TrimSpace(tag), "Vendor Advisory") {
					ev.Proveedor = true
					if ev.ProveedorURL == "" {
						ev.ProveedorURL = ref.URL
					}
				}
			}
		}
	}
	ev.TextoAdvertencia = state.hn.Warning + " " + state.nvd.Warning
	return ev, true
}

func etiquetaClave(clave voz.Clave) string {
	switch clave {
	case voz.ClaveExpuesto:
		return "Expuesto en este host"
	case voz.ClaveActualizacion:
		return "Actualización disponible"
	case voz.ClaveKEV:
		return "En KEV"
	case voz.ClaveAlertaCSIRT:
		return "Alerta CSIRT"
	case voz.ClaveReferenciaProveedor:
		return "Referencia del proveedor"
	case voz.ClaveEPSS:
		return "EPSS"
	case voz.ClaveMencionHN:
		return "Mencionado en HN"
	default:
		return string(clave)
	}
}

func etiquetaEstado(estado voz.Estado) string {
	switch estado {
	case voz.Si:
		return "sí"
	case voz.No:
		return "no"
	case voz.SinDatos:
		return "sin datos"
	case voz.DatoAntiguo:
		return "dato antiguo"
	default:
		return string(estado)
	}
}

func etiquetaTipo(tipo voz.Tipo) string {
	switch tipo {
	case voz.HechoLocal:
		return "hecho local"
	case voz.Hecho:
		return "hecho"
	case voz.Oficial:
		return "oficial"
	case voz.Senal:
		return "señal"
	case voz.Comunidad:
		return "comunidad"
	default:
		return strings.ReplaceAll(string(tipo), "_", " ")
	}
}

func etiquetaTipoCorto(tipo voz.Tipo) string {
	if tipo == voz.HechoLocal {
		return "local"
	}
	return etiquetaTipo(tipo)
}

func estiloTipoVoz(tipo voz.Tipo) lipgloss.Style {
	switch tipo {
	case voz.HechoLocal:
		return styleInfo
	case voz.Senal:
		return styleSignal
	case voz.Comunidad:
		return styleCommunity
	default:
		return styleOfficial
	}
}

type fragmentoVoz struct {
	texto  string
	estilo lipgloss.Style
}

// envolverFragmentos envuelve palabras con estilos respetando el ancho visual.
func envolverFragmentos(fragmentos []fragmentoVoz, ancho, sangria int) []string {
	if ancho < 1 {
		ancho = 1
	}
	type palabra struct {
		texto  string
		estilo lipgloss.Style
	}
	var palabras []palabra
	for _, fragmento := range fragmentos {
		for _, parte := range strings.Fields(fragmento.texto) {
			palabras = append(palabras, palabra{texto: parte, estilo: fragmento.estilo})
		}
	}
	if len(palabras) == 0 {
		return nil
	}

	lineas := make([]string, 0, 2)
	var linea strings.Builder
	usado := 0
	tienePalabra := false
	cerrar := func() {
		if tienePalabra {
			lineas = append(lineas, linea.String())
		}
		linea.Reset()
		usado = 0
		tienePalabra = false
	}
	for _, palabra := range palabras {
		limite := ancho - sangria
		if limite < 1 {
			limite = ancho
			sangria = 0
		}
		texto := palabra.texto
		anchoPalabra := ansi.StringWidth(texto)
		if anchoPalabra > limite {
			texto = ansi.Truncate(texto, limite, "…")
			anchoPalabra = ansi.StringWidth(texto)
		}
		if tienePalabra && usado+1+anchoPalabra > ancho {
			cerrar()
		}
		if !tienePalabra {
			if sangria > 0 && sangria < ancho {
				linea.WriteString(strings.Repeat(" ", sangria))
				usado = sangria
			}
			linea.WriteString(palabra.estilo.Render(texto))
			usado += anchoPalabra
			tienePalabra = true
			continue
		}
		linea.WriteString(" ")
		linea.WriteString(palabra.estilo.Render(texto))
		usado += 1 + anchoPalabra
	}
	cerrar()
	return lineas
}

func metaVoz(a voz.Afirmacion) (string, lipgloss.Style, string, lipgloss.Style) {
	switch a.Estado {
	case "":
		return "…", styleMuted, "consultando…", styleMuted
	case voz.SinDatos:
		return "?", styleMuted, "sin datos", styleMuted
	case voz.DatoAntiguo:
		return "!", styleWarning, "dato antiguo", styleWarning
	}
	estado := etiquetaEstado(a.Estado)
	if a.Estado == voz.Si {
		estado = "SÍ"
	}
	switch a.Clave {
	case voz.ClaveExpuesto:
		if a.Estado == voz.Si {
			if valor := strings.TrimSpace(a.Valor); valor != "" {
				estado += " (" + valor + ")"
			}
			return "▲", styleDanger, estado, styleDanger
		}
		return "○", styleOK, estado, styleOK
	case voz.ClaveActualizacion:
		if a.Estado == voz.Si {
			return "✔", styleOK, estado, styleOK
		}
		return "○", styleOK, estado, styleOK
	case voz.ClaveKEV, voz.ClaveAlertaCSIRT:
		if a.Estado == voz.Si {
			return "▲", styleDanger, estado, styleDanger
		}
		return "○", styleOK, estado, styleOK
	case voz.ClaveReferenciaProveedor:
		if a.Estado == voz.Si {
			return "●", styleOfficial, estado, styleOfficial
		}
		return "○", styleMuted, estado, styleMuted
	case voz.ClaveEPSS:
		if a.Estado == voz.Si && strings.TrimSpace(a.Valor) != "" {
			estado = strings.TrimSpace(a.Valor)
		}
		return "◆", styleWarning, estado, styleWarning
	case voz.ClaveMencionHN:
		if a.Estado == voz.Si {
			if valor := strings.TrimSpace(a.Valor); valor != "" {
				estado += " (" + valor + ")"
			}
			return "●", styleCommunity, estado, styleCommunity
		}
		return "○", styleMuted, estado, styleMuted
	default:
		return "○", styleText, estado, styleText
	}
}

func detalleVoz(a voz.Afirmacion, width int) []string {
	valor := strings.TrimSpace(a.Valor)
	if valor == "" {
		return nil
	}
	detalle := valor
	switch a.Clave {
	case voz.ClaveExpuesto:
		if a.Estado == voz.Si {
			return nil
		}
	case voz.ClaveEPSS:
		if a.Estado == voz.Si {
			return nil
		}
	case voz.ClaveMencionHN:
		if a.Estado == voz.Si {
			return nil
		}
		detalle += " menciones"
	case voz.ClaveKEV:
		detalle = "alta " + valor
	}
	lineas := wrapText(detalle, max(width-2, 1))
	for i := range lineas {
		lineas[i] = styleMuted.Render("  " + lineas[i])
	}
	return lineas
}

func (m Model) voiceLines(a voz.Afirmacion, width int) []string {
	label := etiquetaClave(a.Clave)
	simbolo, estiloSimbolo, estadoTexto, estiloEstado := metaVoz(a)
	estiloTipo := estiloTipoVoz(a.Tipo)
	fuente := strings.TrimSpace(a.Fuente.Nombre)
	fecha := strings.TrimSpace(a.Fuente.Fecha)

	if width >= 60 {
		labelW := 24
		if width >= 64 {
			labelW = 28
		}
		estado := truncate(estadoTexto, 13)
		tipo := truncate(etiquetaTipoCorto(a.Tipo), 11)
		linea := estiloSimbolo.Render(padRight(simbolo, 2)) +
			styleText.Render(padRight(truncate(label, labelW), labelW)) +
			estiloEstado.Bold(true).Render(padRight(estado, 13)) +
			estiloTipo.Render(padRight(tipo, 11)) +
			styleMuted.Render(fecha)
		return append([]string{linea}, detalleVoz(a, width)...)
	}

	plain1 := simbolo + " " + label + ": " + estadoTexto
	var lineas []string
	if ansi.StringWidth(plain1) <= width {
		lineas = append(lineas, estiloSimbolo.Render(simbolo)+" "+
			styleText.Render(label+": ")+estiloEstado.Bold(true).Render(estadoTexto))
	} else {
		lineas = append(lineas, estiloSimbolo.Render(simbolo)+" "+
			styleText.Render(truncate(label+":", max(width-2, 1))))
		lineas = append(lineas, envolverFragmentos([]fragmentoVoz{{estadoTexto, estiloEstado.Bold(true)}}, width, 2)...)
	}
	meta := []fragmentoVoz{{etiquetaTipo(a.Tipo), estiloTipo}}
	if fuente != "" {
		meta = append(meta, fragmentoVoz{"·", styleMuted}, fragmentoVoz{fuente, styleMuted})
	}
	if fecha != "" {
		meta = append(meta, fragmentoVoz{"·", styleMuted}, fragmentoVoz{fecha, styleMuted})
	}
	lineas = append(lineas, envolverFragmentos(meta, width, 2)...)
	lineas = append(lineas, detalleVoz(a, width)...)
	return lineas
}

func seccionVoz(titulo string, estilo lipgloss.Style, width int) []string {
	return []string{
		estilo.Render(titulo),
		styleRule.Render(strings.Repeat("─", max(width, 1))),
	}
}

func (m Model) contextPanelTitle() string {
	titulo := titleNews
	candidate, ok := m.selectedCandidate()
	if !ok {
		return titulo
	}
	label := strings.TrimSpace(candidate.CVEID)
	if label == "" {
		label = strings.TrimSpace(candidate.Service)
	}
	if label == "" {
		return titulo
	}
	return titulo + " · " + label
}

// contextLines arma el contenido del panel Contexto con la voz del CVE.
func (m Model) contextLines(width int) []string {
	candidate, ok := m.selectedCandidate()
	if !ok {
		return []string{styleMuted.Render("ningún hallazgo seleccionado")}
	}
	if candidate.CVEID == "" {
		return []string{styleMuted.Render("sin contexto externo")}
	}

	ev, _ := m.evidenciaSeleccion()
	interp := voz.Interpretar(ev)
	titulo := "Voz del CVE"
	if ev.HNFuente == voz.Cargando || ev.NVDFuente == voz.Cargando {
		titulo += " · consultando…"
	}
	lines := seccionVoz(titulo, styleOK, width)
	for _, afirmacion := range interp.Afirmaciones {
		lines = append(lines, m.voiceLines(afirmacion, width)...)
	}
	if ev.NVDFuente == voz.Cargando {
		lines = append(lines, m.voiceLines(voz.Afirmacion{
			Clave: voz.ClaveReferenciaProveedor, Tipo: voz.Oficial,
			Fuente: voz.Fuente{Nombre: "nvd"},
		}, width)...)
	}
	if ev.HNFuente == voz.Cargando {
		lines = append(lines, m.voiceLines(voz.Afirmacion{
			Clave: voz.ClaveMencionHN, Tipo: voz.Comunidad,
			Fuente: voz.Fuente{Nombre: "hacker_news"},
		}, width)...)
	}
	if m.opts.Context == nil {
		lines = append(lines, seccionVoz("NVD · referencias", styleHeader, width)...)
		lines = append(lines, styleMuted.Render("contexto externo no configurado"))
		return lines
	}

	state, ok := m.contexts[candidate.CVEID]
	if !ok {
		state = contextState{hnLoading: true, nvdLoading: true}
	}
	lines = append(lines, seccionVoz("NVD · referencias", styleHeader, width)...)
	lines = append(lines, m.nvdLines(state, width)...)
	lines = append(lines, seccionVoz("Hacker News", styleCommunity.Bold(true), width)...)
	lines = append(lines, m.hnLines(state, width)...)
	return lines
}

func (m Model) hnLines(state contextState, width int) []string {
	switch {
	case state.hnErr != nil:
		return []string{truncate(styleDanger.Render("no disponible · "+state.hnErr.Error()), width)}
	case state.hnLoading:
		return []string{styleMuted.Render("consultando…")}
	case len(state.hn.Mentions) == 0:
		return emptySourceLines("sin menciones", state.hn.Warning, width)
	}

	lines := make([]string, 0, len(state.hn.Mentions)*3+1)
	for _, mention := range state.hn.Mentions {
		fragments := []fragmentoVoz{
			{"•", styleCommunity},
			{mention.Title, styleText},
			{mentionMetrics(mention), styleMuted},
		}
		lines = append(lines, envolverFragmentos(fragments, width, 0)...)
		if link := mentionLink(mention); link != "" {
			lines = append(lines, styleLink.Render(truncate("  "+link, width)))
		}
	}
	return append(lines, warningLines(state.hn.Warning, width)...)
}

func mentionLink(mention cvecontext.Mention) string {
	if link := strings.TrimSpace(mention.URL); link != "" {
		return link
	}
	return strings.TrimSpace(mention.Domain)
}

func referenciaExploit(ref cvecontext.Reference) bool {
	for _, tag := range ref.Tags {
		if strings.EqualFold(strings.TrimSpace(tag), "Exploit") {
			return true
		}
	}
	return false
}

func (m Model) nvdLines(state contextState, width int) []string {
	switch {
	case state.nvdErr != nil:
		return []string{truncate(styleDanger.Render("no disponible · "+state.nvdErr.Error()), width)}
	case state.nvdLoading:
		return []string{styleMuted.Render("consultando…")}
	case len(state.nvd.References) == 0:
		return emptySourceLines("sin referencias", state.nvd.Warning, width)
	}

	lines := make([]string, 0, len(state.nvd.References)*2+1)
	for _, ref := range state.nvd.References {
		tags := strings.Join(ref.Tags, ", ")
		source := cvecontext.ReferenceSource(ref.Source, ref.URL)
		label := tags
		if label == "" && source == "" {
			label = ref.URL
		}
		exploit := referenciaExploit(ref)
		bulletStyle := styleText
		tagStyle := styleTextBold
		if exploit {
			bulletStyle = styleDanger
			tagStyle = styleDanger
			if label != "" {
				label = "▲ " + label
			}
		}
		fragments := []fragmentoVoz{{"•", bulletStyle}}
		if label != "" {
			fragments = append(fragments, fragmentoVoz{label, tagStyle})
		}
		if source != "" {
			if label != "" {
				fragments = append(fragments, fragmentoVoz{"·", styleMuted})
			}
			fragments = append(fragments, fragmentoVoz{source, styleMuted})
		}
		lines = append(lines, envolverFragmentos(fragments, width, 0)...)
		if ref.URL != "" {
			lines = append(lines, styleLink.Render(truncate("  "+ref.URL, width)))
		}
	}
	return append(lines, warningLines(state.nvd.Warning, width)...)
}

// emptySourceLines conserva el aviso de caché vencida junto al vacío actual.
func emptySourceLines(label, warning string, width int) []string {
	if warning == "" {
		return []string{styleMuted.Render(label)}
	}
	return warningLines(label+" · "+warning, width)
}

func warningLines(text string, width int) []string {
	if text == "" {
		return nil
	}
	lines := wrapText(text, width)
	for i := range lines {
		lines[i] = styleWarning.Render(lines[i])
	}
	return lines
}

func mentionMetrics(mention cvecontext.Mention) string {
	metrics := fmt.Sprintf("(%d pts · %d com", mention.Points, mention.Comments)
	if mention.Date != "" {
		metrics += " · " + mention.Date
	}
	return metrics + ")"
}
