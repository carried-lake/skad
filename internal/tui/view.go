package tui

import (
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/fabian/skad/internal/catalog"
	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/remediation"
	"github.com/fabian/skad/internal/runtimeenv"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/triage"
	"github.com/fabian/skad/internal/watchlist"
)

// View declara la pantalla completa. Bubble Tea aplica el perfil de color y el
// alt screen; el contenido se calcula de forma pura.
func (m Model) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "Inventario local · CVEs"
	return v
}

func (m Model) render() string {
	if m.help {
		return m.renderHelp()
	}
	if m.surveyResult.open {
		return m.renderSurveyResult()
	}
	if m.survey.open {
		return m.renderSurvey()
	}
	if m.popup != nil {
		return m.renderPopup(*m.popup)
	}
	if m.width > 0 && m.height > 0 && (m.width < 60 || m.height < 14) {
		return m.renderTiny()
	}
	if m.loading && len(m.services) == 0 {
		return m.renderLoading()
	}

	header := m.renderHeader()
	banner := m.renderBanner()
	footer := m.renderFooter()
	body := m.renderBody()

	parts := []string{header, m.renderTabBar()}
	if banner != "" {
		parts = append(parts, banner)
	}
	parts = append(parts, body, footer)
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

// renderTabBar muestra las cinco pestañas y marca la activa con corchetes.
func (m Model) renderTabBar() string {
	tabs := []struct {
		view  viewMode
		label string
	}{
		{viewPriority, "1 Prioridad"},
		{viewInventory, "2 Inventario"},
		{viewChanges, "3 Cambios"},
		{viewTechnologies, "4 Tecnologías"},
		{viewAgents, "5 Agente (en trabajo)"},
	}
	parts := make([]string, 0, len(tabs))
	for _, tab := range tabs {
		if m.view == tab.view {
			parts = append(parts, styleActiveTab.Render("["+tab.label+"]"))
			continue
		}
		parts = append(parts, styleMuted.Render(tab.label))
	}
	return truncate(strings.Join(parts, "  "), m.width)
}

func (m Model) renderHeader() string {
	host := m.opts.Hostname
	if host == "" {
		host = "localhost"
	}
	line1 := styleHeader.Render("INVENTARIO LOCAL") + styleMuted.Render("  ·  "+host)

	source := m.source
	if source == "" {
		source = "—"
	}
	snapshot := m.snapshot
	if snapshot == "" {
		snapshot = "—"
	}

	line2 := fmt.Sprintf("%d actuar · %d revisar · severidad %s",
		len(m.report.Actuar), len(m.report.Revisar), m.level.HeaderLabel())
	if len(m.findings) > 0 {
		line2 += fmt.Sprintf(" · %d exposición", len(m.findings))
	}
	if m.loading {
		line2 += "  ·  actualizando…"
	}

	line3 := fmt.Sprintf("snapshot %s (%s)", snapshot, source)
	if label := m.packageLabel(); label != "" {
		line3 += " · " + label
	}
	if m.view == viewInventory {
		line3 = fmt.Sprintf("%d/%d relevantes · %d afectan · %d revisadas · %s",
			m.totals.Services, m.totals.All, m.totals.Affecting, m.totals.Reviewed, line3)
	}
	line4 := "Fuentes: " + orDash(m.sourceDates())

	if !m.showPing() {
		return lipgloss.JoinVertical(lipgloss.Left,
			truncate(line1, m.width),
			truncate(styleMuted.Render(line2), m.width),
			truncate(styleMuted.Render(line3), m.width),
			truncate(styleMuted.Render(line4), m.width),
		)
	}

	// Con espacio, Ping va a la izquierda y el texto a la derecha.
	textW := m.width - pingWidth - pingGap
	text := lipgloss.JoinVertical(lipgloss.Left,
		"",
		truncate(line1, textW),
		truncate(styleMuted.Render(line2), textW),
		truncate(styleMuted.Render(line3), textW),
		truncate(styleMuted.Render(line4), textW),
		"",
	)
	return lipgloss.JoinHorizontal(lipgloss.Top,
		renderPing(m.pingMood()), strings.Repeat(" ", pingGap), text)
}

// resolveRuntime detecta el entorno y lo fuerza a host en modo fixtures.
func (m Model) resolveRuntime() runtimeenv.Environment {
	if m.opts.RuntimeEnv != nil {
		return *m.opts.RuntimeEnv
	}
	env := runtimeenv.Detect(runtimeenv.OS())
	if m.opts.Inventory.Fixtures || m.packageSource == discovery.SourceFixtures {
		return runtimeenv.ForceHost(env)
	}
	return env
}

// packageLabel resume la familia, el backend y el entorno usados.
func (m Model) packageLabel() string {
	if m.distro == "" {
		return ""
	}
	base := m.distro
	if m.packageSource == discovery.SourceFixtures {
		base = "fixtures/" + m.distro
	} else if m.packageBackend != "" {
		base = m.distro + "/" + m.packageBackend
	}
	return base + " · " + m.runtime.Label()
}

func (m Model) renderBanner() string {
	if !m.hasBanner() {
		return ""
	}

	text := ""
	switch {
	case m.err != nil:
		text = "error: " + m.err.Error() + " · r reintenta · q sale"
	case len(m.warnings) > 0:
		text = strings.Join(m.warnings, " · ")
	case m.source == inventory.SourceFixtures:
		text = "catálogo JSON (fixtures) · sin base de datos"
	}

	text = oneLine(text)
	style := styleWarning
	if m.err != nil {
		style = styleDanger
	}
	line := style.Render("⚠ " + truncate(text, max(m.width-3, 1)))
	return truncate(line, m.width)
}

func (m Model) renderBody() string {
	if m.view == viewPriority {
		return m.renderPriorityBody()
	}
	if m.view == viewChanges {
		return m.renderChangesBody()
	}
	if m.view == viewTechnologies {
		return m.renderTechnologiesBody()
	}
	if m.view == viewAgents {
		return m.renderAgentBody()
	}

	bodyH := m.bodyHeight()
	leftW := clamp(int(float64(m.width)*0.46), 34, 54)
	if m.width-leftW < 24 {
		leftW = max(m.width-24, 20)
	}
	rightW := max(m.width-leftW, 20)

	left := m.renderServices(leftW, bodyH)
	right := m.renderDetail(rightW, bodyH)
	return lipgloss.JoinHorizontal(lipgloss.Top, left, right)
}

func (m Model) renderPriorityBody() string {
	bodyH := m.bodyHeight()
	leftW, rightW := m.priorityPanelWidths()
	topH := m.priorityTopHeight()

	left := m.renderPriorityPanel(leftW, topH)
	right := m.renderPriorityDetail(rightW, topH)
	top := lipgloss.JoinHorizontal(lipgloss.Top, left, right)

	bottomH := m.bottomPanelHeight(bodyH)
	if bottomH == 0 {
		return top
	}
	solutionW, contextW := m.bottomPanelWidths()
	bottom := lipgloss.JoinHorizontal(lipgloss.Top,
		m.renderSolutionPanel(solutionW, bottomH),
		m.renderContextPanel(contextW, bottomH))
	return lipgloss.JoinVertical(lipgloss.Left, top, bottom)
}

// priorityTopHeight deja el resto del alto a la fila inferior.
func (m Model) priorityTopHeight() int {
	bodyH := m.bodyHeight()
	bottomH := m.bottomPanelHeight(bodyH)
	if bottomH == 0 {
		return bodyH
	}
	return max(bodyH-bottomH, 3)
}

// bottomPanelHeight ajusta la fila Solución/Contexto al contenido de ambos.
func (m Model) bottomPanelHeight(bodyH int) int {
	if bodyH < 6 {
		return 0
	}
	solutionW, contextW := m.bottomPanelWidths()
	needed := max(
		len(m.solutionLines(max(solutionW-4, 1)))+3,
		len(m.contextLines(max(contextW-4, 1)))+3,
	)
	minimum := min(5, max(bodyH-3, 3))
	maximum := max(bodyH-8, 3)
	if maximum < minimum {
		maximum = minimum
	}
	return clamp(needed, minimum, maximum)
}

// bottomPanelWidths reparte Solución y Contexto con mínimo de 24 columnas.
func (m Model) bottomPanelWidths() (int, int) {
	solutionW := clamp(int(float64(m.width)*0.56), 34, 64)
	if m.width-solutionW < 24 {
		solutionW = max(m.width-24, 34)
	}
	return solutionW, max(m.width-solutionW, 24)
}

func (m Model) renderSolutionPanel(width, height int) string {
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)
	lines := []string{m.panelTitle(m.solutionTitle(), false, contentW)}
	lines = append(lines, m.solutionLines(contentW)...)
	return m.panel(width, height, false).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

// solutionTitle incorpora la línea de contexto del plan al título.
func (m Model) solutionTitle() string {
	candidate, ok := m.selectedCandidate()
	if !ok {
		return " Solución "
	}
	plan, hasPlan := remediation.For(candidate, m.remediationEnv(), m.remediationTarget(candidate))
	if !hasPlan || plan.Context == "" {
		return " Solución "
	}
	return " Solución · " + plan.Context + " "
}

func (m Model) renderContextPanel(width, height int) string {
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)
	lines := []string{m.panelTitle(" Contexto ", false, contentW)}
	lines = append(lines, m.contextLines(contentW)...)
	return m.panel(width, height, false).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

// priorityPanelWidths reparte la lista y el detalle con el mismo criterio.
func (m Model) priorityPanelWidths() (int, int) {
	leftW := clamp(int(float64(m.width)*0.56), 42, 58)
	if m.width-leftW < 24 {
		leftW = max(m.width-24, 20)
	}
	return leftW, max(m.width-leftW, 20)
}

type priorityRow struct {
	text      string
	candidate int
}

func (m Model) priorityRows() []priorityRow {
	rows := make([]priorityRow, 0)
	addList := func(title string, list []priority.Candidate, hidden priority.Hidden, offset int, empty string) {
		rows = append(rows, priorityRow{text: fmt.Sprintf("%s (%d)", title, len(list)), candidate: -1})
		if len(list) == 0 {
			rows = append(rows, priorityRow{text: styleMuted.Render(empty), candidate: -1})
		}
		for i := range list {
			rows = append(rows, priorityRow{candidate: offset + i})
		}
		if line := hidden.Line(); line != "" {
			rows = append(rows, priorityRow{text: styleMuted.Render(line), candidate: -1})
		}
		rows = append(rows, priorityRow{candidate: -1})
	}

	addList("ACTUAR AHORA", m.report.Actuar, m.report.HiddenActuar, 0,
		"Nada urgente: ningún hallazgo cumple la regla de Actuar ahora.")
	addList("REVISAR DESPUÉS", m.report.Revisar, m.report.HiddenRevisar, len(m.report.Actuar),
		"Nada pendiente de revisión.")

	if len(m.report.Actuar) == 0 && len(m.report.Revisar) == 0 && m.report.Hidden.Total() == 0 {
		rows = append(rows, priorityRow{text: styleOK.Render("Sin hallazgos pendientes: todo al día."), candidate: -1})
	}
	return rows
}

func (m Model) priorityRowIndex(cursor int) int {
	for i, row := range m.priorityRows() {
		if row.candidate == cursor {
			return i
		}
	}
	return 0
}

func (m Model) renderPriorityPanel(width, height int) string {
	active := m.focus == focusServices
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)

	title := fmt.Sprintf(" HALLAZGOS · %s ", m.level.HeaderLabel())
	lines := []string{m.panelTitle(title, active, contentW)}

	rows := m.priorityRows()
	start := clamp(m.priorityOffset, 0, max(len(rows)-1, 0))
	candidates := m.visibleCandidates()
	for i := start; i < len(rows) && len(lines) < contentH; i++ {
		row := rows[i]
		text := row.text
		if row.candidate >= 0 && row.candidate < len(candidates) {
			text = m.renderPriorityRow(candidates[row.candidate], row.candidate == m.priorityCursor, contentW)
		}
		lines = append(lines, truncate(text, contentW))
	}
	for len(lines) < contentH {
		lines = append(lines, strings.Repeat(" ", contentW))
	}
	return m.panel(width, height, active).Render(strings.Join(lines[:contentH], "\n"))
}

func (m Model) renderPriorityRow(candidate priority.Candidate, selected bool, width int) string {
	severity := severityLabel(candidate.Severity)
	service := candidate.Service
	if service == "" {
		service = candidate.Kind
	}
	port := candidate.Port
	if port == "" {
		port = "—"
	}
	id := candidate.CVEID
	if id == "" {
		id = candidate.Kind
	}

	marks := ""
	if candidate.KEV {
		marks += "KEV "
	}
	if candidate.News {
		marks += "EXP "
	}
	if candidate.Alerted {
		marks += "CL "
	}
	if candidate.EPSS != nil && *candidate.EPSS >= m.epssThreshold {
		marks += "EPSS"
	}

	prefix := "  "
	if selected && m.focus == focusServices {
		prefix = "▸ "
	}
	line := fmt.Sprintf("%s%s %s %s %s %s",
		prefix,
		padRight(severity, 7),
		padRight(truncate(service, 9), 9),
		padRight(truncate(port, 9), 9),
		padRight(truncate(id, 14), 14),
		marks,
	)
	line = truncate(line, width)
	if selected && m.focus == focusServices {
		return styleSelected.Width(width).MaxWidth(width).Render(line)
	}
	return line
}

func (m Model) triageLabel(key string) string {
	entry, ok := m.triage[key]
	if !ok || entry.State == "" {
		return triage.Nuevo.Label()
	}
	label := entry.State.Label()
	if note := strings.TrimSpace(entry.Note); note != "" {
		label += " — " + note
	}
	return label
}

func (m Model) renderPriorityDetail(width, height int) string {
	active := m.focus == focusDetail
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)

	title := " DETALLE "
	if candidate, ok := m.selectedCandidate(); ok {
		if candidate.CVEID != "" {
			title = " " + candidate.CVEID + " "
		} else {
			title = " " + findingKindLabel(candidate.Kind) + " "
		}
	}

	lines := []string{m.panelTitle(title, active, contentW)}
	content := m.priorityDetailLines(contentW)
	viewH := max(contentH-1, 1)
	maxOffset := max(len(content)-viewH, 0)
	offset := clamp(m.detailOffset, 0, maxOffset)
	end := min(offset+viewH, len(content))
	lines = append(lines, content[offset:end]...)

	return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

func (m Model) priorityDetailLines(contentW int) []string {
	candidate, ok := m.selectedCandidate()
	if !ok {
		return []string{styleMuted.Render("ningún hallazgo seleccionado")}
	}

	severity := severityLabel(candidate.Severity)
	badge := severityStyle(severity).Render(severity)
	if severity == "S/D" {
		badge = styleMuted.Render("sin dato")
	}
	lines := []string{styleTitle.Render(orDash(candidate.CVEID)) + styleMuted.Render("  ·  ") + badge}
	lines = append(lines, m.field("Acción", actionLabel(candidate.Action), contentW))
	lines = append(lines, m.field("Triage", m.triageLabel(candidate.Key), contentW))
	if candidate.Kind != priority.KindCVE {
		lines = append(lines, m.field("Tipo", findingKindLabel(candidate.Kind), contentW))
	}
	lines = append(lines, m.field("Servicio", m.serviceLabel(candidate), contentW))
	if candidate.Kind != priority.KindCVE {
		lines = append(lines, m.field("Evidencia", orDash(candidate.Evidence), contentW))
		lines = append(lines, m.field("Fuente", orDash(candidate.Source), contentW))
	} else {
		lines = append(lines, m.field("Estado", "afecta", contentW))
		lines = append(lines, m.field("Versión corregida", orDash(candidate.FixedVersion), contentW))
		lines = append(lines, styleTitle.Render("Fuentes"))
		if len(candidate.SeverityBySource) > 0 {
			names := make([]string, 0, len(candidate.SeverityBySource))
			for name := range candidate.SeverityBySource {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				lines = append(lines, m.field(name, severityLabel(candidate.SeverityBySource[name]), contentW))
			}
		}
		lines = append(lines, m.field("Catálogo ("+orDash(candidate.Source)+")", severity, contentW))
		lines = append(lines, m.field("KEV", m.kevCandidateLabel(candidate), contentW))
		lines = append(lines, m.field("EPSS", m.epssCandidateLabel(candidate), contentW))
		lines = append(lines, m.field("CSIRT Chile", m.alertLabel(candidate.Alerts), contentW))
		if len(candidate.Alerts) > 0 {
			lines = append(lines,
				m.field("Fecha alerta", candidate.Alerts[0].Date, contentW),
				m.field("Alerta", candidate.Alerts[0].Title, contentW))
		}
	}
	lines = append(lines, "")
	lines = append(lines, styleTitle.Render("Resumen"))
	lines = append(lines, wrapText(candidate.Summary, contentW)...)
	return lines
}

// solutionLines arma el contenido del panel "Solución" para el hallazgo.
func (m Model) solutionLines(width int) []string {
	candidate, ok := m.selectedCandidate()
	if !ok {
		return []string{styleMuted.Render("ningún hallazgo seleccionado")}
	}
	plan, hasPlan := remediation.For(candidate, m.remediationEnv(), m.remediationTarget(candidate))
	if !hasPlan {
		return []string{styleMuted.Render("sin recomendación disponible")}
	}
	lines := make([]string, 0, 3)
	lines = append(lines, wrapText(plan.Summary, width)...)
	for i, step := range plan.Steps {
		lines = append(lines, stepLines(i+1, step, width)...)
	}
	return lines
}

// remediationEnv traduce el entorno detectado al vocabulario del planificador.
func (m Model) remediationEnv() remediation.Env {
	runtime := ""
	if m.runtime.Kind == runtimeenv.KindContainer {
		runtime = m.runtime.Runtime
		if runtime == "" {
			runtime = runtimeenv.RuntimeContainer
		}
	}
	return remediation.Env{
		Family:  m.distro,
		Backend: m.packageBackend,
		Runtime: runtime,
	}
}

// stepLines numera un paso y envuelve el comando con sangría de continuación.
func stepLines(index int, step remediation.Step, width int) []string {
	prefix := fmt.Sprintf("%d. ", index)
	lines := make([]string, 0, 3)
	wrapped := wrapText(step.Text, max(width-len(prefix), 1))
	lines = append(lines, prefix+wrapped[0])
	for _, line := range wrapped[1:] {
		lines = append(lines, strings.Repeat(" ", len(prefix))+line)
	}
	if step.Command == "" {
		return lines
	}
	commandIndent := "   "
	commandWidth := max(width-len(commandIndent), 1)
	commandLines := wrapText("$ "+step.Command, commandWidth)
	for i, line := range commandLines {
		if i == 0 {
			lines = append(lines, commandIndent+line)
			continue
		}
		lines = append(lines, strings.Repeat(" ", len(commandIndent)+2)+line)
	}
	return lines
}

func (m Model) serviceLabel(candidate priority.Candidate) string {
	label := strings.TrimSpace(candidate.Service)
	if candidate.Kind == priority.KindCVE && candidate.Port != "" && label != "" {
		label += " · " + candidate.Port
	}
	if label == "" {
		return "—"
	}
	target := m.remediationTarget(candidate)
	if !target.Container {
		return label
	}
	parts := make([]string, 0, 2)
	if target.Name != "" {
		parts = append(parts, target.Name)
	}
	if target.Image != "" && target.Image != target.Name {
		parts = append(parts, target.Image)
	}
	if len(parts) == 0 {
		return label + " (contenedor)"
	}
	return label + " (contenedor) · " + strings.Join(parts, " · ")
}

func actionLabel(action priority.Action) string {
	if action == priority.ActionActuar {
		return "Actuar ahora"
	}
	return "Revisar después"
}

func (m Model) kevCandidateLabel(candidate priority.Candidate) string {
	if !m.hasSource(store.CacheKEV) {
		return "sin datos"
	}
	if !candidate.KEV {
		return "no"
	}
	if candidate.KEVDateAdded == "" {
		return "sí"
	}
	return "sí · alta " + candidate.KEVDateAdded
}

func (m Model) alertLabel(alerts []catalog.Alert) string {
	if !m.hasSource(store.CacheCSIRT) {
		return "sin datos"
	}
	if len(alerts) == 0 {
		return "no"
	}
	return "sí · " + alerts[0].Code
}

func (m Model) epssCandidateLabel(candidate priority.Candidate) string {
	if candidate.EPSS != nil {
		label := fmt.Sprintf("%.5f", *candidate.EPSS)
		if candidate.EPSSPercentile != nil {
			label += fmt.Sprintf(" (percentil %.5f)", *candidate.EPSSPercentile)
		}
		return label
	}
	if m.hasSource(store.CacheEPSS) {
		return "sin score"
	}
	return "sin datos"
}

func (m Model) renderChangesBody() string {
	contentW := max(m.width-4, 1)
	contentH := max(m.bodyHeight()-2, 1)

	lines := []string{m.panelTitle(" NOVEDADES ", false, contentW)}
	diff := m.diff
	switch {
	case diff == nil:
		lines = append(lines, styleMuted.Render("Sin historial: no se guardó un escaneo anterior."))
	case !diff.HasPrevious:
		lines = append(lines, styleMuted.Render(diff.Message))
	default:
		if diff.PreviousScanID > 0 {
			lines = append(lines, styleMuted.Render(fmt.Sprintf("Escaneo anterior #%d", diff.PreviousScanID)))
		}
		lines = append(lines, fmt.Sprintf("nuevos=%d resueltos=%d cambiados=%d",
			len(diff.New), len(diff.Resolved), len(diff.Changed)))
		lines = append(lines, "")
		lines = append(lines, m.changeSection("NUEVOS", diff.New)...)
		lines = append(lines, m.changeSection("RESUELTOS", diff.Resolved)...)
		lines = append(lines, m.changeSection("CAMBIADOS", diff.Changed)...)
	}

	return m.panel(m.width, m.bodyHeight(), false).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

func (m Model) changeSection(title string, changes []history.Change) []string {
	if len(changes) == 0 {
		return nil
	}
	lines := []string{styleTitle.Render(fmt.Sprintf("%s (%d)", title, len(changes)))}
	for _, change := range changes {
		line := fmt.Sprintf("%s · %s · %s", change.Kind, change.Key, severityLabel(change.State.Severity))
		if change.Service != "" {
			line += " · " + change.Service
		}
		if len(change.Fields) > 0 {
			line += " (" + strings.Join(change.Fields, ", ") + ")"
		}
		lines = append(lines, truncate(line, max(m.width-6, 1)))
	}
	return append(lines, "")
}

func (m Model) renderTechnologiesBody() string {
	bodyH := m.bodyHeight()
	leftW := clamp(int(float64(m.width)*0.46), 34, 54)
	if m.width-leftW < 24 {
		leftW = max(m.width-24, 20)
	}
	rightW := max(m.width-leftW, 20)
	return lipgloss.JoinHorizontal(lipgloss.Top,
		m.renderTechnologiesList(leftW, bodyH),
		m.renderTechnologiesDetail(rightW, bodyH))
}

func (m Model) renderTechnologiesList(width, height int) string {
	active := m.focus == focusServices
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)

	title := fmt.Sprintf(" TECNOLOGÍAS (%d) ", len(m.watchlistItems))
	lines := []string{m.panelTitle(title, active, contentW)}
	if len(m.watchlistItems) == 0 {
		lines = append(lines,
			styleMuted.Render(truncate("Sin tecnologías seguidas.", contentW)),
			styleMuted.Render(truncate("Pulsa e para añadir una.", contentW)))
		return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
	}

	rows := contentH - len(lines)
	start := clamp(m.watchlistOffset, 0, max(len(m.watchlistItems)-1, 0))
	if rows > 0 {
		if m.watchlistCursor < start {
			start = m.watchlistCursor
		}
		if m.watchlistCursor >= start+rows {
			start = m.watchlistCursor - rows + 1
		}
	}
	if rows > 0 {
		for i := start; i < len(m.watchlistItems) && i < start+rows; i++ {
			lines = append(lines, m.renderWatchlistRow(m.watchlistItems[i], i == m.watchlistCursor, contentW))
		}
	}
	return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

func (m Model) renderWatchlistRow(item watchlist.LocalItem, selected bool, width int) string {
	prefix := "  "
	if selected && m.focus == focusServices {
		prefix = "▸ "
	}
	count := "fuera de catálogo"
	if m.watchlistKnown(item) {
		count = fmt.Sprintf("%d CVEs", len(m.watchlistCVEsFor(item)))
	}
	aliases := ""
	if len(item.Aliases) > 0 {
		aliases = " · " + strings.Join(item.Aliases, ", ")
	}
	line := fmt.Sprintf("%s%s%s  %s", prefix, item.Label, aliases, count)
	line = truncate(line, width)
	if selected && m.focus == focusServices {
		return styleSelected.Width(width).MaxWidth(width).Render(line)
	}
	return line
}

func (m Model) renderTechnologiesDetail(width, height int) string {
	active := m.focus == focusDetail
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)

	title := " CVEs "
	if item, ok := m.selectedWatchlistItem(); ok {
		title = " " + item.Label + " "
	}
	lines := []string{m.panelTitle(title, active, contentW)}
	if m.watchlistErr != nil {
		lines = append(lines, truncate(styleDanger.Render("⚠ "+m.watchlistErr.Error()), contentW))
	}

	item, ok := m.selectedWatchlistItem()
	if !ok {
		lines = append(lines, styleMuted.Render("ninguna tecnología seleccionada"))
		return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
	}
	if !m.watchlistKnown(item) {
		lines = append(lines, styleMuted.Render(truncate(
			fmt.Sprintf("Producto fuera de catálogo: el catálogo no conoce %q.", item.Label), contentW)))
		return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
	}

	matches := m.watchlistCVEsFor(item)
	if len(matches) == 0 {
		snapshot := orDash(m.snapshot)
		lines = append(lines, styleMuted.Render(truncate(
			fmt.Sprintf("0 CVEs en el catálogo (snapshot %s).", snapshot), contentW)))
		return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
	}

	visible := clamp(contentH/2, 3, 8)
	start := clamp(m.watchlistCVEOffset, 0, max(len(matches)-1, 0))
	if m.watchlistCVECursor < start {
		start = m.watchlistCVECursor
	}
	if m.watchlistCVECursor >= start+visible {
		start = m.watchlistCVECursor - visible + 1
	}
	for i := start; i < len(matches) && i < start+visible; i++ {
		lines = append(lines, m.renderWatchlistCVERow(matches[i], i == m.watchlistCVECursor, contentW))
	}
	if cve, ok := m.selectedWatchlistCVE(); ok {
		lines = append(lines, "")
		lines = append(lines, m.watchlistDetailLines(cve, contentW)...)
	}
	return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

func (m Model) renderWatchlistCVERow(match watchlistCVEMatch, selected bool, width int) string {
	severity := severityLabel(match.cve.Severity)
	labels := strings.Join(match.labels, ", ")
	line := fmt.Sprintf("%s %s %s", padRight(severity, 7), padRight(truncate(match.cve.CVEID, 15), 15), labels)
	line = truncate(line, width)
	if selected {
		return styleSelected.Width(width).MaxWidth(width).Render(line)
	}
	return line
}

func (m Model) watchlistDetailLines(cve catalog.CVE, width int) []string {
	severity := severityLabel(cve.Severity)
	badge := severityStyle(severity).Render(severity)
	if severity == "S/D" {
		badge = styleMuted.Render("sin dato")
	}
	labels := ""
	for _, match := range m.watchlistCVEs {
		if match.cve.CVEID == cve.CVEID {
			labels = strings.Join(match.labels, ", ")
			break
		}
	}
	lines := []string{
		styleTitle.Render(cve.CVEID) + styleMuted.Render("  ·  ") + badge,
		m.field("Etiquetas", orDash(labels), width),
		m.field("Snapshot", orDash(m.snapshot), width),
		m.field("Versión corregida", orDash(cve.FixedVersion), width),
		m.field("Estado", statusLabel(cve.Status), width),
		"",
		styleTitle.Render("Resumen"),
	}
	return append(lines, wrapText(cve.Summary, width)...)
}

func (m Model) renderAgentBody() string {
	contentW := max(m.width-4, 1)
	contentH := max(m.bodyHeight()-2, 1)
	lines := []string{
		m.panelTitle(" AGENTE ", false, contentW),
		"",
		styleWarning.Render("en trabajo"),
		"",
		styleMuted.Render("La funcionalidad del agente aún no está disponible."),
		styleMuted.Render("No hay acciones ni datos simulados en esta pestaña."),
	}
	return m.panel(m.width, m.bodyHeight(), false).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

func (m Model) renderServices(width, height int) string {
	active := m.focus == focusServices
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)

	title := " SERVICIOS "
	if m.all {
		title = fmt.Sprintf(" SERVICIOS · todas (%d) ", m.totals.All)
	} else {
		title = fmt.Sprintf(" SERVICIOS · relevantes (%d) ", m.totals.Services)
	}

	lines := make([]string, 0, contentH)
	lines = append(lines, m.panelTitle(title, active, contentW))

	if m.filtering || m.filter != "" {
		lines = append(lines, m.renderFilter(contentW))
	}

	services := m.visibleServices()
	if len(services) == 0 {
		message := "sin resultados"
		if m.filter == "" {
			message = "sin servicios"
		}
		lines = append(lines, styleMuted.Render(truncate(message, contentW)))
	}

	rows := contentH - len(lines)
	start := clamp(m.offset, 0, max(len(services)-1, 0))
	if rows > 0 {
		for i := start; i < len(services) && i < start+rows; i++ {
			lines = append(lines, m.renderServiceRow(services[i], i == m.cursor, contentW))
		}
	}
	for len(lines) < contentH {
		lines = append(lines, strings.Repeat(" ", contentW))
	}

	return m.panel(width, height, active).Render(strings.Join(lines[:contentH], "\n"))
}

func (m Model) renderFilter(width int) string {
	label := "filtro: /" + m.filter
	if m.filtering {
		label += "█"
	}
	return styleInfo.Render(truncate(label, width))
}

func (m Model) renderServiceRow(service discovery.Service, selected bool, width int) string {
	prefix := "  "
	if selected && m.focus == focusServices {
		prefix = "▸ "
	}

	nameW := max(width-24, 6)
	versionW := 11
	countW := 7
	name := truncate(service.Name, nameW)

	version := "—"
	if service.Version != "" {
		version = discovery.ShortVersion(service.Version)
	}
	version = truncate(version, versionW)

	counts := "—"
	if service.Catalog {
		counts = fmt.Sprintf("%d/%d", service.CVEs, service.Reviewed)
	}

	icon := serviceIcon(service)
	line := fmt.Sprintf("%s%s %s %s %s",
		prefix,
		icon,
		padRight(name, nameW),
		padRight(version, versionW),
		padLeft(counts, countW),
	)
	if selected {
		line = styleSelected.Width(width).MaxWidth(width).Render(line)
	} else {
		line = truncate(line, width)
	}
	return line
}

func serviceIcon(service discovery.Service) string {
	switch {
	case service.CVEs > 0:
		return "!"
	case service.Catalog && service.Reviewed > 0:
		return "✓"
	case service.Catalog:
		return "?"
	case service.Mapped:
		return "·"
	default:
		return "—"
	}
}

func (m Model) renderDetail(width, height int) string {
	active := m.focus == focusDetail
	contentW := max(width-4, 1)
	contentH := max(height-2, 1)

	title := " DETALLE "
	if service, ok := m.selectedService(); ok {
		label := service.Label
		if label == "" {
			label = service.Name
		}
		title = " " + label + " "
	}

	lines := []string{m.panelTitle(title, active, contentW)}
	service, ok := m.selectedService()
	if !ok {
		lines = append(lines, styleMuted.Render("ningún servicio seleccionado"))
		return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
	}

	lines = append(lines,
		m.field("Tipo", service.Kind, contentW),
		"",
	)
	if service.Kind == discovery.KindContainer {
		lines = append(lines, m.field("Imagen", orDash(service.Image), contentW))
	} else if service.Kind == discovery.KindWindowsService {
		lines = append(lines, m.field("Servicio", orDash(service.Unit), contentW))
	} else if service.Kind == discovery.KindWindowsHost {
		lines = append(lines, m.field("Host", orDash(service.Unit), contentW))
	} else {
		lines = append(lines, m.field("Unidad", orDash(service.Unit), contentW))
	}
	lines = append(lines,
		m.field("Versión", orDash(service.Version), contentW),
		"",
	)

	product := orDash(service.Product)
	if !service.Mapped {
		product += " · sin mapeo"
	}
	lines = append(lines, m.field("Producto", product, contentW))

	ports := "—"
	if labels := service.PortLabels(); len(labels) > 0 {
		ports = strings.Join(labels, ", ")
	}
	lines = append(lines, m.field("Puertos", ports, contentW))

	state := "— · sin catálogo"
	switch {
	case !service.Mapped:
		state = "— · sin mapeo"
	case service.Catalog:
		state = fmt.Sprintf("%d afectan / %d revisadas", service.CVEs, service.Reviewed)
	case service.Kind == discovery.KindWindowsHost || service.Kind == discovery.KindWindowsService:
		state = "— · sin datos"
	}
	stateLine := styleMuted.Render("Estado: ") + state
	if service.Catalog && service.CVEs == 0 {
		stateLine = styleMuted.Render("Estado: ") + styleOK.Render(state)
	}
	lines = append(lines, truncate(stateLine, contentW))

	if service.Catalog {
		snapshot := m.snapshot
		if snapshot == "" {
			snapshot = "—"
		}
		source := m.source
		if source == "" {
			source = "—"
		}
		lines = append(lines, truncate(styleMuted.Render(fmt.Sprintf("Catálogo: snapshot %s (%s)", snapshot, source)), contentW))
	}
	if dates := m.sourceDates(); dates != "" {
		lines = append(lines, truncate(styleMuted.Render("Fuentes: "+dates), contentW))
	}

	lines = append(lines, "")

	findings := m.findingsFor(service)
	if len(findings) > 0 {
		lines = append(lines, styleTitle.Render(fmt.Sprintf("Exposición (%d)", len(findings))))
		shown := min(len(findings), 6)
		for i := 0; i < shown; i++ {
			lines = append(lines, m.renderFindingRow(findings[i], contentW))
		}
		lines = append(lines, "")
	}

	cves := m.cvesFor(service)
	switch {
	case !service.Mapped:
		lines = append(lines, styleMuted.Render("Sin mapeo: este servicio no está en el catálogo curado."))
	case !service.Catalog && service.Kind == discovery.KindWindowsHost:
		lines = append(lines, styleMuted.Render("Sin datos: la fuente MSRC no está disponible."))
	case !service.Catalog && service.Kind == discovery.KindWindowsService:
		lines = append(lines, styleMuted.Render("Sin datos de CVEs para este software."))
	case !service.Catalog:
		lines = append(lines, styleMuted.Render("Sin catálogo para este producto."))
	case len(cves) == 0:
		lines = append(lines, styleMuted.Render("Sin CVEs en el catálogo."))
	default:
		shown := min(len(cves), m.cveRows())
		lines = append(lines, styleTitle.Render(fmt.Sprintf("CVEs recientes (%d de %d)", shown, len(cves))))
		start := clamp(m.cveOffset, 0, max(len(cves)-1, 0))
		for i := start; i < len(cves) && i < start+shown; i++ {
			lines = append(lines, m.renderCVERow(cves[i], i == m.cveCursor, contentW))
		}
	}

	return m.panel(width, height, active).Render(strings.Join(fill(lines, contentH, contentW), "\n"))
}

func (m Model) renderFindingRow(finding exposure.Finding, width int) string {
	severity := severityLabel(finding.Severity)
	kind := findingKindLabel(finding.Kind)
	where := finding.Service
	if finding.Source != "" {
		where += " · " + finding.Source
	}
	line := fmt.Sprintf("%s %s · %s · %s", padRight(severity, 5), kind, where, finding.Evidence)
	line = truncate(line, width)
	switch finding.Severity {
	case exposure.SeverityAlta:
		return styleDanger.Render(line)
	case exposure.SeverityMedia:
		return styleWarning.Render(line)
	default:
		return line
	}
}

func findingKindLabel(kind string) string {
	switch kind {
	case exposure.KindTelnet:
		return "Telnet"
	case exposure.KindSSHUnused:
		return "SSH sin uso"
	case exposure.KindAllInterfaces:
		return "Escucha en todas"
	default:
		return kind
	}
}

func (m Model) renderCVERow(cve catalog.CVE, selected bool, width int) string {
	severity := severityLabel(cve.Severity)
	cveID := truncate(cve.CVEID, 15)
	fixed := truncate(orDash(cve.FixedVersion), 11)
	mark := ""
	if cve.KEV {
		mark = "KEV "
	}
	summaryW := max(width-(5+1+15+1+len(mark)+11+1), 4)
	summary := truncate(oneLine(cve.Summary), summaryW)

	line := fmt.Sprintf("%s %s %s%s %s", padRight(severity, 5), padRight(cveID, 15), mark, padRight(fixed, 11), summary)
	line = truncate(line, width)

	if selected {
		return styleSelected.Width(width).MaxWidth(width).Render(line)
	}
	if strings.EqualFold(cve.Status, "afecta") {
		return styleDanger.Render(line)
	}
	return line
}

func (m Model) field(label, value string, width int) string {
	head := label + ": "
	value = truncate(value, max(width-len([]rune(head)), 1))
	return styleLabel.Render(head) + value
}

func (m Model) panelTitle(title string, active bool, width int) string {
	title = truncate(title, width)
	style := styleMuted
	if active {
		style = lipgloss.NewStyle().Foreground(colorFocus).Bold(true)
	}
	return style.Render(title)
}

func (m Model) panel(width, height int, active bool) lipgloss.Style {
	return panelStyle(active).
		Padding(0, 1).
		Width(width).
		Height(height)
}

func (m Model) renderFooter() string {
	return strings.Join(m.footerLines(), "\n")
}

// footerLines reparte las teclas en tantas líneas como haga falta para no
// perder atajos cuando la terminal se achica.
func (m Model) footerLines() []string {
	if m.view == viewChanges {
		return []string{
			key("esc") + styleFooterText.Render(" cerrar  ·  ") +
				key("q") + styleFooterText.Render(" salir"),
		}
	}
	if m.filtering {
		return []string{
			styleFooterText.Render("filtro: ") + styleInfo.Render("/"+m.filter) +
				styleFooterText.Render("  ·  ") + key("enter") + styleFooterText.Render(" aplicar  ·  ") +
				key("esc") + styleFooterText.Render(" cancelar"),
		}
	}

	moveLabel := "mover"
	if m.view == viewPriority && m.focus == focusDetail {
		moveLabel = "desplazar"
	}
	pairs := [][2]string{
		{"j/k", moveLabel},
		{"tab", "panel"},
		{"enter", "CVE"},
	}
	if m.view == viewPriority || m.view == viewInventory || m.view == viewTechnologies {
		pairs = append(pairs, [2]string{"pgup/pgdn", "página"})
	}
	pairs = append(pairs,
		[2]string{"/", "filtrar"},
		[2]string{"a", "todas"},
		[2]string{"s", "severidad"},
		[2]string{"v", "vista"},
		[2]string{"n", "novedades"},
		[2]string{"1-5", "pestañas"},
		[2]string{"r", "recargar"},
		[2]string{"?", "ayuda"},
		[2]string{"q", "salir"},
	)
	if m.view == viewTechnologies {
		pairs = append(pairs, [2]string{"e", "encuesta"})
	}

	items := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		items = append(items, key(pair[0])+styleFooterText.Render(" "+pair[1]))
	}

	if m.width <= 0 {
		return []string{strings.Join(items, "  ")}
	}

	lines := make([]string, 0, 2)
	current := ""
	for _, item := range items {
		candidate := item
		if current != "" {
			candidate = current + "  " + item
		}
		if current != "" && ansi.StringWidth(candidate) > m.width {
			lines = append(lines, current)
			current = item
			continue
		}
		current = candidate
	}
	if current != "" {
		lines = append(lines, current)
	}
	if len(lines) == 0 {
		lines = append(lines, "")
	}
	return lines
}

func (m Model) footerHeight() int {
	if m.width <= 0 {
		return 1
	}
	return max(len(m.footerLines()), 1)
}

func key(value string) string {
	return styleFooterKey.Render("[" + value + "]")
}

func (m Model) renderLoading() string {
	content := lipgloss.JoinVertical(lipgloss.Center,
		renderPingFrame(pingScanning, m.pingFrame),
		styleMuted.Render(pingCaption(pingScanning)),
		"",
		styleHeader.Render("INVENTARIO LOCAL"),
		"",
		styleMuted.Render("Descubriendo servicios y cargando catálogo…"),
		"",
		styleMuted.Render("systemctl · dpkg · ss · podman"),
	)
	return lipgloss.Place(max(m.width, 1), max(m.height, 1), lipgloss.Center, lipgloss.Center, content)
}

func (m Model) renderTiny() string {
	lines := []string{
		styleHeader.Render("INVENTARIO LOCAL"),
		"",
		styleWarning.Render(fmt.Sprintf("Terminal demasiado chica: %dx%d (mínimo 60x14).", m.width, m.height)),
		"",
		styleMuted.Render(m.statusLine()),
		"",
		key("q") + styleFooterText.Render(" salir  ·  ") + key("?") + styleFooterText.Render(" ayuda"),
	}
	return strings.Join(lines, "\n")
}

// popupChromeLines cuenta borde, título, campos, separadores y pie. Las líneas
// restantes son las que puede ocupar la descripción en pantalla.
const popupChromeLines = 11

func (m Model) popupWidth() int {
	return clamp(m.width-8, 34, 78)
}

func (m Model) popupContentWidth() int {
	return max(m.popupWidth()-4, 1)
}

func (m Model) popupDescription() []string {
	if m.popup == nil {
		return nil
	}
	return wrapText(description(m.popup.Summary), m.popupContentWidth())
}

func (m Model) popupVisibleLines() int {
	return max(m.height-popupChromeLines, 1)
}

func (m Model) popupMaxScroll() int {
	return max(len(m.popupDescription())-m.popupVisibleLines(), 0)
}

func (m Model) popupPage() int {
	return max(m.popupVisibleLines()-1, 1)
}

func (m Model) renderPopup(cve catalog.CVE) string {
	width := m.popupWidth()
	contentW := m.popupContentWidth()

	severity := severityLabel(cve.Severity)
	badge := severityStyle(severity).Render(severity)
	if severity == "S/D" {
		badge = styleMuted.Render("sin dato")
	}

	descriptionLines := m.popupDescription()
	visible := m.popupVisibleLines()
	scroll := clamp(m.popupScroll, 0, max(len(descriptionLines)-visible, 0))
	end := min(len(descriptionLines), scroll+visible)

	footer := "esc cerrar"
	if len(descriptionLines) > visible {
		if contentW < 40 {
			footer = fmt.Sprintf("j/k · esc (%d/%d)", end, len(descriptionLines))
		} else {
			footer = fmt.Sprintf("j/k desplazar (%d/%d) · esc cerrar", end, len(descriptionLines))
		}
	}

	lines := []string{
		styleTitle.Render(cve.CVEID) + "  " + badge,
		"",
		m.field("Producto", orDash(cve.Product), contentW),
		m.field("Estado", statusLabel(cve.Status), contentW),
		m.field("Versión corregida", orDash(cve.FixedVersion), contentW),
		m.field("Fuente", orDash(cve.Source), contentW),
		m.field("KEV", m.kevLabel(cve), contentW),
		m.field("EPSS", m.epssLabel(cve), contentW),
		m.field("CSIRT Chile", m.alertLabel(cve.Alerts), contentW),
	}
	if len(cve.Alerts) > 0 {
		lines = append(lines,
			m.field("Fecha alerta", cve.Alerts[0].Date, contentW),
			m.field("Alerta", cve.Alerts[0].Title, contentW),
			m.field("URL alerta", cve.Alerts[0].URL, contentW))
	}
	lines = append(lines, "")
	lines = append(lines, descriptionLines[scroll:end]...)
	lines = append(lines, "", styleFooterText.Render(footer))

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorFocus).
		Padding(0, 1).
		Width(width).
		Render(strings.Join(lines, "\n"))

	return lipgloss.Place(max(m.width, 1), max(m.height, 1), lipgloss.Center, lipgloss.Center, box)
}

func wrapText(value string, width int) []string {
	value = oneLine(value)
	if value == "" {
		return []string{"sin descripción"}
	}
	return strings.Split(lipgloss.Wrap(value, max(width, 1), ""), "\n")
}

func (m Model) renderHelp() string {
	width := clamp(m.width-8, 40, 70)
	contentW := width - 4

	rows := [][2]string{
		{"j / k, ↑ / ↓", "mover en el panel activo; el detalle se desplaza"},
		{"pgup / pgdown", "avanzar por páginas en la lista o el detalle"},
		{"tab", "cambiar entre lista y detalle"},
		{"enter", "abrir el popup de la CVE seleccionada"},
		{"esc", "cerrar popup, volver al panel, limpiar filtro u omitir la encuesta"},
		{"/", "filtrar por nombre o producto (vista inventario)"},
		{"a", "alternar relevantes / todas (vista inventario)"},
		{"s", "rotar severidad mínima (critica → alta → media → baja → todas)"},
		{"v", "alternar hallazgos priorizados e inventario por servicio"},
		{"1-5", "cambiar de pestaña (Prioridad, Inventario, Cambios, Tecnologías, Agente)"},
		{"e", "abrir la encuesta de inicio (pestaña Tecnologías)"},
		{"alt+e / g", "enviar los cambios del borrador de la encuesta"},
		{"n", "ver novedades del último diff"},
		{"r", "volver a descubrir y recargar el catálogo"},
		{"?", "mostrar u ocultar esta ayuda"},
		{"q", "salir"},
	}

	lines := []string{
		styleTitle.Render("AYUDA"),
		"",
		styleMuted.Render("0/N significa 0 afectan de N revisadas en este catálogo;"),
		styleMuted.Render("no significa que el servicio sea seguro."),
		"",
	}
	for _, row := range rows {
		label := styleFooterKey.Render(padRight(row[0], 14))
		lines = append(lines, label+styleFooterText.Render(truncate(row[1], max(contentW-14, 1))))
	}
	lines = append(lines, "", styleFooterText.Render("esc cerrar"))

	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorFocus).
		Padding(0, 1).
		Width(width).
		Render(strings.Join(lines, "\n"))

	return lipgloss.Place(max(m.width, 1), max(m.height, 1), lipgloss.Center, lipgloss.Center, box)
}

func severityLabel(severity string) string {
	return priority.ParseSeverity(severity).Label()
}

func statusLabel(status string) string {
	status = strings.TrimSpace(status)
	if status == "" {
		return "—"
	}
	return strings.ReplaceAll(status, "_", " ")
}

func severityStyle(severity string) lipgloss.Style {
	switch strings.ToUpper(severity) {
	case "ALTA", "CRITICA", "CRÍTICA", "HIGH", "CRITICAL":
		return styleDanger
	case "MEDIA", "MEDIUM", "MODERADA":
		return styleWarning
	case "BAJA", "LOW":
		return styleInfo
	default:
		return styleMuted
	}
}

func (m Model) sourceDates() string {
	parts := make([]string, 0, len(m.sources))
	for _, source := range m.sources {
		if source.UpdatedAt.IsZero() {
			continue
		}
		parts = append(parts, strings.ToUpper(source.Name)+" "+source.UpdatedAt.Format("2006-01-02"))
	}
	return strings.Join(parts, " · ")
}

func (m Model) hasSource(name string) bool {
	for _, source := range m.sources {
		if source.Name == name && !source.UpdatedAt.IsZero() {
			return true
		}
	}
	return false
}

func (m Model) kevLabel(cve catalog.CVE) string {
	if !m.hasSource(store.CacheKEV) {
		return "sin datos"
	}
	if !cve.KEV {
		return "no"
	}
	if cve.KEVDateAdded == "" {
		return "sí"
	}
	return "sí · alta " + cve.KEVDateAdded
}

func (m Model) epssLabel(cve catalog.CVE) string {
	if cve.EPSS != nil {
		label := fmt.Sprintf("%.5f", *cve.EPSS)
		if cve.EPSSPercentile != nil {
			label += fmt.Sprintf(" (percentil %.5f)", *cve.EPSSPercentile)
		}
		return label
	}
	if m.hasSource(store.CacheEPSS) {
		return "sin score"
	}
	return "sin datos"
}

func shortVersion(version string) string {
	if version == "" {
		return "—"
	}
	return discovery.ShortVersion(version)
}

func orDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}

func description(value string) string {
	value = oneLine(value)
	if value == "" {
		return "sin descripción"
	}
	return value
}

func oneLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func padRight(value string, width int) string {
	value = truncate(value, width)
	if padding := width - len([]rune(value)); padding > 0 {
		return value + strings.Repeat(" ", padding)
	}
	return value
}

func padLeft(value string, width int) string {
	value = truncate(value, width)
	if padding := width - len([]rune(value)); padding > 0 {
		return strings.Repeat(" ", padding) + value
	}
	return value
}

func truncate(value string, width int) string {
	if width <= 0 {
		return ""
	}
	if ansi.StringWidth(value) <= width {
		return value
	}
	return ansi.Truncate(value, width, "…")
}

func fill(lines []string, height, width int) []string {
	if len(lines) > height {
		lines = lines[:height]
	}
	for i := range lines {
		lines[i] = truncate(lines[i], width)
	}
	for len(lines) < height {
		lines = append(lines, strings.Repeat(" ", width))
	}
	return lines
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
