package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/fabian/api-noticias-y-cves/internal/watchlist"
)

type surveyFocus int

const (
	surveyFocusDetected surveyFocus = iota
	surveyFocusFollowed
	surveyFocusLabel
	surveyFocusAliases
)

type surveyState struct {
	open           bool
	skipped        bool
	focus          surveyFocus
	detectedCursor int
	followedCursor int
	label          string
	aliases        string
	err            error

	items          []watchlist.LocalItem
	pendingAdds    []watchlist.LocalItem
	pendingDeletes []int64
	nextTempID     int64
}

type surveyResultState struct {
	open    bool
	sent    bool
	added   int
	deleted int
}

type surveyResultMsg struct {
	items   []watchlist.LocalItem
	added   int
	deleted int
	err     error
}

func (m Model) detectedTechnologies() []string {
	seen := make(map[string]bool)
	names := make([]string, 0)
	for _, service := range m.services {
		name := service.Product
		if name == "" {
			name = service.Name
		}
		name = watchlist.Normalizar(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// maybeOpenSurvey abre la encuesta solo si no se omitió en esta ejecución.
func (m Model) maybeOpenSurvey() Model {
	if m.opts.NoSurvey || m.survey.skipped || m.survey.open {
		return m
	}
	return m.openSurvey()
}

// openSurvey fuerza la encuesta, por ejemplo con e desde Tecnologías.
func (m Model) openSurvey() Model {
	m.survey.open = true
	m.survey.skipped = false
	m.survey.focus = surveyFocusDetected
	m.survey.err = m.watchlistErr
	m.survey.detectedCursor = 0
	m.survey.followedCursor = 0
	m.survey.label = ""
	m.survey.aliases = ""
	m.survey.items = append([]watchlist.LocalItem{}, m.watchlistItems...)
	m.survey.pendingAdds = nil
	m.survey.pendingDeletes = nil
	m.survey.nextTempID = 0
	return m
}

func (m Model) handleSurveyKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		return m.skipSurvey(), nil
	case "alt+e":
		return m.sendSurvey()
	case "tab":
		m.survey.focus = (m.survey.focus + 1) % 4
		return m, nil
	case "up":
		return m.moveSurvey(-1), nil
	case "down":
		return m.moveSurvey(1), nil
	case "pgup":
		return m.moveSurvey(-5), nil
	case "pgdown":
		return m.moveSurvey(5), nil
	case "enter":
		return m.surveyActivate()
	case "backspace":
		return m.editSurveyText(trimLastRune), nil
	case "ctrl+u":
		return m.editSurveyText(func(string) string { return "" }), nil
	}

	if m.survey.focus == surveyFocusLabel || m.survey.focus == surveyFocusAliases {
		if text := msg.Key().Text; text != "" {
			return m.editSurveyText(func(value string) string { return value + text }), nil
		}
		return m, nil
	}

	switch key {
	case "j":
		return m.moveSurvey(1), nil
	case "k":
		return m.moveSurvey(-1), nil
	case "i":
		m.survey.focus = surveyFocusLabel
	case "d":
		return m.deleteSurveyItem()
	case "g":
		return m.sendSurvey()
	case "q":
		return m.skipSurvey(), nil
	}
	return m, nil
}

func (m Model) handleSurveyResultKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "enter", "esc", "q":
		m.surveyResult.open = false
		m.focus = focusServices
		if m.surveyResult.sent {
			m.view = viewTechnologies
			return m.clampWatchlist(), nil
		}
		m.view = viewPriority
		return m.clamp(), nil
	}
	return m, nil
}

func (m Model) closeSurvey() Model {
	m.survey.open = false
	m.survey.skipped = true
	m.survey.items = nil
	m.survey.pendingAdds = nil
	m.survey.pendingDeletes = nil
	m.survey.label = ""
	m.survey.aliases = ""
	return m
}

// skipSurvey descarta el borrador y muestra el aviso de omisión.
func (m Model) skipSurvey() Model {
	m = m.closeSurvey()
	m.surveyResult = surveyResultState{open: true}
	return m
}

func (m Model) finishSurvey(sent bool, added, deleted int) Model {
	m = m.closeSurvey()
	m.surveyResult = surveyResultState{open: true, sent: sent, added: added, deleted: deleted}
	return m
}

func (m Model) sendSurvey() (Model, tea.Cmd) {
	if len(m.survey.pendingAdds) == 0 && len(m.survey.pendingDeletes) == 0 {
		return m.finishSurvey(true, 0, 0), nil
	}
	if m.opts.Watchlist == nil {
		m.survey.err = errors.New("watchlist local no disponible")
		return m, nil
	}
	m.survey.err = nil
	return m, surveySubmitCmd(m.ctx, m.opts.Watchlist, m.survey.pendingAdds, m.survey.pendingDeletes)
}

func (m Model) moveSurvey(delta int) Model {
	switch m.survey.focus {
	case surveyFocusDetected:
		detected := m.detectedTechnologies()
		if len(detected) > 0 {
			m.survey.detectedCursor = clamp(m.survey.detectedCursor+delta, 0, len(detected)-1)
		}
	case surveyFocusFollowed:
		if len(m.survey.items) > 0 {
			m.survey.followedCursor = clamp(m.survey.followedCursor+delta, 0, len(m.survey.items)-1)
		}
	}
	return m
}

func (m Model) editSurveyText(edit func(string) string) Model {
	switch m.survey.focus {
	case surveyFocusLabel:
		m.survey.label = edit(m.survey.label)
	case surveyFocusAliases:
		m.survey.aliases = edit(m.survey.aliases)
	}
	return m
}

func (m Model) surveyActivate() (Model, tea.Cmd) {
	switch m.survey.focus {
	case surveyFocusDetected:
		detected := m.detectedTechnologies()
		if len(detected) == 0 {
			return m, nil
		}
		cursor := clamp(m.survey.detectedCursor, 0, len(detected)-1)
		return m.surveyAdd(detected[cursor], nil)
	case surveyFocusLabel, surveyFocusAliases:
		aliases, err := watchlist.PrepararAliases(m.survey.aliases)
		if err != nil {
			m.survey.err = err
			return m, nil
		}
		return m.surveyAdd(m.survey.label, aliases)
	}
	return m, nil
}

func (m Model) surveyAdd(label string, aliases []string) (Model, tea.Cmd) {
	label, aliases, err := watchlist.PrepararLocal(label, aliases)
	if err != nil {
		m.survey.err = err
		return m, nil
	}
	if err := m.surveyConflict(label, aliases); err != nil {
		m.survey.err = err
		return m, nil
	}

	m.survey.nextTempID--
	item := watchlist.LocalItem{ID: m.survey.nextTempID, Label: label, Aliases: aliases}
	m.survey.items = append(m.survey.items, item)
	sortWatchlistItems(m.survey.items)
	m.survey.pendingAdds = append(m.survey.pendingAdds, item)
	m.survey.err = nil
	m.survey.label = ""
	m.survey.aliases = ""
	m.survey.focus = surveyFocusFollowed
	for i, current := range m.survey.items {
		if current.ID == item.ID {
			m.survey.followedCursor = i
			break
		}
	}
	return m, nil
}

func (m Model) surveyConflict(label string, aliases []string) error {
	labels := make(map[string]bool, len(m.survey.items))
	aliasSet := make(map[string]bool)
	for _, item := range m.survey.items {
		labels[item.Label] = true
		for _, alias := range item.Aliases {
			aliasSet[alias] = true
		}
	}
	if labels[label] {
		return fmt.Errorf("%w: %q", watchlist.ErrEtiquetaDuplicada, label)
	}
	for _, alias := range aliases {
		if labels[alias] {
			return fmt.Errorf("%w: el alias %q ya es una etiqueta", watchlist.ErrValidacion, alias)
		}
		if aliasSet[alias] {
			return fmt.Errorf("%w: el alias %q ya pertenece a otro ítem", watchlist.ErrValidacion, alias)
		}
	}
	return nil
}

func (m Model) deleteSurveyItem() (Model, tea.Cmd) {
	if m.survey.focus != surveyFocusFollowed || len(m.survey.items) == 0 {
		return m, nil
	}
	cursor := clamp(m.survey.followedCursor, 0, len(m.survey.items)-1)
	item := m.survey.items[cursor]
	if item.ID > 0 {
		m.survey.pendingDeletes = append(m.survey.pendingDeletes, item.ID)
	} else {
		m = m.removePendingAdd(item.ID)
	}
	items := append([]watchlist.LocalItem{}, m.survey.items[:cursor]...)
	items = append(items, m.survey.items[cursor+1:]...)
	m.survey.items = items
	m.survey.followedCursor = clamp(cursor, 0, max(len(items)-1, 0))
	m.survey.err = nil
	return m, nil
}

func (m Model) removePendingAdd(id int64) Model {
	adds := make([]watchlist.LocalItem, 0, len(m.survey.pendingAdds))
	for _, item := range m.survey.pendingAdds {
		if item.ID != id {
			adds = append(adds, item)
		}
	}
	m.survey.pendingAdds = adds
	return m
}

func surveySubmitCmd(ctx context.Context, store WatchlistStore, adds []watchlist.LocalItem, deletes []int64) tea.Cmd {
	return func() tea.Msg {
		added, deleted := 0, 0
		for _, id := range deletes {
			err := store.WatchlistDelete(ctx, id)
			if err != nil {
				if errors.Is(err, watchlist.ErrNoEncontrado) {
					continue
				}
				return surveyResultMsg{err: err}
			}
			deleted++
		}
		for _, item := range adds {
			if _, err := store.WatchlistAdd(ctx, item.Label, item.Aliases); err != nil {
				if errors.Is(err, watchlist.ErrEtiquetaDuplicada) {
					continue
				}
				return surveyResultMsg{err: err}
			}
			added++
		}
		items, err := store.WatchlistAll(ctx)
		if err != nil {
			return surveyResultMsg{err: err}
		}
		return surveyResultMsg{items: items, added: added, deleted: deleted}
	}
}

// rebaseSurveyItems conserva el borrador cuando llega una lista nueva.
func (m Model) rebaseSurveyItems() Model {
	base := append([]watchlist.LocalItem{}, m.watchlistItems...)
	present := make(map[int64]bool, len(base))
	labels := make(map[string]bool, len(base))
	for _, item := range base {
		present[item.ID] = true
		labels[item.Label] = true
	}

	deletes := make([]int64, 0, len(m.survey.pendingDeletes))
	for _, id := range m.survey.pendingDeletes {
		if present[id] {
			deletes = append(deletes, id)
		}
	}
	m.survey.pendingDeletes = deletes

	adds := make([]watchlist.LocalItem, 0, len(m.survey.pendingAdds))
	for _, item := range m.survey.pendingAdds {
		if labels[item.Label] {
			continue
		}
		labels[item.Label] = true
		adds = append(adds, item)
	}
	m.survey.pendingAdds = adds

	items := make([]watchlist.LocalItem, 0, len(base)+len(adds))
	for _, item := range base {
		skip := false
		for _, id := range deletes {
			if item.ID == id {
				skip = true
				break
			}
		}
		if !skip {
			items = append(items, item)
		}
	}
	items = append(items, adds...)
	sortWatchlistItems(items)
	m.survey.items = items
	m.survey.followedCursor = clamp(m.survey.followedCursor, 0, max(len(items)-1, 0))
	return m
}

func (m Model) surveyListRows() int {
	return clamp((m.height-15)/3, 3, 8)
}

func surveyWindow(count, cursor, rows int) (int, int) {
	if count <= rows {
		return 0, count
	}
	start := clamp(cursor-rows+1, 0, count-rows)
	return start, start + rows
}

func (m Model) renderSurvey() string {
	width := clamp(m.width-8, 44, 88)
	contentW := max(width-4, 1)
	lines := []string{
		styleTitle.Render("ENCUESTA DE INICIO"),
		"",
		styleMuted.Render("Elegí qué tecnologías seguir en la watchlist local."),
		styleMuted.Render("Los cambios quedan en un borrador hasta que los envíes con alt+e o g."),
		"",
	}

	detected := m.detectedTechnologies()
	lines = append(lines, styleTitle.Render(fmt.Sprintf("Detectadas (%d)", len(detected))))
	if len(detected) == 0 {
		lines = append(lines, styleMuted.Render("sin tecnologías detectadas"))
	}
	rows := m.surveyListRows()
	start, end := surveyWindow(len(detected), m.survey.detectedCursor, rows)
	for i := start; i < end; i++ {
		lines = append(lines, m.surveyRow("  ", detected[i], i == m.survey.detectedCursor && m.survey.focus == surveyFocusDetected))
	}
	if len(detected) > rows {
		lines = append(lines, styleMuted.Render(fmt.Sprintf("  %d–%d de %d · ↑/↓", start+1, end, len(detected))))
	}

	lines = append(lines, "", styleTitle.Render(fmt.Sprintf("Seguidas (%d)", len(m.survey.items))))
	if len(m.survey.items) == 0 {
		lines = append(lines, styleMuted.Render("todavía no hay ítems"))
	}
	start, end = surveyWindow(len(m.survey.items), m.survey.followedCursor, rows)
	for i := start; i < end; i++ {
		item := m.survey.items[i]
		text := item.Label
		if len(item.Aliases) > 0 {
			text += " · " + strings.Join(item.Aliases, ", ")
		}
		lines = append(lines, m.surveyRow("  ", text, i == m.survey.followedCursor && m.survey.focus == surveyFocusFollowed))
	}
	if len(m.survey.items) > rows {
		lines = append(lines, styleMuted.Render(fmt.Sprintf("  %d–%d de %d · ↑/↓", start+1, end, len(m.survey.items))))
	}

	lines = append(lines, "")
	lines = append(lines, m.surveyField("Etiqueta", m.survey.label, m.survey.focus == surveyFocusLabel, contentW))
	lines = append(lines, m.surveyField("Aliases", m.survey.aliases, m.survey.focus == surveyFocusAliases, contentW))
	if m.survey.err != nil {
		lines = append(lines, truncate(styleDanger.Render("⚠ "+m.survey.err.Error()), contentW))
	}
	lines = append(lines, "", styleFooterText.Render(
		"↑/↓ mover · tab sección · i escribir · enter añadir · d borrar"))
	lines = append(lines, styleFooterText.Render(
		"alt+e enviar · g enviar (fuera de campos) · esc / q omitir"))

	height := min(len(lines), max(m.height-2, 6))
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorFocus).
		Padding(0, 1).
		Width(width).
		Render(strings.Join(lines[:height], "\n"))
	return lipgloss.Place(max(m.width, 1), max(m.height, 1), lipgloss.Center, lipgloss.Center, box)
}

func (m Model) renderSurveyResult() string {
	width := clamp(m.width-8, 44, 82)
	contentW := max(width-4, 1)
	title := "Encuesta omitida"
	message := "¡Se ha omitido la encuesta, tus datos son los default encontrados por el software!"
	extra := "No se modificó la watchlist local."
	action := "enter continuar a Prioridad"
	style := styleWarning
	if m.surveyResult.sent {
		title = "Datos enviados"
		message = "¡Tus datos han actualizado la base de datos!"
		extra = fmt.Sprintf("%d altas · %d bajas", m.surveyResult.added, m.surveyResult.deleted)
		action = "enter ver Tecnologías"
		style = styleOK
	}

	messageLines := wrapText(message, contentW)
	for i := range messageLines {
		messageLines[i] = style.Render(messageLines[i])
	}
	lines := []string{styleTitle.Render(title), ""}
	lines = append(lines, messageLines...)
	lines = append(lines, "", styleMuted.Render(extra), "",
		styleFooterText.Render(action))
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorFocus).
		Padding(0, 1).
		Width(width).
		Render(strings.Join(lines, "\n"))
	return lipgloss.Place(max(m.width, 1), max(m.height, 1), lipgloss.Center, lipgloss.Center, box)
}

func (m Model) surveyRow(prefix, text string, selected bool) string {
	if selected {
		prefix = "▸ "
	}
	line := prefix + text
	if selected {
		return styleSelected.Render(line)
	}
	return truncate(line, max(m.width-12, 1))
}

func (m Model) surveyField(label, value string, active bool, width int) string {
	cursor := ""
	if active {
		cursor = "█"
	}
	line := styleLabel.Render(label+": ") + value + cursor
	if active {
		return truncate(styleSelected.Render(line), width)
	}
	return truncate(line, width)
}
