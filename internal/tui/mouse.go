package tui

import (
	tea "charm.land/bubbletea/v2"
)

func (m Model) handleMouse(msg tea.MouseClickMsg) (tea.Model, tea.Cmd) {
	if msg.Button != tea.MouseLeft {
		return m, nil
	}
	if m.help || m.surveyResult.open || m.survey.open || m.hasPopup() ||
		m.filtering || m.width < 60 || m.height < 14 ||
		(m.loading && len(m.services) == 0) {
		return m, nil
	}

	if tab, ok := m.hitTab(msg.X, msg.Y); ok {
		key := ""
		switch tab {
		case viewPriority:
			key = "1"
		case viewInventory:
			key = "2"
		case viewChanges:
			key = "3"
		case viewTechnologies:
			key = "4"
		case viewAgents:
			key = "5"
		}
		if key != "" {
			next, _ := m.switchTab(key)
			return next, nil
		}
		return m, nil
	}

	if next, handled, cmd := m.hitRow(msg.X, msg.Y); handled {
		return next, cmd
	}
	if panelFocus, ok := m.hitPriorityPanelFocus(msg.X, msg.Y); ok {
		m.focus = panelFocus
		return m, nil
	}
	if item, ok := m.hitFooter(msg.X, msg.Y); ok {
		return m.handleKey(eventKey(item.action))
	}
	return m, nil
}

func (m Model) hitPriorityPanelFocus(x, y int) (focus, bool) {
	if m.view != viewPriority {
		return 0, false
	}
	bodyStart := m.headerHeight() + m.bannerHeight()
	topH, bottomH, showBottom := m.priorityLayout(m.bodyHeight())
	leftW, _ := m.priorityPanelWidths()
	relY := y - bodyStart
	if relY >= 2 && relY < topH-1 && x > leftW && x < m.width-1 {
		return focusDetail, true
	}
	if !showBottom || relY < topH+2 || relY >= topH+bottomH-1 || x <= 0 || x >= m.width-1 {
		return 0, false
	}
	solutionW, _ := m.bottomPanelWidths()
	if x < solutionW-1 {
		return focusSolution, true
	}
	if x > solutionW {
		return focusContext, true
	}
	return 0, false
}

func (m Model) hitTab(x, y int) (viewMode, bool) {
	if y != m.headerHeight()-1 {
		return 0, false
	}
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
	pos := 0
	for _, tab := range tabs {
		text := tab.label
		if m.view == tab.view {
			text = "[" + text + "]"
		}
		width := len([]rune(text))
		if x >= pos && x < pos+width {
			return tab.view, true
		}
		pos += width + 2
	}
	return 0, false
}

func (m Model) hitRow(x, y int) (Model, bool, tea.Cmd) {
	bodyStart := m.headerHeight() + m.bannerHeight()
	switch m.view {
	case viewPriority:
		if x <= 0 || x >= m.priorityBodyLeftWidth() {
			return m, false, nil
		}
		topH, _, _ := m.priorityLayout(m.bodyHeight())
		rowStart := bodyStart + 2
		if y < rowStart || y >= bodyStart+topH-1 {
			return m, false, nil
		}
		rows := m.priorityRows()
		rowIndex := m.priorityOffset + (y - rowStart)
		if rowIndex < 0 || rowIndex >= len(rows) {
			return m, false, nil
		}
		row := rows[rowIndex]
		if row.candidate < 0 || row.candidate >= len(m.visibleCandidates()) {
			return m, false, nil
		}
		changed := m.priorityCursor != row.candidate
		m.priorityCursor = row.candidate
		m.focus = focusServices
		if changed {
			m.detailOffset = 0
			m.solutionOffset = 0
			m.contextOffset = 0
		}
		m = m.ensureVisible()
		if changed {
			next, cmd := m.requestContext()
			return next, true, cmd
		}
		return m, true, nil

	case viewInventory:
		leftW := m.inventoryBodyLeftWidth()
		if x <= 0 || x >= leftW {
			return m, false, nil
		}
		services := m.visibleServices()
		if len(services) == 0 {
			return m, false, nil
		}
		filterExtra := 0
		if m.filtering || m.filter != "" {
			filterExtra = 1
		}
		rowStart := bodyStart + 2 + filterExtra
		if y < rowStart || y >= bodyStart+m.bodyHeight()-1 {
			return m, false, nil
		}
		start := clamp(m.offset, 0, len(services)-1)
		index := start + (y - rowStart)
		if index < 0 || index >= len(services) {
			return m, false, nil
		}
		changed := m.cursor != index
		m.cursor = index
		m.focus = focusServices
		if changed {
			m.cveCursor = 0
			m.cveOffset = 0
		}
		m = m.ensureVisible()
		return m, true, nil

	case viewTechnologies:
		leftW := m.inventoryBodyLeftWidth()
		if x <= 0 || x >= leftW {
			return m, false, nil
		}
		if len(m.watchlistItems) == 0 {
			return m, false, nil
		}
		rowStart := bodyStart + 2
		if y < rowStart || y >= bodyStart+m.bodyHeight()-1 {
			return m, false, nil
		}
		rows := max(m.bodyHeight()-3, 1)
		start := clamp(m.watchlistOffset, 0, len(m.watchlistItems)-1)
		if m.watchlistCursor < start {
			start = m.watchlistCursor
		}
		if m.watchlistCursor >= start+rows {
			start = m.watchlistCursor - rows + 1
		}
		index := start + (y - rowStart)
		if index < 0 || index >= len(m.watchlistItems) {
			return m, false, nil
		}
		changed := m.watchlistCursor != index
		m.watchlistCursor = index
		m.focus = focusServices
		if changed {
			m.watchlistCVECursor = 0
			m.watchlistCVEOffset = 0
		}
		m = m.clampWatchlist()
		return m, true, nil
	}
	return m, false, nil
}

func (m Model) priorityBodyLeftWidth() int {
	leftW, _ := m.priorityPanelWidths()
	return leftW - 1
}

func (m Model) inventoryBodyLeftWidth() int {
	leftW := clamp(int(float64(m.width)*0.46), 34, 54)
	if m.width-leftW < 24 {
		leftW = max(m.width-24, 20)
	}
	return leftW - 1
}

type footerHit struct {
	line int
	from int
	to   int
	item footerItem
}

func (m Model) footerHits() []footerHit {
	if m.width <= 0 {
		return nil
	}
	items := m.currentFooterItems()
	hits := make([]footerHit, 0, len(items))
	line, pos := 0, 0
	for _, item := range items {
		width := len([]rune("[" + item.key + "] " + item.label))
		if pos > 0 && pos+2+width > m.width {
			line++
			pos = 0
		}
		if pos > 0 {
			pos += 2
		}
		hits = append(hits, footerHit{line: line, from: pos, to: pos + width, item: item})
		pos += width
	}
	return hits
}

func (m Model) hitFooter(x, y int) (footerItem, bool) {
	footerStart := m.headerHeight() + m.bannerHeight() + m.bodyHeight()
	if y < footerStart {
		return footerItem{}, false
	}
	line := y - footerStart
	for _, hit := range m.footerHits() {
		if hit.line == line && x >= hit.from && x < hit.to {
			return hit.item, true
		}
	}
	return footerItem{}, false
}

func eventKey(action string) tea.KeyPressMsg {
	switch action {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	}
	runes := []rune(action)
	if len(runes) == 0 {
		return tea.KeyPressMsg{}
	}
	return tea.KeyPressMsg{Code: runes[0], Text: action}
}
