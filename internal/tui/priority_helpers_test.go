package tui

import "github.com/fabian/skad/internal/priority"

func (m Model) classifyForTest() Model {
	m.report = priority.Build(m.candidates, m.level, m.epssThreshold)
	return m.clampPriority()
}
