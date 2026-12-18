package tui

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/cvecontext"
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

// contextLines arma el contenido del panel Contexto.
func (m Model) contextLines(width int) []string {
	candidate, ok := m.selectedCandidate()
	if !ok {
		return []string{styleMuted.Render("ningún hallazgo seleccionado")}
	}
	if candidate.CVEID == "" {
		return []string{styleMuted.Render("sin contexto externo")}
	}
	if m.opts.Context == nil {
		return []string{styleMuted.Render("contexto externo no configurado")}
	}

	state, ok := m.contexts[candidate.CVEID]
	if !ok {
		state = contextState{hnLoading: true, nvdLoading: true}
	}
	lines := []string{styleTitle.Render("Hacker News")}
	lines = append(lines, m.hnLines(state, width)...)
	lines = append(lines, styleTitle.Render("NVD"))
	lines = append(lines, m.nvdLines(state, width)...)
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
		lines = append(lines, wrapText(mentionLine(mention), width)...)
		if link := mentionLink(mention); link != "" {
			for _, line := range wrapText("  "+link, width) {
				lines = append(lines, styleMuted.Render(line))
			}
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
		lines = append(lines, wrapText("• "+referenceLabel(ref), width)...)
		lines = append(lines, styleMuted.Render(truncate("  "+ref.URL, width)))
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

func mentionLine(mention cvecontext.Mention) string {
	metrics := fmt.Sprintf("(%d pts · %d com", mention.Points, mention.Comments)
	if mention.Date != "" {
		metrics += " · " + mention.Date
	}
	metrics += ")"
	return fmt.Sprintf("• %s %s", mention.Title, metrics)
}

func referenceLabel(ref cvecontext.Reference) string {
	tags := strings.Join(ref.Tags, ", ")
	source := cvecontext.ReferenceSource(ref.Source, ref.URL)
	switch {
	case tags != "" && source != "":
		return tags + " · " + source
	case tags != "":
		return tags
	case source != "":
		return source
	default:
		return ref.URL
	}
}
