package tui

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/fabian/skad/internal/cvecontext"
)

type fakeContextLoader struct {
	mu       sync.Mutex
	hnCalls  []string
	nvdCalls []string
	hn       cvecontext.HNResult
	nvd      cvecontext.NVDResult
	hnErr    error
	nvdErr   error
	ctxCh    chan context.Context
}

func (f *fakeContextLoader) LoadHN(ctx context.Context, cveID string) (cvecontext.HNResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hnCalls = append(f.hnCalls, cveID)
	if f.ctxCh != nil {
		f.ctxCh <- ctx
	}
	return f.hn, f.hnErr
}

func (f *fakeContextLoader) LoadNVD(_ context.Context, cveID string) (cvecontext.NVDResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nvdCalls = append(f.nvdCalls, cveID)
	return f.nvd, f.nvdErr
}

func (f *fakeContextLoader) calls() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.hnCalls...), append([]string(nil), f.nvdCalls...)
}

func contextTestModel(loader ContextLoader) Model {
	m := NewModel(context.Background(), Options{Hostname: "demo-host", Context: loader})
	m = m.withInventory(testBundle())
	m.cves = testModel().cves
	m.width, m.height = 100, 30
	m.view = viewPriority
	return m.classifyForTest()
}

func collectMsgs(cmd tea.Cmd) []tea.Msg {
	if cmd == nil {
		return nil
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		out := make([]tea.Msg, 0, len(batch))
		for _, child := range batch {
			out = append(out, collectMsgs(child)...)
		}
		return out
	}
	return []tea.Msg{msg}
}

func syncModel(t *testing.T, model Model, msgs []tea.Msg) Model {
	t.Helper()
	for _, msg := range msgs {
		next, _ := model.Update(msg)
		typed, ok := next.(Model)
		if !ok {
			t.Fatalf("Update devolvió %T", next)
		}
		model = typed
	}
	return model
}

func TestModeloSolicitaContextoAlSeleccionarCVE(t *testing.T) {
	loader := &fakeContextLoader{
		hn:  cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "titular"}}},
		nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{URL: "https://example.com", Source: "vendor"}}},
	}
	model := contextTestModel(loader)
	model.priorityCursor = 1

	model, cmd := updateKey(t, model, "j")
	msgs := collectMsgs(cmd)

	hnCalls, nvdCalls := loader.calls()
	if len(hnCalls) != 1 || hnCalls[0] != "CVE-2025-0001" {
		t.Fatalf("llamadas HN = %v", hnCalls)
	}
	if len(nvdCalls) != 1 || nvdCalls[0] != "CVE-2025-0001" {
		t.Fatalf("llamadas NVD = %v", nvdCalls)
	}
	if len(msgs) != 2 {
		t.Fatalf("mensajes = %d, quiero 2", len(msgs))
	}

	model = syncModel(t, model, msgs)
	state, ok := model.contexts["CVE-2025-0001"]
	if !ok || state.hnLoading || state.nvdLoading {
		t.Fatalf("estado = %+v", state)
	}
	if len(state.hn.Mentions) != 1 || len(state.nvd.References) != 1 {
		t.Fatalf("contexto aplicado = %+v", state)
	}
}

func TestContextoIgnoraRespuestaVieja(t *testing.T) {
	loader := &fakeContextLoader{}
	model := contextTestModel(loader)
	model.priorityCursor = 1
	model, _ = updateKey(t, model, "j")
	seq := model.contextSeq

	stale := contextMsg{
		seq: seq - 1, cveID: "CVE-2026-0002", source: "hn",
		hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "respuesta vieja"}}},
	}
	model = syncModel(t, model, []tea.Msg{stale})
	if strings.Contains(renderASCII(model.render()), "respuesta vieja") {
		t.Fatal("se aplicó una respuesta de una secuencia anterior")
	}

	fresh := contextMsg{
		seq: seq, cveID: "CVE-2025-0001", source: "hn",
		hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "respuesta fresca"}}},
	}
	model = syncModel(t, model, []tea.Msg{fresh})
	content := renderASCII(strings.Join(model.contextLines(120), "\n"))
	if !strings.Contains(content, "respuesta fresca") {
		t.Fatalf("no se aplicó la respuesta vigente:\n%s", content)
	}
	if strings.Contains(content, "respuesta vieja") {
		t.Fatalf("se conservó la respuesta vieja:\n%s", content)
	}
}

func TestContextoActualizaAlCambiarSeleccion(t *testing.T) {
	loader := &fakeContextLoader{}
	model := contextTestModel(loader)
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "mención anterior"}}},
		},
	}

	model, _ = updateKey(t, model, "j")
	view := renderASCII(model.render())
	if strings.Contains(view, "mención anterior") {
		t.Fatalf("el panel conserva el contexto de otra selección:\n%s", view)
	}
	if !strings.Contains(view, "sin contexto externo") {
		t.Fatalf("el hallazgo sin CVE debe indicar que no hay contexto:\n%s", view)
	}
}

func TestHallazgoSinCVENoSolicitaContexto(t *testing.T) {
	loader := &fakeContextLoader{}
	model := contextTestModel(loader)

	model, cmd := updateKey(t, model, "j")
	// Cursor 1 es el hallazgo de Telnet, sin CVE.
	if cmd != nil {
		t.Fatalf("un hallazgo sin CVE no debe lanzar comandos: %T", cmd())
	}
	hnCalls, nvdCalls := loader.calls()
	if len(hnCalls) != 0 || len(nvdCalls) != 0 {
		t.Fatalf("llamadas = %v / %v, quiero ninguna", hnCalls, nvdCalls)
	}
}

func TestContextoNoMutaElModeloOriginal(t *testing.T) {
	loader := &fakeContextLoader{}
	original := contextTestModel(loader)
	original.contexts = map[string]contextState{
		"CVE-2026-0002": {hnLoading: true},
	}
	beforeSeq := original.contextSeq

	clone := original
	next, _ := clone.Update(contextMsg{
		seq: beforeSeq, cveID: "CVE-2026-0002", source: "hn",
		hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{Title: "nueva"}}},
	})
	updated := next.(Model)

	state, ok := original.contexts["CVE-2026-0002"]
	if !ok || !state.hnLoading || len(state.hn.Mentions) != 0 {
		t.Fatalf("el mapa original fue mutado: %+v", state)
	}
	state = updated.contexts["CVE-2026-0002"]
	if state.hnLoading || len(state.hn.Mentions) != 1 {
		t.Fatalf("el estado copiado no aplicó el resultado: %+v", state)
	}
}

func TestRecargaSolicitaContexto(t *testing.T) {
	loader := &fakeContextLoader{}
	model := contextTestModel(loader)
	model.opts.Inventory = commandsOptions(t)

	model, cmd := updateKey(t, model, "r")
	if cmd == nil {
		t.Fatal("r no devolvió comandos")
	}
	collectMsgs(cmd)
	hnCalls, nvdCalls := loader.calls()
	if len(hnCalls) != 1 || hnCalls[0] != "CVE-2026-0002" {
		t.Fatalf("llamadas HN tras r = %v", hnCalls)
	}
	if len(nvdCalls) != 1 || nvdCalls[0] != "CVE-2026-0002" {
		t.Fatalf("llamadas NVD tras r = %v", nvdCalls)
	}
	if !model.loading {
		t.Fatal("r debe activar el estado de carga del inventario")
	}
}

func TestPanelContextoAlLadoDeSolucion(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	view := renderASCII(model.render())

	solucion := strings.Index(view, "Solución")
	contexto := strings.Index(view, "Noticias")
	if solucion < 0 || contexto < 0 {
		t.Fatalf("faltan los paneles Solución y Noticias:\n%s", view)
	}
	if solucion > contexto {
		t.Fatalf("Contexto debe estar a la derecha de Solución:\n%s", view)
	}
}

func TestContextoMuestraCarga(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {hnLoading: true, nvdLoading: true},
	}

	view := renderASCII(model.render())
	if !strings.Contains(view, "consultando") {
		t.Fatalf("falta el estado de carga:\n%s", view)
	}
}

func TestContextoTapaUUIDDeFuenteNVD(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{
				URL: "https://sshhole.com", Source: "134c704f-9b21-4f2e-91b3-4a467353bcc0",
				Tags: []string{"Third Party Advisory"},
			}}},
		},
	}
	view := renderASCII(strings.Join(model.contextLines(120), "\n"))
	if strings.Contains(view, "134c704f-9b21-4f2e-91b3-4a467353bcc0") {
		t.Fatalf("Noticias mostró el UUID como fuente:\n%s", view)
	}
	if !strings.Contains(view, "CISA-ADP") {
		t.Fatalf("Noticias no resolvió la fuente a CISA-ADP:\n%s", view)
	}
}

func TestContextoMuestraFuenteNoDisponible(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hnErr: errors.New("sin red"),
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{
				URL: "https://example.com/aviso", Source: "security@apache.org",
				Tags: []string{"Vendor Advisory"},
			}}},
		},
	}

	view := renderASCII(strings.Join(model.contextLines(120), "\n"))
	if !strings.Contains(view, "no disponible") && !strings.Contains(view, "sin datos") {
		t.Fatalf("HN caído debe indicar que no está disponible:\n%s", view)
	}
	if !strings.Contains(view, "security@apache.org") {
		t.Fatalf("NVD debe conservar su contenido:\n%s", view)
	}
}

func TestContextoSinCVE(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	for i, candidate := range model.visibleCandidates() {
		if candidate.Kind == "telnet" {
			model.priorityCursor = i
		}
	}
	model = model.clampPriority()

	view := renderASCII(model.render())
	if !strings.Contains(view, "sin contexto externo") {
		t.Fatalf("un hallazgo sin CVE debe decirlo:\n%s", view)
	}
}

func TestContextoSinLoader(t *testing.T) {
	model := priorityTestModel()
	view := renderASCII(strings.Join(model.contextLines(120), "\n"))
	if !strings.Contains(view, "contexto externo no configurado") {
		t.Fatalf("sin loader el panel debe ser explícito:\n%s", view)
	}
	if !strings.Contains(view, "Voz del CVE") {
		t.Fatalf("sin loader debe mostrar la voz local:\n%s", view)
	}
}

func TestContextoMuestraMencionesYReferencias(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.width, model.height = 140, 40
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{
				Title: "Titular de ejemplo", URL: "https://example.com/hn",
				Domain: "example.com", Points: 128, Comments: 42, Date: "2026-12-02",
			}}},
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{
				URL: "https://example.com/aviso", Source: "security@apache.org",
				Tags: []string{"Vendor Advisory"},
			}}},
		},
	}

	view := renderASCII(strings.Join(model.contextLines(120), "\n"))
	for _, needle := range []string{
		"Titular de ejemplo", "128 pts", "42 com", "2026-12-02",
		"Vendor Advisory", "security@apache.org",
	} {
		if !strings.Contains(view, needle) {
			t.Fatalf("el panel Contexto no muestra %q:\n%s", needle, view)
		}
	}
}

func TestContextoAvisoDeCacheVencida(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.width, model.height = 74, 30
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn:  cvecontext.HNResult{Status: "respaldo", UpdatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)},
			nvd: cvecontext.NVDResult{Status: "respaldo", UpdatedAt: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)},
		},
	}

	view := renderASCII(strings.Join(model.contextLines(120), "\n"))
	for _, needle := range []string{"sin menciones", "dato antiguo", "2026-12-05", "sin referencias"} {
		if !strings.Contains(view, needle) {
			t.Fatalf("el aviso de caché vencida no muestra %q:\n%s", needle, view)
		}
	}
}

func TestHallazgoSinCVECancelaCargaAnterior(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	cancelled := false
	model.contextCancel = func() { cancelled = true }
	model.contextSeq = 7

	model, _ = updateKey(t, model, "j")
	if !cancelled {
		t.Fatal("pasar a un hallazgo sin CVE debe cancelar la carga vigente")
	}
	if model.contextSeq != 8 {
		t.Fatalf("secuencia = %d, quiero 8", model.contextSeq)
	}
}

func TestCloseCancelaContextoDeCarga(t *testing.T) {
	loader := &fakeContextLoader{ctxCh: make(chan context.Context, 2)}
	initial := contextTestModel(loader)
	_, cmd := initial.requestContext()

	done := make(chan struct{})
	go func() {
		collectMsgs(cmd)
		close(done)
	}()

	var child context.Context
	select {
	case child = <-loader.ctxCh:
	case <-time.After(time.Second):
		t.Fatal("no arrancó la carga de contexto")
	}

	initial.Close()
	select {
	case <-child.Done():
	case <-time.After(time.Second):
		t.Fatal("Close no canceló el contexto de carga")
	}
	<-done
}

func TestContextoAnchoReducidoSinDesborde(t *testing.T) {
	model := contextTestModel(&fakeContextLoader{})
	model.width, model.height = 74, 30
	model.contexts = map[string]contextState{
		"CVE-2026-0002": {
			hn: cvecontext.HNResult{Mentions: []cvecontext.Mention{{
				Title: strings.Repeat("titular largo ", 6), Points: 999, Comments: 99, Date: "2026-12-02",
			}}},
			nvd: cvecontext.NVDResult{References: []cvecontext.Reference{{
				URL: "https://example.com/" + strings.Repeat("ruta/", 12), Source: "security@apache.org",
				Tags: []string{"Vendor Advisory"},
			}}},
		},
	}

	view := renderASCII(model.render())
	for i, line := range strings.Split(view, "\n") {
		if width := len([]rune(line)); width > 74 {
			t.Fatalf("línea %d mide %d, máximo 74:\n%s", i+1, width, view)
		}
	}
}
