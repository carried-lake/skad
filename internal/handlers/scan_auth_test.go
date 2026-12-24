package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/ingest"
)

type fakeScanTokens struct {
	hosts map[string]string
	err   error
}

func (f *fakeScanTokens) LookupTokenHost(_ context.Context, tokenHash string) (*string, error) {
	if f.err != nil {
		return nil, f.err
	}
	host, ok := f.hosts[tokenHash]
	if !ok {
		return nil, nil
	}
	return &host, nil
}

func TestRequireScanAuth(t *testing.T) {
	const apiKey = "clave-admin"
	const agentToken = "skad_agent_token_web"
	const otherToken = "skad_agent_token_db"
	tokens := &fakeScanTokens{hosts: map[string]string{
		ingest.HashAgentToken(agentToken): "ci-web-01",
		ingest.HashAgentToken(otherToken): "ci-db-01",
	}}
	handler := RequireScanAuth(apiKey, tokens, func(w http.ResponseWriter, r *http.Request) {
		principal := scanPrincipalFromContext(r.Context())
		if principal.Admin {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("X-Host", principal.Host)
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name   string
		header string
		want   int
		host   string
	}{
		{"sin API key no valida token", "", http.StatusUnauthorized, ""},
		{"admin API key", "Bearer " + apiKey, http.StatusNoContent, ""},
		{"token activo", "Bearer " + agentToken, http.StatusOK, "ci-web-01"},
		{"token de otro host", "Bearer " + otherToken, http.StatusOK, "ci-db-01"},
		{"sin header", "", http.StatusUnauthorized, ""},
		{"token desconocido", "Bearer desconocido", http.StatusUnauthorized, ""},
		{"prefijo inválido", "Token " + agentToken, http.StatusUnauthorized, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/scans", nil)
			if c.header != "" {
				req.Header.Set("Authorization", c.header)
			}
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != c.want {
				t.Fatalf("status = %d, quiero %d: %s", rec.Code, c.want, rec.Body.String())
			}
			if c.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("falta challenge Bearer")
			}
			if c.want == http.StatusOK && rec.Header().Get("X-Host") != c.host {
				t.Fatalf("host = %q, quiero %q", rec.Header().Get("X-Host"), c.host)
			}
		})
	}

	sinKey := RequireScanAuth("", tokens, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("no debía llegar al handler")
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer "+agentToken)
	sinKey(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("sin API_KEY status = %d, quiero 503", rec.Code)
	}

	fallaLookup := RequireScanAuth(apiKey, &fakeScanTokens{err: errors.New("db caída")},
		func(w http.ResponseWriter, r *http.Request) { t.Fatal("no debía llegar") })
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer "+agentToken)
	fallaLookup(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("fallo lookup status = %d, quiero 500", rec.Code)
	}
}

func TestScanTokenHostDistintoDevuelve403(t *testing.T) {
	const apiKey = "clave-admin"
	const agentToken = "skad_agent_token_web"
	tokens := &fakeScanTokens{hosts: map[string]string{
		ingest.HashAgentToken(agentToken): "ci-web-01",
	}}
	scanStore := &fakeScanStore{}
	ingestHandler := RequireScanAuth(apiKey, tokens, (&ScansHandler{Store: scanStore}).Ingest)

	body := strings.Replace(scanValido, `"host": "ci-web-01"`, `"host": "ci-db-01"`, 1)
	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+agentToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	ingestHandler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, quiero 403: %s", rec.Code, rec.Body.String())
	}
	if scanStore.calls != 0 {
		t.Fatal("no debía escribir con host distinto")
	}
	if len(scanStore.touchCalls) != 1 || scanStore.touchCalls[0] != "ci-web-01" {
		t.Fatalf("contacto del token = %v, quiero solo ci-web-01", scanStore.touchCalls)
	}
	if !strings.Contains(rec.Body.String(), "ci-web-01") ||
		!strings.Contains(rec.Body.String(), "ci-db-01") {
		t.Fatalf("body = %q, quiero explicar la discrepancia", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
	req.Header.Set("Authorization", "Bearer "+agentToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	ingestHandler(rec, req)
	if rec.Code != http.StatusOK || scanStore.calls != 1 {
		t.Fatalf("host correcto status = %d, llamadas = %d", rec.Code, scanStore.calls)
	}
	if len(scanStore.touchCalls) != 2 || scanStore.touchCalls[1] != "ci-web-01" {
		t.Fatalf("contactos tras segundo envío = %v", scanStore.touchCalls)
	}
}

func TestScanTokenCuerpoInvalidoRegistraContacto(t *testing.T) {
	const apiKey = "clave-admin"
	const agentToken = "skad_agent_token_web"
	tokens := &fakeScanTokens{hosts: map[string]string{
		ingest.HashAgentToken(agentToken): "ci-web-01",
	}}
	scanStore := &fakeScanStore{}
	handler := RequireScanAuth(apiKey, tokens, (&ScansHandler{Store: scanStore}).Ingest)

	req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(`{`))
	req.Header.Set("Authorization", "Bearer "+agentToken)
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, quiero 400", rec.Code)
	}
	if scanStore.calls != 0 {
		t.Fatal("no debía ingerir un cuerpo inválido")
	}
	if len(scanStore.touchCalls) != 1 || scanStore.touchCalls[0] != "ci-web-01" {
		t.Fatalf("contactos = %v, quiero ci-web-01 antes de validar el cuerpo", scanStore.touchCalls)
	}
}

func TestScanTokenRevocadoNoRegistraContacto(t *testing.T) {
	const apiKey = "clave-admin"
	const agentToken = "skad_agent_token_web"
	tokens := &fakeScanTokens{hosts: map[string]string{}}
	scanStore := &fakeScanStore{}
	handler := RequireScanAuth(apiKey, tokens, (&ScansHandler{Store: scanStore}).Ingest)

	for _, auth := range []string{"Bearer " + agentToken, ""} {
		req := httptest.NewRequest(http.MethodPost, "/api/scans", strings.NewReader(scanValido))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("auth %q status = %d, quiero 401", auth, rec.Code)
		}
	}
	if len(scanStore.touchCalls) != 0 || scanStore.calls != 0 {
		t.Fatalf("credencial inválida tocó store: touch=%v calls=%d",
			scanStore.touchCalls, scanStore.calls)
	}
}

func TestScanTokenNoAutenticaOtrasRutasNiPanel(t *testing.T) {
	const apiKey = "clave-admin"
	const agentToken = "skad_agent_token_web"
	okHandler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	apiAuth := RequireAuth(apiKey, okHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/cves", nil)
	req.Header.Set("Authorization", "Bearer "+agentToken)
	rec := httptest.NewRecorder()
	apiAuth(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token de agente en /api/cves = %d, quiero 401", rec.Code)
	}

	// El token tampoco pasa el login del panel ni la auth de escaneo de otro host.
	panelAuth := NewPanelAuth(apiKey, false)
	form := url.Values{"clave": {agentToken}, "return_to": {"/"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	panelAuth.Login(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token de agente en login del panel = %d, quiero 401", rec.Code)
	}

	// Y un token desconocido/revocado no autentica /api/scans.
	revocado := RequireScanAuth(apiKey, &fakeScanTokens{hosts: map[string]string{}}, okHandler)
	req = httptest.NewRequest(http.MethodPost, "/api/scans", nil)
	req.Header.Set("Authorization", "Bearer "+agentToken)
	rec = httptest.NewRecorder()
	revocado(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token revocado = %d, quiero 401", rec.Code)
	}
}
