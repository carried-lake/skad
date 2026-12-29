package scanpush

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/ingest"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/store"
	"github.com/fabian/skad/internal/store/sqlite"
	"github.com/fabian/skad/internal/triage"
)

func envMap(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestConfigFromEnv(t *testing.T) {
	base := map[string]string{
		"SKAD_SERVER_URL": "https://skad.example.test",
		"SKAD_API_KEY":    "secreto-agente",
		"SKAD_HOST":       "ci-web-01",
	}

	cfg, err := ConfigFromEnv(envMap(base))
	if err != nil {
		t.Fatalf("config válida: %v", err)
	}
	if !cfg.Enabled || cfg.BaseURL != "https://skad.example.test" ||
		cfg.Token != "secreto-agente" || cfg.Host != "ci-web-01" {
		t.Fatalf("cfg = %+v", cfg)
	}

	disabled, err := ConfigFromEnv(envMap(map[string]string{
		"SKAD_API_KEY": "no-se-imprime", "SKAD_HOST": "ci-web-01",
	}))
	if err != nil {
		t.Fatalf("URL vacía debía deshabilitar sin error: %v", err)
	}
	if disabled.Enabled || disabled.BaseURL != "" {
		t.Fatalf("disabled = %+v", disabled)
	}

	cases := []struct {
		name  string
		env   map[string]string
		want  string
		avoid string
	}{
		{
			name: "url relativa",
			env: map[string]string{
				"SKAD_SERVER_URL": "/api", "SKAD_API_KEY": "token-oculto",
				"SKAD_HOST": "ci-web-01",
			},
			want: "SKAD_SERVER_URL", avoid: "token-oculto",
		},
		{
			name: "url sin host",
			env: map[string]string{
				"SKAD_SERVER_URL": "http:///api", "SKAD_API_KEY": "token-oculto",
				"SKAD_HOST": "ci-web-01",
			},
			want: "SKAD_SERVER_URL", avoid: "token-oculto",
		},
		{
			name: "url sin token",
			env: map[string]string{
				"SKAD_SERVER_URL": "http://127.0.0.1:8080", "SKAD_HOST": "ci-web-01",
			},
			want: "SKAD_API_KEY",
		},
		{
			name: "sin host explícito",
			env: map[string]string{
				"SKAD_SERVER_URL": "http://127.0.0.1:8080",
				"SKAD_API_KEY":    "token-oculto",
			},
			want: "host", avoid: "token-oculto",
		},
		{
			name: "host inválido",
			env: map[string]string{
				"SKAD_SERVER_URL": "http://127.0.0.1:8080",
				"SKAD_API_KEY":    "token-oculto", "SKAD_HOST": "host/con/barra",
			},
			want: "host", avoid: "token-oculto",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ConfigFromEnv(envMap(c.env))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, quiero que nombre %q", err, c.want)
			}
			if c.avoid != "" && strings.Contains(err.Error(), c.avoid) {
				t.Fatalf("err = %v, no debe filtrar el token", err)
			}
		})
	}
}

func TestBuildPayloadV3(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{
				{
					Name: "apache2", Kind: "systemd", Version: "2.4.66",
					Product: "apache", CPE: &discovery.CPE{Vendor: "apache", Product: "http_server"},
				},
				{Name: "sin-cpe", Kind: "systemd", Version: "1.0", Product: "custom"},
			},
		},
		ContractVersion: 2,
		Host:            "ci-web-01",
		AgentID:         "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		ScannedAt:       scanned,
		Sources:         []store.Source{{Name: "osv", UpdatedAt: scanned.Add(-time.Hour)}},
	}
	payload := BuildPayload(output, nil)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, banned := range []string{"priority", "changes", "warnings"} {
		if _, ok := top[banned]; ok {
			t.Fatalf("el payload no debe incluir %q: %s", banned, raw)
		}
	}
	allowed := map[string]bool{
		"contract_version": true, "host": true, "agent_id": true,
		"scanned_at": true, "services": true, "sources": true, "findings": true,
		"triage": true,
	}
	for key := range top {
		if !allowed[key] {
			t.Fatalf("campo inesperado %q en payload: %s", key, raw)
		}
	}
	if string(top["contract_version"]) != "3" ||
		string(top["host"]) != `"ci-web-01"` ||
		string(top["agent_id"]) != `"0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e"` {
		t.Fatalf("cabecera = %s", raw)
	}
	if !payload.ScannedAt.Equal(scanned) || payload.ScannedAt.Location() != time.UTC {
		t.Fatalf("scanned_at = %v, quiero UTC", payload.ScannedAt)
	}
	if len(payload.Services) != 2 {
		t.Fatalf("services = %+v", payload.Services)
	}
	if payload.Services[0].CPE == nil || payload.Services[0].CPE.Vendor != "apache" ||
		payload.Services[0].CPE.Product != "http_server" {
		t.Fatalf("cpe = %+v", payload.Services[0].CPE)
	}
	if payload.Services[1].CPE != nil {
		t.Fatalf("sin-cpe = %+v", payload.Services[1].CPE)
	}
	if payload.Services[0].Name != "apache2" || payload.Services[0].Kind != "systemd" ||
		payload.Services[0].Version != "2.4.66" || payload.Services[0].Product != "apache" {
		t.Fatalf("servicio = %+v", payload.Services[0])
	}
}

func TestBuildPayloadIncluyeHallazgos(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{}, All: []discovery.Service{},
		},
		ContractVersion: 2,
		Host:            "ci-web-01",
		AgentID:         "agent-1",
		ScannedAt:       scanned,
		Priority: priority.Report{
			Actuar: []priority.Candidate{{
				Key: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001",
				Kind: priority.KindCVE, Service: "apache2", Severity: "ALTA",
				InstalledVersion: "2.4.62-1~deb13u1",
				FixedVersion:     "2.4.66-1~deb13u1",
				Evidence:         "escucha en 0.0.0.0:80", Source: "osv",
			}},
			Revisar: []priority.Candidate{{
				Key: "cve:CVE-2026-0002:nginx", CVEID: "CVE-2026-0002",
				Kind: priority.KindCVE, Service: "nginx", Severity: "MEDIA",
				InstalledVersion: "1.24.0-1", Evidence: "CVE-2026-0002",
			}},
		},
	}
	payload := BuildPayload(output, nil)
	if payload.ContractVersion != 3 || len(payload.Findings) != 2 {
		t.Fatalf("payload = %+v", payload)
	}
	primero := payload.Findings[0]
	if primero.Key != "cve:CVE-2026-0001:apache2" || primero.CVEID != "CVE-2026-0001" ||
		primero.Service != "apache2" || primero.Version != "2.4.62-1~deb13u1" ||
		primero.FixedVersion != "2.4.66-1~deb13u1" || primero.Severity != "ALTA" ||
		primero.Evidence != "escucha en 0.0.0.0:80" || primero.Source != "osv" {
		t.Fatalf("primer hallazgo = %+v", primero)
	}
	segundo := payload.Findings[1]
	if segundo.Key != "cve:CVE-2026-0002:nginx" || segundo.Version != "1.24.0-1" ||
		segundo.FixedVersion != "" || segundo.Source != "" || segundo.Severity != "MEDIA" {
		t.Fatalf("segundo hallazgo = %+v", segundo)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, campo := range []string{
		`"findings":[`, `"key":"cve:CVE-2026-0001:apache2"`,
		`"version":"2.4.62-1~deb13u1"`, `"fixed_version":"2.4.66-1~deb13u1"`,
		`"evidence":"escucha en 0.0.0.0:80"`, `"source":"osv"`,
	} {
		if !strings.Contains(string(raw), campo) {
			t.Fatalf("falta %s en %s", campo, raw)
		}
	}
}

func TestBuildPayloadSoloCVEsVisibles(t *testing.T) {
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{}, All: []discovery.Service{},
		},
		Host: "ci-web-01", AgentID: "agent-1", ScannedAt: time.Now().UTC(),
		Priority: priority.Report{
			Actuar: []priority.Candidate{
				{Key: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001",
					Kind: priority.KindCVE, Service: "apache2",
					Severity: "ALTA", InstalledVersion: "2.4.62-1", Evidence: "x"},
				{Key: "telnet-23", Kind: "telnet", Service: "host",
					Severity: "alta", Evidence: "puerto 23"},
				{Key: "cve:CVE-2026-0001:apache2", CVEID: "CVE-2026-0001",
					Kind: priority.KindCVE, Service: "apache2",
					Severity: "ALTA", InstalledVersion: "2.4.62-1", Evidence: "x"},
			},
			Revisar: []priority.Candidate{
				{Key: "all-interfaces", Kind: "all-interfaces", Service: "host",
					Severity: "media", Evidence: "0.0.0.0"},
			},
		},
	}
	payload := BuildPayload(output, nil)
	if len(payload.Findings) != 1 {
		t.Fatalf("findings = %+v, quiero solo el CVE deduplicado", payload.Findings)
	}
	if payload.Findings[0].CVEID != "CVE-2026-0001" {
		t.Fatalf("finding = %+v", payload.Findings[0])
	}
}

func TestBuildPayloadSinHallazgosListaVacia(t *testing.T) {
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{}, All: []discovery.Service{},
		},
		Host: "ci-web-01", AgentID: "agent-1", ScannedAt: time.Now().UTC(),
	}
	payload := BuildPayload(output, nil)
	if payload.Findings == nil || len(payload.Findings) != 0 {
		t.Fatalf("findings = %#v, quiero lista vacía no nil", payload.Findings)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"findings":[]`) {
		t.Fatalf("payload sin hallazgos no emite lista vacía: %s", raw)
	}
}

func TestBuildPayloadIncluyeSO(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Distro:         "debian",
			OSName:         "Debian",
			OSVersion:      "13",
			OSBuild:        "build-1",
			OSArchitecture: "amd64",
			PackageBackend: "dpkg",
			PackageSource:  "fixtures",
			Services:       []discovery.Service{},
			All:            []discovery.Service{},
		},
		ContractVersion: 2,
		Host:            "ci-web-01",
		AgentID:         "agent-1",
		ScannedAt:       scanned,
	}
	payload := BuildPayload(output, nil)
	if payload.Distro != "debian" || payload.OSName != "Debian" ||
		payload.OSVersion != "13" || payload.OSBuild != "build-1" ||
		payload.OSArchitecture != "amd64" || payload.PackageBackend != "dpkg" ||
		payload.PackageSource != "fixtures" {
		t.Fatalf("payload sin SO: %+v", payload)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, campo := range []string{`"distro":"debian"`, `"os_name":"Debian"`,
		`"os_version":"13"`, `"os_build":"build-1"`, `"os_architecture":"amd64"`,
		`"package_backend":"dpkg"`, `"package_source":"fixtures"`} {
		if !strings.Contains(string(raw), campo) {
			t.Fatalf("falta %s en %s", campo, raw)
		}
	}
}

func TestBuildPayloadIncluyeServiciosSinCPE(t *testing.T) {
	scanned := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{
				{Name: "apache2", Kind: "systemd", Version: "2.4.66", Product: "apache",
					CPE: &discovery.CPE{Vendor: "apache", Product: "http_server"}},
			},
			All: []discovery.Service{
				{Name: "apache2", Kind: "systemd", Version: "2.4.66", Product: "apache",
					CPE: &discovery.CPE{Vendor: "apache", Product: "http_server"}},
				{Name: "cron", Kind: "systemd", Version: "3.0", Product: "cron"},
				{Name: "systemd-journald", Kind: "systemd", Version: "257"},
				{Name: "dbus.service", Kind: "systemd", Version: "1.14"},
			},
		},
		ContractVersion: 2,
		Host:            "ci-web-01",
		AgentID:         "agent-1",
		ScannedAt:       scanned,
	}
	payload := BuildPayload(output, nil)
	porNombre := make(map[string]ingest.Service)
	for _, service := range payload.Services {
		porNombre[service.Name] = service
	}
	if len(porNombre) != 2 {
		t.Fatalf("servicios = %+v, quiero apache2 y cron sin internos", payload.Services)
	}
	if _, ok := porNombre["systemd-journald"]; ok {
		t.Fatal("no debe incluir systemd-journald")
	}
	if _, ok := porNombre["dbus"]; ok {
		t.Fatal("no debe incluir dbus")
	}
	apache, ok := porNombre["apache2"]
	if !ok || apache.CPE == nil || apache.CPE.Product != "http_server" ||
		apache.Kind != "systemd" || apache.Version != "2.4.66" || apache.Product != "apache" {
		t.Fatalf("apache2 = %+v/%v", apache, ok)
	}
	cron, ok := porNombre["cron"]
	if !ok || cron.CPE != nil || cron.Kind != "systemd" || cron.Version != "3.0" ||
		cron.Product != "cron" {
		t.Fatalf("cron = %+v/%v", cron, ok)
	}
}

func TestClientPush(t *testing.T) {
	var calls int
	var gotMethod, gotPath, gotCT, gotAuth string
	var gotBody []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ingest.Result{
			Host: "ci-web-01", Services: 2, Mapped: 1, Unmapped: 1, Replaced: 1,
		})
	}))
	defer server.Close()

	cfg := Config{Enabled: true, BaseURL: server.URL, Token: "token-agente", Host: "ci-web-01"}
	client := NewClient(cfg)
	if client.HTTPClient == nil || client.HTTPClient.Timeout != 10*time.Second {
		t.Fatalf("timeout = %+v, quiero 10s", client.HTTPClient)
	}
	payload := ingest.Payload{
		ContractVersion: 2, Host: "ci-web-01",
		AgentID:   "0b0e7c2d-3d5a-4d6e-9b0f-8f5f4a1c2d3e",
		ScannedAt: time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
		Services:  []ingest.Service{{Name: "apache2"}},
	}
	result, err := client.Push(context.Background(), payload)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if result.Host != "ci-web-01" || result.Services != 2 || result.Mapped != 1 ||
		result.Unmapped != 1 || result.Replaced != 1 {
		t.Fatalf("resultado = %+v", result)
	}
	if calls != 1 || gotMethod != http.MethodPost || gotPath != "/api/scans" ||
		gotCT != "application/json" || gotAuth != "Bearer token-agente" {
		t.Fatalf("request = %d %s %s ct=%q auth=%q", calls, gotMethod, gotPath, gotCT, gotAuth)
	}
	var received ingest.Payload
	if err := json.Unmarshal(gotBody, &received); err != nil {
		t.Fatalf("body inválido: %v", err)
	}
	if received.AgentID != payload.AgentID || received.Host != "ci-web-01" {
		t.Fatalf("body = %+v", received)
	}

	for _, status := range []int{401, 403, 409, 500} {
		var bodyText string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, bodyText, status)
		}))
		client := NewClient(Config{BaseURL: server.URL, Token: "token"})
		bodyText = "mensaje del servidor " + http.StatusText(status)
		_, err := client.Push(context.Background(), payload)
		var httpErr *HTTPError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != status ||
			!strings.Contains(err.Error(), bodyText) ||
			!strings.Contains(err.Error(), strconv.Itoa(status)) {
			server.Close()
			t.Fatalf("status %d: err = %v", status, err)
		}
		if !strings.Contains(err.Error(), "mensaje del servidor") {
			server.Close()
			t.Fatalf("status %d: err sin cuerpo = %v", status, err)
		}
		server.Close()
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
	}))
	defer slow.Close()
	client = NewClient(Config{BaseURL: slow.URL, Token: "token"})
	client.HTTPClient.Timeout = 20 * time.Millisecond
	_, err = client.Push(context.Background(), payload)
	if err == nil {
		t.Fatal("debía fallar por timeout")
	}
}

func TestBuildPayloadEnriquecidoExposicionYTriage(t *testing.T) {
	epss := 0.91
	percentile := 0.98
	updated := time.Date(2026, 12, 6, 17, 30, 0, 0, time.UTC)
	output := inventory.Output{
		Inventory: &discovery.Inventory{Services: []discovery.Service{}, All: []discovery.Service{}},
		Host:      "ci-web-01", AgentID: "agent-1",
		ScannedAt: time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC),
		Priority: priority.Report{
			Actuar: []priority.Candidate{{
				Key: "cve:CVE-2026-0001:apache2", Kind: priority.KindCVE,
				CVEID: "CVE-2026-0001", Service: "apache2", Severity: "ALTA",
				InstalledVersion: "2.4.62-1", FixedVersion: "2.4.66-1",
				Evidence: "escucha en 0.0.0.0:80", Source: "osv",
				Exposed: true, KEV: true, KEVDateAdded: "2026-01-15",
				EPSS: &epss, EPSSPercentile: &percentile, Action: priority.ActionActuar,
			}},
		},
		Findings: []exposure.Finding{
			{ID: "exposure:telnet:tcp/23", Kind: exposure.KindTelnet, Severity: "media",
				Service: "tcp/23", Evidence: "ss: 0.0.0.0:23 (todas)"},
			{ID: "exposure:ssh-unused:alice", Kind: exposure.KindSSHUnused, Severity: "media",
				Service: "sshd", Evidence: "authorized_keys", Source: "lastlog", Priority: "actuar"},
		},
	}
	states := map[string]store.TriageEntry{
		"exposure:telnet:tcp/23": {Key: "exposure:telnet:tcp/23", State: triage.RiesgoAceptado,
			Note: "red interna", UpdatedAt: updated},
		"cve:CVE-2026-0001:apache2": {Key: "cve:CVE-2026-0001:apache2", State: triage.Mitigado,
			Note: "parche pendiente", UpdatedAt: updated.Add(-time.Hour)},
	}
	payload := BuildPayload(output, states)
	if payload.Triage == nil || len(*payload.Triage) != 2 {
		t.Fatalf("triage = %v", payload.Triage)
	}
	if (*payload.Triage)[0].Key != "cve:CVE-2026-0001:apache2" ||
		(*payload.Triage)[1].Key != "exposure:telnet:tcp/23" {
		t.Fatalf("triage sin orden por clave: %+v", *payload.Triage)
	}
	if len(payload.Findings) != 3 {
		t.Fatalf("findings = %+v", payload.Findings)
	}
	cve := payload.Findings[0]
	if cve.Kind != "cve" || cve.Priority != "actuar" || !cve.Exposed || !cve.KEV ||
		cve.KEVDateAdded != "2026-01-15" || cve.EPSS == nil || *cve.EPSS != 0.91 ||
		cve.EPSSPercentile == nil || *cve.EPSSPercentile != 0.98 {
		t.Fatalf("CVE enriquecida = %+v", cve)
	}
	telnet := payload.Findings[1]
	if telnet.Kind != "telnet" || telnet.CVEID != "" || telnet.Version != "" ||
		telnet.Priority != "revisar" || telnet.Service != "tcp/23" {
		t.Fatalf("exposición telnet = %+v", telnet)
	}
	ssh := payload.Findings[2]
	if ssh.Kind != "ssh-unused" || ssh.Priority != "actuar" || ssh.Source != "lastlog" {
		t.Fatalf("exposición ssh = %+v", ssh)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, campo := range []string{
		`"kind":"cve"`, `"priority":"actuar"`, `"exposed":true`, `"kev":true`,
		`"kev_added":"2026-01-15"`, `"epss":0.91`, `"epss_percentile":0.98`,
		`"kind":"telnet"`, `"priority":"revisar"`, `"triage":[`,
	} {
		if !strings.Contains(string(raw), campo) {
			t.Fatalf("falta %s en %s", campo, raw)
		}
	}
}

func TestBuildPayloadTriageVacio(t *testing.T) {
	output := inventory.Output{Inventory: &discovery.Inventory{}}
	payload := BuildPayload(output, map[string]store.TriageEntry{})
	if payload.Triage == nil || len(*payload.Triage) != 0 {
		t.Fatalf("triage = %v, quiero lista vacía no nil", payload.Triage)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"triage":[]`) {
		t.Fatalf("triage vacío no se serializa: %s", raw)
	}
}

func TestBuildPayloadWatchlistLocalExcluida(t *testing.T) {
	ctx := context.Background()
	local, err := sqlite.Open(filepath.Join(t.TempDir(), "local.db"))
	if err != nil {
		t.Fatalf("abrir SQLite local: %v", err)
	}
	defer local.Close()
	if _, err := local.WatchlistAdd(ctx, "php", []string{"php8"}); err != nil {
		t.Fatalf("poblar watchlist local: %v", err)
	}
	localItems, err := local.WatchlistAll(ctx)
	if err != nil {
		t.Fatalf("leer watchlist local: %v", err)
	}
	if len(localItems) != 1 || localItems[0].Label != "php" {
		t.Fatalf("watchlist local = %+v", localItems)
	}

	scanned := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	output := inventory.Output{
		Inventory: &discovery.Inventory{
			Services: []discovery.Service{{
				Name: "nginx", Kind: "systemd", Version: "1.24.0", Product: "nginx",
				CPE: &discovery.CPE{Vendor: "nginx", Product: "nginx"},
			}},
			All: []discovery.Service{{
				Name: "nginx", Kind: "systemd", Version: "1.24.0", Product: "nginx",
				CPE: &discovery.CPE{Vendor: "nginx", Product: "nginx"},
			}},
			Distro: "debian", OSName: "Debian", OSVersion: "13",
			OSBuild: "build-1", OSArchitecture: "amd64",
			PackageBackend: "dpkg", PackageSource: "fixtures",
		},
		Host: "ci-web-01", AgentID: "agent-1", ScannedAt: scanned,
		Sources: []store.Source{{Name: "osv", UpdatedAt: scanned.Add(-time.Hour)}},
	}
	states := map[string]store.TriageEntry{
		"cve:CVE-2026-0001:nginx": {
			Key: "cve:CVE-2026-0001:nginx", State: triage.Mitigado,
			Note: "en revisión", UpdatedAt: scanned,
		},
	}

	payload := BuildPayload(output, states)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	allowed := map[string]bool{
		"contract_version": true, "host": true, "agent_id": true,
		"scanned_at": true, "services": true, "sources": true, "findings": true,
		"triage": true, "distro": true, "os_name": true, "os_version": true,
		"os_build": true, "os_architecture": true, "package_backend": true,
		"package_source": true,
	}
	if len(top) != len(allowed) {
		t.Fatalf("claves del payload = %v, quiero exactamente %d", top, len(allowed))
	}
	for key := range top {
		if !allowed[key] {
			t.Fatalf("clave inesperada %q en payload: %s", key, raw)
		}
	}
	for key := range allowed {
		if _, ok := top[key]; !ok {
			t.Fatalf("falta clave %q en payload: %s", key, raw)
		}
	}
	if payload.Triage == nil || len(*payload.Triage) != 1 {
		t.Fatalf("triage = %v, quiero incluir el estado local", payload.Triage)
	}
	for _, banned := range []string{"watchlist", "php8", "php"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("el payload no debe contener %q: %s", banned, raw)
		}
	}
}
