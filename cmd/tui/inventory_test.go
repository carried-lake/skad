package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var agentUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestInventoryJSONIncluyeAgentID(t *testing.T) {
	t.Chdir("../..")
	db := filepath.Join(t.TempDir(), "scans.db")
	getenv := func(string) string { return "" }

	run := func() (int, string, string) {
		var out, errOut bytes.Buffer
		code := inventoryCommand([]string{
			"--fixtures", "--json", "--db", db, "--host", "ci-web-01",
		}, &out, &errOut, getenv, os.Hostname)
		return code, out.String(), errOut.String()
	}

	code, stdout, stderr := run()
	if code != 0 {
		t.Fatalf("código = %d, stderr = %s", code, stderr)
	}
	var primero struct {
		ContractVersion int    `json:"contract_version"`
		AgentID         string `json:"agent_id"`
		Host            string `json:"host"`
	}
	if err := json.Unmarshal([]byte(stdout), &primero); err != nil {
		t.Fatalf("JSON inválido: %v (%s)", err, stdout)
	}
	if primero.ContractVersion != 2 || primero.Host != "ci-web-01" {
		t.Fatalf("contrato = %+v", primero)
	}
	if !agentUUIDPattern.MatchString(primero.AgentID) {
		t.Fatalf("agent_id = %q, quiero UUID v4", primero.AgentID)
	}

	code, stdout, stderr = run()
	if code != 0 {
		t.Fatalf("segunda corrida código = %d, stderr = %s", code, stderr)
	}
	var segundo struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal([]byte(stdout), &segundo); err != nil {
		t.Fatalf("JSON inválido: %v (%s)", err, stdout)
	}
	if segundo.AgentID != primero.AgentID {
		t.Fatalf("agent_id cambió: %q != %q", segundo.AgentID, primero.AgentID)
	}
}

func TestInventoryPush(t *testing.T) {
	t.Chdir("../..")
	db := filepath.Join(t.TempDir(), "scans.db")

	var requests int
	var lastAuth, lastHost string
	var lastPayload map[string]any
	status := 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		lastAuth = r.Header.Get("Authorization")
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		lastPayload = body
		if host, _ := body["host"].(string); host != "" {
			lastHost = host
		}
		if status != 200 {
			http.Error(w, "conflicto simulado", status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"host": "ci-web-01", "services": 2, "mapped": 1, "unmapped": 1, "replaced": 1,
		})
	}))
	defer server.Close()

	run := func(args []string, env map[string]string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := inventoryCommand(args, &out, &errOut, func(key string) string {
			return env[key]
		}, func() (string, error) { return "hostname-fallback", nil })
		return code, out.String(), errOut.String()
	}
	baseEnv := map[string]string{
		"SKAD_SERVER_URL": server.URL,
		"SKAD_API_KEY":    "token-agente",
		"SKAD_HOST":       "host-viejo",
	}

	code, _, stderr := run([]string{
		"--fixtures", "--push", "--db", db, "--host", "ci-web-01",
	}, baseEnv)
	if code != 0 {
		t.Fatalf("push exitoso código = %d, stderr = %s", code, stderr)
	}
	if requests != 1 || lastAuth != "Bearer token-agente" {
		t.Fatalf("requests = %d, auth = %q", requests, lastAuth)
	}
	if lastHost != "ci-web-01" || lastPayload["contract_version"] != float64(3) {
		t.Fatalf("payload = %+v", lastPayload)
	}
	if agentID, _ := lastPayload["agent_id"].(string); agentID == "" {
		t.Fatalf("payload sin agent_id: %+v", lastPayload)
	}

	requests = 0
	code, stdout, stderr := run([]string{
		"--fixtures", "--json", "--push", "--db", db, "--host", "ci-web-01",
	}, baseEnv)
	if code != 0 {
		t.Fatalf("json+push código = %d, stderr = %s", code, stderr)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("stdout con push no es JSON limpio: %v (%s)", err, stdout)
	}
	if parsed["contract_version"] != float64(2) || parsed["agent_id"] == "" {
		t.Fatalf("json = %+v", parsed)
	}
	if !strings.Contains(stderr, "push ok") || requests != 1 {
		t.Fatalf("stderr = %q, requests = %d", stderr, requests)
	}

	status = 409
	requests = 0
	code, _, stderr = run([]string{
		"--fixtures", "--push", "--db", db, "--host", "ci-web-01",
	}, baseEnv)
	if code == 0 {
		t.Fatal("un 409 debía devolver código distinto de 0")
	}
	if !strings.Contains(stderr, "409") || requests != 1 {
		t.Fatalf("stderr = %q, requests = %d", stderr, requests)
	}
	status = 200

	requests = 0
	code, _, stderr = run([]string{
		"--fixtures", "--push", "--db", db, "--host", "ci-web-01",
	}, map[string]string{
		"SKAD_SERVER_URL": "http://127.0.0.1:1",
		"SKAD_API_KEY":    "token-agente",
	})
	if code == 0 {
		t.Fatal("fallo de red debía devolver código distinto de 0")
	}
	if stderr == "" {
		t.Fatal("el fallo de red debía informarse por stderr")
	}

	requests = 0
	code, _, stderr = run([]string{
		"--fixtures", "--push", "--db", db, "--host", "ci-web-01",
	}, map[string]string{})
	if code == 0 || !strings.Contains(stderr, "SKAD_SERVER_URL") || requests != 0 {
		t.Fatalf("sin URL código = %d, stderr = %q, requests = %d", code, stderr, requests)
	}

	requests = 0
	code, _, stderr = run([]string{
		"--fixtures", "--push", "--db", db,
	}, map[string]string{
		"SKAD_SERVER_URL": server.URL,
		"SKAD_API_KEY":    "token-agente",
	})
	if code == 0 || !strings.Contains(stderr, "host") || requests != 0 {
		t.Fatalf("sin host código = %d, stderr = %q, requests = %d", code, stderr, requests)
	}
}

func TestInventoryPushIncluyeTriage(t *testing.T) {
	t.Chdir("../..")
	db := filepath.Join(t.TempDir(), "scans.db")
	var got map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decodificar payload: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"host": "ci-web-01"})
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	if code := triageCommand([]string{
		"--db", db, "--set", "cve:CVE-2026-0001:apache2",
		"--state", "mitigado", "--note", "parche pendiente",
	}, &out, &errOut); code != 0 {
		t.Fatalf("triageCommand código = %d, stderr = %s", code, errOut.String())
	}
	code := inventoryCommand([]string{
		"--fixtures", "--push", "--db", db, "--host", "ci-web-01",
	}, &out, &errOut, func(key string) string {
		return map[string]string{
			"SKAD_SERVER_URL": server.URL,
			"SKAD_API_KEY":    "token-agente",
		}[key]
	}, func() (string, error) { return "hostname", nil })
	if code != 0 {
		t.Fatalf("inventoryCommand código = %d, stderr = %s", code, errOut.String())
	}
	raw, _ := json.Marshal(got["triage"])
	if !strings.Contains(string(raw), `"key":"cve:CVE-2026-0001:apache2"`) ||
		!strings.Contains(string(raw), `"state":"mitigado"`) ||
		!strings.Contains(string(raw), `"note":"parche pendiente"`) {
		t.Fatalf("triage en payload = %s (payload %+v)", raw, got)
	}
}
