package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ingestpostgres "github.com/fabian/skad/internal/ingest/postgres"
)

type fakeTokenStore struct {
	issues      []string
	revokes     []string
	revokeError error
}

func (f *fakeTokenStore) IssueToken(_ context.Context, host string) (ingestpostgres.TokenIssue, error) {
	if strings.ContainsAny(host, "/ ") || strings.TrimSpace(host) == "" {
		return ingestpostgres.TokenIssue{}, errors.New("token: host inválido " + host)
	}
	f.issues = append(f.issues, host)
	return ingestpostgres.TokenIssue{
		ID:        "11111111-1111-4111-8111-111111111111",
		Host:      host,
		Token:     "skad_agent_0123456789abcdef",
		CreatedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
	}, nil
}

func (f *fakeTokenStore) RevokeToken(_ context.Context, id string) error {
	f.revokes = append(f.revokes, id)
	if f.revokeError != nil {
		return f.revokeError
	}
	if id == "inexistente" {
		return ingestpostgres.ErrTokenNoEncontrado
	}
	return nil
}

func openFakeTokens(store *fakeTokenStore) agentTokenOpener {
	return func() (agentTokenStore, func(), error) {
		return store, func() {}, nil
	}
}

func TestAgentTokenIssueYRevoke(t *testing.T) {
	store := &fakeTokenStore{}
	var out, errOut bytes.Buffer
	code := agentTokenCommand([]string{"issue", "--host", "ci-web-01"},
		&out, &errOut, openFakeTokens(store))
	if code != 0 {
		t.Fatalf("issue código = %d, stderr = %s", code, errOut.String())
	}
	for _, want := range []string{
		"11111111-1111-4111-8111-111111111111",
		"ci-web-01",
		"skad_agent_0123456789abcdef",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("salida = %q, falta %q", out.String(), want)
		}
	}
	if len(store.issues) != 1 || store.issues[0] != "ci-web-01" {
		t.Fatalf("issues = %v", store.issues)
	}

	out.Reset()
	errOut.Reset()
	code = agentTokenCommand([]string{"issue", "--host", "host/con/barra"},
		&out, &errOut, openFakeTokens(store))
	if code == 0 {
		t.Fatal("host inválido debía fallar")
	}
	if !strings.Contains(errOut.String(), "host") {
		t.Fatalf("stderr = %q, quiero que nombre el host", errOut.String())
	}
	if len(store.issues) != 1 {
		t.Fatalf("no se debía emitir token con host inválido: %v", store.issues)
	}

	out.Reset()
	errOut.Reset()
	code = agentTokenCommand([]string{"issue"}, &out, &errOut, openFakeTokens(store))
	if code == 0 {
		t.Fatal("issue sin --host debía fallar")
	}

	out.Reset()
	errOut.Reset()
	code = agentTokenCommand([]string{"revoke", "--id", "inexistente"},
		&out, &errOut, openFakeTokens(store))
	if code == 0 {
		t.Fatal("revoke inexistente debía devolver código distinto de 0")
	}
	if !strings.Contains(errOut.String(), "no encontrado") {
		t.Fatalf("stderr = %q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = agentTokenCommand([]string{"revoke", "--id", "11111111-1111-4111-8111-111111111111"},
		&out, &errOut, openFakeTokens(store))
	if code != 0 {
		t.Fatalf("revoke válido código = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "revocado") {
		t.Fatalf("salida = %q", out.String())
	}
}

func TestAgentTokenAyuda(t *testing.T) {
	var out, errOut bytes.Buffer
	code := agentTokenCommand([]string{"--help"}, &out, &errOut, openFakeTokens(&fakeTokenStore{}))
	if code != 0 || !strings.Contains(errOut.String(), "issue") ||
		!strings.Contains(errOut.String(), "revoke") {
		t.Fatalf("código = %d, stderr = %q", code, errOut.String())
	}
}
