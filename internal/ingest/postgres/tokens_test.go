package postgres

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/pashagolub/pgxmock/v4"
)

func nuevoMockPostgres(t *testing.T) pgxmock.PgxPoolIface {
	t.Helper()
	mock, err := pgxmock.NewPool()
	if err != nil {
		t.Fatalf("pgxmock.NewPool: %v", err)
	}
	t.Cleanup(mock.Close)
	return mock
}

type captureHashArg struct {
	value *string
}

func (c captureHashArg) Match(arg interface{}) bool {
	value, ok := arg.(string)
	if !ok {
		return false
	}
	if c.value != nil {
		*c.value = value
	}
	return len(value) == 64 && !strings.HasPrefix(value, "skad_agent_")
}

func TestIssueRevokeYLookupToken(t *testing.T) {
	mock := nuevoMockPostgres(t)
	ctx := context.Background()
	store := New(mock)

	created := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var hashGuardado string
	mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO agent_tokens")).
		WithArgs("ci-web-01", captureHashArg{value: &hashGuardado}).
		WillReturnRows(pgxmock.NewRows([]string{"id", "created_at"}).
			AddRow("token-1", created))

	issue, err := store.IssueToken(ctx, "  CI-WEB-01 ")
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	if issue.ID != "token-1" || issue.Host != "ci-web-01" ||
		!strings.HasPrefix(issue.Token, "skad_agent_") ||
		!issue.CreatedAt.Equal(created) {
		t.Fatalf("issue = %+v", issue)
	}
	if hashGuardado != ingest.HashAgentToken(issue.Token) {
		t.Fatalf("hash guardado = %q, quiero SHA-256 del token", hashGuardado)
	}
	if hashGuardado == issue.Token {
		t.Fatal("no se debe guardar el token en claro")
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT host FROM agent_tokens")).
		WithArgs(hashGuardado).
		WillReturnRows(pgxmock.NewRows([]string{"host"}).AddRow("ci-web-01"))
	host, err := store.LookupTokenHost(ctx, hashGuardado)
	if err != nil || host == nil || *host != "ci-web-01" {
		t.Fatalf("LookupTokenHost activo = %v, %v", host, err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE agent_tokens")).
		WithArgs("token-1").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := store.RevokeToken(ctx, "token-1"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE agent_tokens")).
		WithArgs("token-1").
		WillReturnResult(pgxmock.NewResult("UPDATE", 1))
	if err := store.RevokeToken(ctx, "token-1"); err != nil {
		t.Fatalf("segundo RevokeToken idempotente: %v", err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT host FROM agent_tokens")).
		WithArgs(hashGuardado).
		WillReturnRows(pgxmock.NewRows([]string{"host"}))
	host, err = store.LookupTokenHost(ctx, hashGuardado)
	if err != nil || host != nil {
		t.Fatalf("LookupTokenHost revocado = %v, %v; quiero nil", host, err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE agent_tokens")).
		WithArgs("token-x").
		WillReturnResult(pgxmock.NewResult("UPDATE", 0))
	if err := store.RevokeToken(ctx, "token-x"); !errors.Is(err, ErrTokenNoEncontrado) {
		t.Fatalf("revocar inexistente = %v, quiero ErrTokenNoEncontrado", err)
	}

	if _, err := store.IssueToken(ctx, "host/con/barra"); err == nil ||
		!strings.Contains(err.Error(), "host") {
		t.Fatalf("host inválido = %v, quiero error que nombre host", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}

func TestIssueTokenTokensDistintos(t *testing.T) {
	mock := nuevoMockPostgres(t)
	ctx := context.Background()
	store := New(mock)
	created := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	for _, host := range []string{"ci-web-01", "ci-db-01"} {
		mock.ExpectQuery(regexp.QuoteMeta("INSERT INTO agent_tokens")).
			WithArgs(host, pgxmock.AnyArg()).
			WillReturnRows(pgxmock.NewRows([]string{"id", "created_at"}).
				AddRow("id-"+host, created))
	}
	primero, err := store.IssueToken(ctx, "ci-web-01")
	if err != nil {
		t.Fatalf("IssueToken 1: %v", err)
	}
	segundo, err := store.IssueToken(ctx, "ci-db-01")
	if err != nil {
		t.Fatalf("IssueToken 2: %v", err)
	}
	if primero.Token == segundo.Token {
		t.Fatal("dos tokens no deben coincidir")
	}
	if primero.Host != "ci-web-01" || segundo.Host != "ci-db-01" {
		t.Fatalf("hosts = %q/%q", primero.Host, segundo.Host)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expectativas: %v", err)
	}
}
