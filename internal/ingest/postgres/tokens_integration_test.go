//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fabian/skad/internal/ingest"
)

func TestTokenStoreIntegracion(t *testing.T) {
	pool := integrationPool(t)
	ctx := context.Background()
	asegurarEsquemaBase(t, pool)
	store := New(pool)

	limpiar := func(host string) {
		pool.Exec(context.Background(), `DELETE FROM agent_tokens WHERE host = $1`, host)
	}
	for _, host := range []string{"it-token-web", "it-token-db"} {
		limpiar(host)
		h := host
		t.Cleanup(func() { limpiar(h) })
	}

	web, err := store.IssueToken(ctx, "it-token-web")
	if err != nil {
		t.Fatalf("IssueToken web: %v", err)
	}
	web2, err := store.IssueToken(ctx, "it-token-web")
	if err != nil {
		t.Fatalf("IssueToken web2: %v", err)
	}
	db, err := store.IssueToken(ctx, "it-token-db")
	if err != nil {
		t.Fatalf("IssueToken db: %v", err)
	}
	if web.Token == web2.Token || web.Token == db.Token {
		t.Fatal("los tokens deben ser distintos")
	}

	var enClaro int
	if err := pool.QueryRow(ctx, `
		SELECT count(*) FROM agent_tokens
		WHERE token_hash IN ($1, $2)`,
		web.Token, web2.Token).Scan(&enClaro); err != nil {
		t.Fatalf("comprobar token en claro: %v", err)
	}
	if enClaro != 0 {
		t.Fatal("no se debe guardar el token en claro")
	}

	host, err := store.LookupTokenHost(ctx, ingest.HashAgentToken(web.Token))
	if err != nil || host == nil || *host != "it-token-web" {
		t.Fatalf("lookup activo = %v, %v", host, err)
	}

	if err := store.RevokeToken(ctx, web.ID); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	host, err = store.LookupTokenHost(ctx, ingest.HashAgentToken(web.Token))
	if err != nil || host != nil {
		t.Fatalf("lookup revocado = %v, %v", host, err)
	}
	host, err = store.LookupTokenHost(ctx, ingest.HashAgentToken(web2.Token))
	if err != nil || host == nil || *host != "it-token-web" {
		t.Fatalf("otro token del host debe seguir activo: %v, %v", host, err)
	}
	host, err = store.LookupTokenHost(ctx, ingest.HashAgentToken(db.Token))
	if err != nil || host == nil || *host != "it-token-db" {
		t.Fatalf("token de otro host debe seguir activo: %v, %v", host, err)
	}

	var primeraFecha string
	if err := pool.QueryRow(ctx, `
		SELECT revoked_at::text FROM agent_tokens WHERE id = $1::uuid`, web.ID).
		Scan(&primeraFecha); err != nil {
		t.Fatalf("leer revoked_at: %v", err)
	}
	if err := store.RevokeToken(ctx, web.ID); err != nil {
		t.Fatalf("revocación repetida: %v", err)
	}
	var segundaFecha string
	if err := pool.QueryRow(ctx, `
		SELECT revoked_at::text FROM agent_tokens WHERE id = $1::uuid`, web.ID).
		Scan(&segundaFecha); err != nil {
		t.Fatalf("leer revoked_at 2: %v", err)
	}
	if primeraFecha != segundaFecha {
		t.Fatalf("revoked_at cambió: %s != %s", primeraFecha, segundaFecha)
	}

	if err := store.RevokeToken(ctx, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrTokenNoEncontrado) {
		t.Fatalf("id inexistente = %v, quiero ErrTokenNoEncontrado", err)
	}
	if _, err := store.IssueToken(ctx, "host con espacios"); err == nil ||
		!strings.Contains(err.Error(), "host") {
		t.Fatalf("host inválido = %v", err)
	}
}
