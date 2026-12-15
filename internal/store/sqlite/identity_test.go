package sqlite_test

import (
	"context"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/fabian/skad/internal/store/sqlite"
)

var uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestAgentIDGeneraReutilizaYBaseDistinta(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "agente.db")

	primero, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id, err := primero.AgentID(ctx)
	if err != nil {
		t.Fatalf("AgentID: %v", err)
	}
	if !uuidV4Pattern.MatchString(id) {
		t.Fatalf("agent_id = %q, quiero UUID v4", id)
	}
	otra, err := primero.AgentID(ctx)
	if err != nil {
		t.Fatalf("segundo AgentID: %v", err)
	}
	if otra != id {
		t.Fatalf("agent_id cambió: %q != %q", otra, id)
	}
	if err := primero.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reabierto, err := sqlite.Open(path)
	if err != nil {
		t.Fatalf("reabrir: %v", err)
	}
	defer reabierto.Close()
	trasReabrir, err := reabierto.AgentID(ctx)
	if err != nil {
		t.Fatalf("AgentID tras reabrir: %v", err)
	}
	if trasReabrir != id {
		t.Fatalf("agent_id tras reabrir = %q, quiero %q", trasReabrir, id)
	}

	otraBase, err := sqlite.Open(filepath.Join(t.TempDir(), "otra.db"))
	if err != nil {
		t.Fatalf("Open otra: %v", err)
	}
	defer otraBase.Close()
	idOtra, err := otraBase.AgentID(ctx)
	if err != nil {
		t.Fatalf("AgentID otra: %v", err)
	}
	if idOtra == id {
		t.Fatalf("dos bases generaron el mismo agent_id %q", id)
	}
	if !uuidV4Pattern.MatchString(idOtra) {
		t.Fatalf("agent_id otra = %q, quiero UUID v4", idOtra)
	}
}
