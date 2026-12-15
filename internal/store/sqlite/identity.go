package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const schemaAgentIdentity = `CREATE TABLE IF NOT EXISTS agent_identity (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	agent_id TEXT NOT NULL,
	created_at TEXT NOT NULL
)`

// AgentID devuelve el UUID persistente del agente, generándolo la primera vez.
func (s *Store) AgentID(ctx context.Context) (string, error) {
	var agentID string
	err := s.db.QueryRowContext(ctx,
		`SELECT agent_id FROM agent_identity WHERE id = 1`).Scan(&agentID)
	if err == nil {
		return agentID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("sqlite: leer agent_id: %w", err)
	}

	generated, err := generateUUIDv4()
	if err != nil {
		return "", fmt.Errorf("sqlite: generar agent_id: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO agent_identity (id, agent_id, created_at)
		 VALUES (1, ?, ?)`, generated, formatTime(time.Now().UTC())); err != nil {
		return "", fmt.Errorf("sqlite: guardar agent_id: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT agent_id FROM agent_identity WHERE id = 1`).Scan(&agentID); err != nil {
		return "", fmt.Errorf("sqlite: leer agent_id tras guardar: %w", err)
	}
	return agentID, nil
}

func generateUUIDv4() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	hexed := fmt.Sprintf("%x", raw)
	return hexed[0:8] + "-" + hexed[8:12] + "-" + hexed[12:16] + "-" +
		hexed[16:20] + "-" + hexed[20:32], nil
}
