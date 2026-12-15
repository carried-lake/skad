package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fabian/skad/internal/ingest"
	"github.com/jackc/pgx/v5"
)

const (
	agentTokenPrefix = "skad_agent_"
	agentTokenBytes  = 32
	maxTokenHostLen  = 253
)

var (
	agentTokenHostPattern = regexp.MustCompile(`^[a-z0-9._-]{1,253}$`)
	ErrTokenNoEncontrado  = errors.New("ingest: token de agente no encontrado")
)

// TokenIssue es el resultado de emitir un token; el token en claro se muestra
// una sola vez al operador.
type TokenIssue struct {
	ID        string    `json:"id"`
	Host      string    `json:"host"`
	Token     string    `json:"token"`
	CreatedAt time.Time `json:"created_at"`
}

// IssueToken genera y persiste un token nuevo guardando solo su hash.
func (s *Store) IssueToken(ctx context.Context, host string) (TokenIssue, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if len(host) > maxTokenHostLen || !agentTokenHostPattern.MatchString(host) {
		return TokenIssue{}, fmt.Errorf(
			"token: host inválido %q: usá letras, números, punto, guion o guion bajo",
			host)
	}
	token, err := generarTokenAgente()
	if err != nil {
		return TokenIssue{}, fmt.Errorf("token: generar: %w", err)
	}
	issue := TokenIssue{Host: host, Token: token}
	err = s.db.QueryRow(ctx, `
		INSERT INTO agent_tokens (host, token_hash)
		VALUES ($1, $2)
		RETURNING id::text, created_at`,
		host, ingest.HashAgentToken(token)).Scan(&issue.ID, &issue.CreatedAt)
	if err != nil {
		return TokenIssue{}, fmt.Errorf("token: guardar: %w", err)
	}
	return issue, nil
}

// RevokeToken marca un token como revocado; repetir conserva la fecha original.
func (s *Store) RevokeToken(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("token: id vacío")
	}
	tag, err := s.db.Exec(ctx, `
		UPDATE agent_tokens
		SET revoked_at = COALESCE(revoked_at, now())
		WHERE id = $1::uuid`, id)
	if err != nil {
		return fmt.Errorf("token: revocar %s: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", ErrTokenNoEncontrado, id)
	}
	return nil
}

// LookupTokenHost devuelve el host vinculado para un hash activo, o nil si no
// existe, está revocado o ya no es válido.
func (s *Store) LookupTokenHost(ctx context.Context, tokenHash string) (*string, error) {
	var host string
	err := s.db.QueryRow(ctx, `
		SELECT host FROM agent_tokens
		WHERE token_hash = $1 AND revoked_at IS NULL`, tokenHash).Scan(&host)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("token: buscar: %w", err)
	}
	return &host, nil
}

func generarTokenAgente() (string, error) {
	raw := make([]byte, agentTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return agentTokenPrefix + hex.EncodeToString(raw), nil
}
