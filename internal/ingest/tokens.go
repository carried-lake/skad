package ingest

import (
	"crypto/sha256"
	"encoding/hex"
)

// HashAgentToken devuelve el SHA-256 en hex que se persiste del token.
func HashAgentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
