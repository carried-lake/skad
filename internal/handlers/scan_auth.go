package handlers

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net/http"

	"github.com/fabian/skad/internal/ingest"
)

// ScanTokenLookup busca por hash el host activo de un token de agente.
type ScanTokenLookup interface {
	LookupTokenHost(ctx context.Context, tokenHash string) (*string, error)
}

// ScanPrincipal es la credencial autenticada en POST /api/scans.
type ScanPrincipal struct {
	Admin bool
	Host  string
}

type scanPrincipalKey struct{}

// RequireScanAuth acepta API_KEY (admin) o un token de agente activo.
func RequireScanAuth(apiKey string, tokens ScanTokenLookup, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if apiKey == "" {
			http.Error(w, "Servicio no disponible: API_KEY no configurada",
				http.StatusServiceUnavailable)
			return
		}
		token, ok := bearerToken(r)
		if !ok || token == "" {
			unauthorizedScan(w)
			return
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(apiKey)) == 1 {
			ctx := context.WithValue(r.Context(), scanPrincipalKey{},
				ScanPrincipal{Admin: true})
			next(w, r.WithContext(ctx))
			return
		}
		if tokens != nil {
			host, err := tokens.LookupTokenHost(r.Context(), ingest.HashAgentToken(token))
			if err != nil {
				slog.Error("auth de escaneo: buscar token", "error", err)
				http.Error(w, "Error interno", http.StatusInternalServerError)
				return
			}
			if host != nil && *host != "" {
				ctx := context.WithValue(r.Context(), scanPrincipalKey{},
					ScanPrincipal{Host: *host})
				next(w, r.WithContext(ctx))
				return
			}
		}
		unauthorizedScan(w)
	}
}

func unauthorizedScan(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
	http.Error(w, "No autorizado", http.StatusUnauthorized)
}

func scanPrincipalFromContext(ctx context.Context) ScanPrincipal {
	principal, _ := ctx.Value(scanPrincipalKey{}).(ScanPrincipal)
	return principal
}
