package audit

import (
	"fmt"
	"regexp"
	"strings"
)

// Reglas de redacción aplicadas antes de persistir cualquier salida.
var (
	rePEM        = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAuth       = regexp.MustCompile(`(?i)\b(authorization\s*:\s*(?:bearer|basic)\s+)(\S+)`)
	reBearer     = regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	reBasic      = regexp.MustCompile(`(?i)\b(basic\s+)([A-Za-z0-9+/=]{8,})`)
	reCredencial = regexp.MustCompile(`(?i)\b((?:password|passwd|secret|client_secret|api[_-]?key|apikey)\s*[=:]\s*)(["']?)([^\s"',;]+)`)
	reTokenKV    = regexp.MustCompile(`(?i)\b((?:access[_-]?token|auth[_-]?token|token)\s*[=:]\s*)(["']?)([^\s"',;]+)`)
	reToken      = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAKIA[0-9A-Z]{16}\b`)
)

// Redactar reemplaza valores sensibles por marcas sin conservar el valor.
func Redactar(texto string) string {
	out := rePEM.ReplaceAllString(texto, "[omitido:clave-privada]")
	out = reAuth.ReplaceAllString(out, "${1}[omitido:token]")
	out = reBearer.ReplaceAllString(out, "${1}[omitido:token]")
	out = reBasic.ReplaceAllString(out, "${1}[omitido:token]")
	out = reCredencial.ReplaceAllString(out, "${1}[omitido:credencial]")
	out = reTokenKV.ReplaceAllString(out, "${1}[omitido:token]")
	out = reToken.ReplaceAllString(out, "[omitido:token]")
	return out
}

// ReferenciaSensible describe una ubicación sensible sin incluir el valor.
func ReferenciaSensible(archivo string, linea int, tipo string) string {
	return fmt.Sprintf("[omitido:%s en %s:%d]", strings.TrimSpace(tipo), strings.TrimSpace(archivo), linea)
}
