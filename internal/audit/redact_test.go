package audit

import (
	"strings"
	"testing"
)

func TestRedaccionSinSecretos(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		secret string
		marker string
	}{
		{name: "pem", raw: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----", secret: "MIIEowIBAAKCAQEA1234567890", marker: "[omitido:clave-privada]"},
		{name: "bearer", raw: "Authorization: Bearer abcdef1234567890", secret: "abcdef1234567890", marker: "[omitido:token]"},
		{name: "bearer suelto", raw: "Bearer zyxwvuts9876543210", secret: "zyxwvuts9876543210", marker: "[omitido:token]"},
		{name: "basic", raw: "Authorization: Basic dXNlcjpwYXNz", secret: "dXNlcjpwYXNz", marker: "[omitido:token]"},
		{name: "password", raw: "password=SuperSecreta1", secret: "SuperSecreta1", marker: "[omitido:credencial]"},
		{name: "secret", raw: "client_secret: ShhhMuySecreto", secret: "ShhhMuySecreto", marker: "[omitido:credencial]"},
		{name: "api_key", raw: "api_key=AK1234567890", secret: "AK1234567890", marker: "[omitido:credencial]"},
		{name: "token", raw: "token=ghp_123456789012345678901234", secret: "ghp_123456789012345678901234", marker: "[omitido:token]"},
		{name: "gh token", raw: "uso ghp_123456789012345678901234 en la salida", secret: "ghp_123456789012345678901234", marker: "[omitido:token]"},
		{name: "sk token", raw: "clave sk-abcdefghijklmnopqrstuv", secret: "sk-abcdefghijklmnopqrstuv", marker: "[omitido:token]"},
		{name: "aws", raw: "AKIA1234567890ABCDEF", secret: "AKIA1234567890ABCDEF", marker: "[omitido:token]"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Redactar(tc.raw)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("secreto presente en %q", got)
			}
			if !strings.Contains(got, tc.marker) {
				t.Fatalf("sin marca %q en %q", tc.marker, got)
			}
		})
	}

	ref := ReferenciaSensible("/home/bob/.ssh/authorized_keys", 3, "clave-ssh")
	if !strings.Contains(ref, "/home/bob/.ssh/authorized_keys") ||
		!strings.Contains(ref, "3") || !strings.Contains(ref, "clave-ssh") {
		t.Fatalf("referencia = %q", ref)
	}
	if PoliticaRedaccion != "redaccion-v1" {
		t.Fatalf("política = %q", PoliticaRedaccion)
	}
}
