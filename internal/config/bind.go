package config

import (
	"net"
	"strings"
)

// BindEsLoopback indica si la interfaz de escucha queda restringida a loopback.
func BindEsLoopback(bind string) bool {
	valor := strings.TrimSpace(bind)
	if valor == "" {
		return false
	}
	if strings.EqualFold(valor, "localhost") {
		return true
	}
	host := valor
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
