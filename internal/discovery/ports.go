package discovery

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Ámbitos de escucha de un puerto TCP.
const (
	ScopeLoopback = "loopback"
	ScopeRed      = "red"
	ScopeTodas    = "todas"
)

// ListeningPort agrupa las direcciones de escucha de un mismo puerto. Scope
// guarda el ámbito más amplio encontrado y Addresses las direcciones únicas.
type ListeningPort struct {
	Port      int      `json:"port"`
	Scope     string   `json:"scope"`
	Addresses []string `json:"addresses"`
	// PIDs dueños del socket en Windows; no forma parte del contrato JSON.
	PIDs []uint32 `json:"-"`
}

// parseListening lee `ss -ltnH` y devuelve los puertos TCP en escucha, sin
// duplicados, ordenados y con su ámbito.
func parseListening(data []byte) ([]ListeningPort, error) {
	byPort := make(map[int]*ListeningPort)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		address, port, ok := parseLocalAddress(fields[3])
		if !ok {
			continue
		}
		entry := byPort[port]
		if entry == nil {
			entry = &ListeningPort{Port: port}
			byPort[port] = entry
		}
		entry.Scope = broaderScope(entry.Scope, scopeForAddress(address))
		entry.Addresses = addAddress(entry.Addresses, address)
	}

	ports := make([]ListeningPort, 0, len(byPort))
	for _, entry := range byPort {
		sort.Strings(entry.Addresses)
		ports = append(ports, *entry)
	}
	sort.Slice(ports, func(i, j int) bool {
		return ports[i].Port < ports[j].Port
	})
	return ports, nil
}

func parseLocalAddress(local string) (string, int, bool) {
	i := strings.LastIndexByte(local, ':')
	if i < 0 || i == len(local)-1 {
		return "", 0, false
	}
	port, err := strconv.Atoi(local[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}

	address := strings.TrimSpace(local[:i])
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = address[1 : len(address)-1]
	}
	if address == "" {
		address = "*"
	}
	return address, port, true
}

func scopeForAddress(address string) string {
	if address == "*" {
		return ScopeTodas
	}
	if strings.EqualFold(address, "localhost") {
		return ScopeLoopback
	}

	addr, err := netip.ParseAddr(address)
	if err != nil {
		return ScopeRed
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return ScopeTodas
	case addr.IsLoopback():
		return ScopeLoopback
	default:
		return ScopeRed
	}
}

func broaderScope(current, candidate string) string {
	if scopeRank(candidate) > scopeRank(current) {
		return candidate
	}
	return current
}

func scopeRank(scope string) int {
	switch scope {
	case ScopeTodas:
		return 3
	case ScopeRed:
		return 2
	case ScopeLoopback:
		return 1
	default:
		return 0
	}
}

func addAddress(addresses []string, address string) []string {
	for _, known := range addresses {
		if known == address {
			return addresses
		}
	}
	return append(addresses, address)
}

func listListeningPorts(ctx context.Context, runner Runner) ([]ListeningPort, error) {
	out, err := runner.Run(ctx, "ss", "-ltnH")
	if err != nil {
		return nil, fmt.Errorf("discovery: listar puertos: %w", err)
	}
	return parseListening(out)
}

func listeningIndex(listening []ListeningPort) map[int]ListeningPort {
	index := make(map[int]ListeningPort, len(listening))
	for _, port := range listening {
		index[port.Port] = port
	}
	return index
}

// intersectPorts devuelve los puertos declarados que están realmente a la
// escucha, preservando el orden de la declaración.
func intersectPorts(declared []int, listening []ListeningPort) []int {
	open := listeningIndex(listening)

	out := make([]int, 0, len(declared))
	for _, port := range declared {
		if _, ok := open[port]; ok {
			out = append(out, port)
		}
	}
	return out
}

// intersectListening devuelve el detalle de los puertos declarados que están a
// la escucha, en el mismo orden que intersectPorts.
func intersectListening(declared []int, listening []ListeningPort) []ListeningPort {
	open := listeningIndex(listening)

	out := make([]ListeningPort, 0, len(declared))
	for _, port := range declared {
		if detail, ok := open[port]; ok {
			out = append(out, detail)
		}
	}
	return out
}

// PortLabels arma los puertos con su ámbito para la TUI y el inventario en
// texto. Si no hay detalle usa los números, para servicios armados a mano.
func (s Service) PortLabels() []string {
	if len(s.Listening) > 0 {
		labels := make([]string, 0, len(s.Listening))
		for _, port := range s.Listening {
			labels = append(labels, fmt.Sprintf("%d (%s)", port.Port, port.Scope))
		}
		return labels
	}

	labels := make([]string, 0, len(s.Ports))
	for _, port := range s.Ports {
		labels = append(labels, strconv.Itoa(port))
	}
	return labels
}
