package discovery

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// parseListening lee `ss -ltnH` y devuelve el conjunto de puertos TCP en
// escucha, sin duplicados y ordenados.
func parseListening(data []byte) ([]int, error) {
	seen := make(map[int]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := fields[3]
		i := strings.LastIndexByte(local, ':')
		if i < 0 || i == len(local)-1 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		seen[port] = true
	}

	sockets := make([]int, 0, len(seen))
	for port := range seen {
		sockets = append(sockets, port)
	}
	sort.Ints(sockets)
	return sockets, nil
}

func listListeningPorts(ctx context.Context, runner Runner) ([]int, error) {
	out, err := runner.Run(ctx, "ss", "-ltnH")
	if err != nil {
		return nil, fmt.Errorf("discovery: listar puertos: %w", err)
	}
	return parseListening(out)
}

// intersectPorts devuelve los puertos declarados que están realmente a la
// escucha, preservando el orden de la declaración.
func intersectPorts(declared []int, listening []int) []int {
	open := make(map[int]bool, len(listening))
	for _, port := range listening {
		open[port] = true
	}

	out := make([]int, 0, len(declared))
	for _, port := range declared {
		if open[port] {
			out = append(out, port)
		}
	}
	return out
}
