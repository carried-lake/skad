package msrc

import (
	"fmt"
	"strconv"
	"strings"
)

// ProductLine deriva la línea de producto MSRC desde el registro.
func ProductLine(productName, displayVersion string) (string, error) {
	name := strings.Join(strings.Fields(productName), " ")
	version := strings.TrimSpace(displayVersion)
	if name == "" {
		return "", fmt.Errorf("msrc: nombre de producto Windows vacío")
	}

	for _, server := range []string{"Windows Server 2025", "Windows Server 2022", "Windows Server 2019"} {
		if strings.Contains(strings.ToLower(name), strings.ToLower(server)) {
			return server, nil
		}
	}
	for _, client := range []string{"Windows 11", "Windows 10"} {
		if strings.Contains(strings.ToLower(name), strings.ToLower(client)) {
			if version == "" {
				return "", fmt.Errorf("msrc: %s sin DisplayVersion; no se puede consultar la línea", name)
			}
			return client + " Version " + version, nil
		}
	}
	return "", fmt.Errorf("msrc: línea de producto no reconocida para %q", name)
}

// Architecture traduce la arquitectura local a la que usa MSRC.
func Architecture(goarch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64", "x64":
		return "x64", nil
	case "arm64":
		return "ARM64", nil
	default:
		return "", fmt.Errorf("msrc: arquitectura no soportada %q (solo amd64 y arm64)", goarch)
	}
}

// CompareBuild compara dos builds numéricos: -1 menor, 0 igual, 1 mayor.
func CompareBuild(installed, fixed string) (int, error) {
	left, err := parseBuild(installed)
	if err != nil {
		return 0, err
	}
	right, err := parseBuild(fixed)
	if err != nil {
		return 0, err
	}
	size := len(left)
	if len(right) > size {
		size = len(right)
	}
	for i := 0; i < size; i++ {
		a, b := 0, 0
		if i < len(left) {
			a = left[i]
		}
		if i < len(right) {
			b = right[i]
		}
		if a < b {
			return -1, nil
		}
		if a > b {
			return 1, nil
		}
	}
	return 0, nil
}

func parseBuild(value string) ([]int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, fmt.Errorf("msrc: build vacío")
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 && strings.TrimSpace(parts[0]) == "10" && strings.TrimSpace(parts[1]) == "0" {
		parts = parts[2:]
	}
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		number, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || number < 0 {
			return nil, fmt.Errorf("msrc: build no numérico %q", value)
		}
		out = append(out, number)
	}
	return out, nil
}
