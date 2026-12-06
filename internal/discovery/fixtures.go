package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
)

// FixtureHost es el host Debian sintético de la demo.
type FixtureHost struct {
	Units      []unitJSON      `json:"units"`
	Show       string          `json:"show"`
	Packages   string          `json:"packages"`
	Owners     string          `json:"owners"`
	Sockets    string          `json:"sockets"`
	Containers []containerJSON `json:"containers"`
}

// FixtureRunner responde los comandos de descubrimiento con un host fijo y
// delega el resto al runner real.
type FixtureRunner struct {
	host     FixtureHost
	fallback Runner
}

// LoadFixtureRunner lee el JSON del host sintético.
func LoadFixtureRunner(path string, fallback Runner) (FixtureRunner, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return FixtureRunner{}, fmt.Errorf("discovery: leer fixtures %s: %w", path, err)
	}
	var host FixtureHost
	if err := json.Unmarshal(raw, &host); err != nil {
		return FixtureRunner{}, fmt.Errorf("discovery: decodificar fixtures %s: %w", path, err)
	}
	return FixtureRunner{host: host, fallback: fallback}, nil
}

// Run implementa Runner.
func (f FixtureRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "systemctl" && hasArg(args, "list-units"):
		return json.Marshal(f.host.Units)
	case name == "systemctl" && hasArg(args, "show"):
		return []byte(f.host.Show), nil
	case name == "dpkg-query" && hasArg(args, "-W"):
		return []byte(f.host.Packages), nil
	case name == "dpkg-query" && hasArg(args, "-S"):
		return []byte(f.host.Owners), nil
	case name == "ss":
		return []byte(f.host.Sockets), nil
	case name == "podman" && hasArg(args, "ps"):
		return json.Marshal(f.host.Containers)
	default:
		if f.fallback != nil {
			return f.fallback.Run(ctx, name, args...)
		}
		return ExecRunner{}.Run(ctx, name, args...)
	}
}

func hasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}
