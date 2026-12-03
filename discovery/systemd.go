package discovery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// ExecStart es una entrada ExecStart de una unidad systemd.
type ExecStart struct {
	Path string
	Argv []string
}

// Unit es una unidad systemd en ejecución.
type Unit struct {
	Name        string
	Description string
	ExecStart   []ExecStart
}

// Paths devuelve las rutas ejecutables candidatas de la unidad. Si la unidad
// arranca a través de un wrapper (/bin/sh -c "..."), se incluyen también los
// binarios absolutos del argv para poder resolver el paquete dueño.
func (u Unit) Paths() []string {
	seen := make(map[string]bool)
	var out []string

	add := func(raw string) {
		for _, path := range strings.Fields(raw) {
			path = strings.Trim(path, `"'\`)
			if !strings.HasPrefix(path, "/") || isShell(path) || seen[path] {
				continue
			}
			seen[path] = true
			out = append(out, path)
		}
	}

	for _, exec := range u.ExecStart {
		add(exec.Path)
		for _, arg := range exec.Argv {
			add(arg)
		}
	}
	return out
}

func isShell(path string) bool {
	switch filepath.Base(path) {
	case "sh", "bash", "dash", "zsh":
		return true
	}
	return false
}

type unitJSON struct {
	Unit        string `json:"unit"`
	Description string `json:"description"`
}

// parseUnitList lee la salida de
// systemctl list-units --type=service --state=running --output=json.
func parseUnitList(data []byte) ([]Unit, error) {
	var raw []unitJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("discovery: decodificar list-units: %w", err)
	}

	units := make([]Unit, 0, len(raw))
	for _, item := range raw {
		if item.Unit == "" {
			continue
		}
		units = append(units, Unit{Name: item.Unit, Description: item.Description})
	}
	return units, nil
}

var (
	execPathRe = regexp.MustCompile(`path=([^ ;]+)`)
	execArgvRe = regexp.MustCompile(`argv\[\]=([^;]*)`)
)

// parseUnitShow lee la salida de systemctl show <units> -p Id -p ExecStart.
// La salida agrupa las propiedades por unidad separadas por una línea vacía.
func parseUnitShow(data []byte) map[string]Unit {
	units := make(map[string]Unit)

	var (
		name  string
		execs []ExecStart
	)
	flush := func() {
		if name == "" {
			return
		}
		units[name] = Unit{Name: name, ExecStart: execs}
		name, execs = "", nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if id, ok := strings.CutPrefix(line, "Id="); ok {
			id = strings.TrimSpace(id)
			if name != "" && name != id {
				flush()
			}
			name = id
			continue
		}
		if !strings.HasPrefix(line, "ExecStart=") {
			continue
		}
		if exec, ok := parseExecStart(line); ok {
			execs = append(execs, exec)
		}
	}
	flush()

	return units
}

func parseExecStart(line string) (ExecStart, bool) {
	pathMatch := execPathRe.FindStringSubmatch(line)
	if len(pathMatch) != 2 {
		return ExecStart{}, false
	}
	exec := ExecStart{Path: pathMatch[1]}

	if argvMatch := execArgvRe.FindStringSubmatch(line); len(argvMatch) == 2 {
		exec.Argv = strings.Fields(argvMatch[1])
	}
	return exec, true
}

// listUnits pide la lista de unidades y sus ExecStart en una sola llamada a
// systemctl show, como exige la demo para no lanzar 45 procesos.
func listUnits(ctx context.Context, runner Runner) ([]Unit, error) {
	rawList, err := runner.Run(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--output=json")
	if err != nil {
		return nil, fmt.Errorf("discovery: listar unidades: %w", err)
	}
	units, err := parseUnitList(rawList)
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return units, nil
	}

	args := make([]string, 0, len(units)+5)
	args = append(args, "show")
	for _, unit := range units {
		args = append(args, unit.Name)
	}
	args = append(args, "-p", "Id", "-p", "ExecStart")

	rawShow, err := runner.Run(ctx, "systemctl", args...)
	if err != nil {
		return nil, fmt.Errorf("discovery: propiedades de unidades: %w", err)
	}
	properties := parseUnitShow(rawShow)

	for i := range units {
		props, ok := properties[units[i].Name]
		if !ok {
			continue
		}
		units[i].ExecStart = props.ExecStart
	}
	return units, nil
}

// isInternal descarta las unidades que no aportan a la demo: servicios del
// propio systemd, buses y sesiones de usuario.
func isInternal(unit string) bool {
	name := strings.TrimSuffix(unit, ".service")
	if strings.HasPrefix(name, "systemd-") {
		return true
	}
	if strings.HasPrefix(name, "user@") {
		return true
	}
	switch name {
	case "dbus", "dbus-broker", "polkit":
		return true
	}
	return false
}
