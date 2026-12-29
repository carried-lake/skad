package main

import (
	"fmt"
	"os"
	"strings"
)

// version se inyecta con -ldflags "-X main.version=X.Y.Z" en el release.
var version = "dev"

func versionLine() string {
	return "skad " + version
}

// parseCommand traduce el primer argumento en un subcomando. Los alias con
// guion son equivalentes a su subcomando y los flags sueltos van a la TUI.
func parseCommand(args []string) (string, []string) {
	if len(args) == 0 {
		return "tui", args
	}

	switch first := args[0]; first {
	case "--run":
		return "tui", args[1:]
	case "--demo":
		return "demo", args[1:]
	case "--inventory":
		return "inventory", args[1:]
	case "--watch":
		return "watch", args[1:]
	case "--triage":
		return "triage", args[1:]
	case "--brief":
		return "brief", args[1:]
	case "-h", "--help":
		return "help", args[1:]
	case "--version":
		return "version", args[1:]
	default:
		if strings.HasPrefix(first, "-") {
			return "tui", args
		}
		return first, args[1:]
	}
}

// demoArgs antepone --fixtures salvo que el usuario ya haya pasado el flag.
func demoArgs(args []string) []string {
	for _, arg := range args {
		name := arg
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		if name == "--fixtures" || name == "-fixtures" {
			return args
		}
	}
	return append([]string{"--fixtures"}, args...)
}

func main() {
	command, args := parseCommand(os.Args[1:])

	switch command {
	case "tui":
		os.Exit(runTUI(args))
	case "demo":
		os.Exit(runTUI(demoArgs(args)))
	case "inventory":
		os.Exit(runInventory(args))
	case "triage":
		os.Exit(runTriage(args))
	case "brief":
		os.Exit(runBrief(args))
	case "watch":
		os.Exit(runWatch(args))
	case "version":
		fmt.Println(versionLine())
	case "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `uso: skad [tui|demo|inventory|triage|watch|brief] [flags]

  tui        interfaz de terminal (por defecto; --fixtures, --no-color, --no-survey, --distro, --host, --min-severity)
  demo       TUI con el host y el catálogo de fixtures (agrega --fixtures)
  inventory  inventario local de servicios y CVEs (--json, --fixtures, --distro, --host, --min-severity)
  triage     lista o cambia el estado de un hallazgo (--set, --state, --note, --json)
  brief      emite un brief por hallazgo (--list, --json, --key, --scan, --verify, --db)
  watch      vigilancia periódica con avisos al SIEM (--once, --interval, --webhook, --syslog, --distro)
  version    imprime el nombre y la versión del binario

Alias: --run, --demo, --inventory, --watch, --triage, --brief, --version, -h/--help.
--distro acepta auto, debian, arch o windows (--distro=windows --fixtures corre la demo Windows).
TUI: ? abre/cierra la ayuda; j/k, flechas y pgup/pgdn la desplazan y también desplazan el panel enfocado (Detalle, Solución, Contexto/Noticias).
Mouse: clic izquierdo en pestañas, filas visibles y botones del pie; funciona en terminal y en ttyd dentro del navegador.
Encuesta WATCHLIST: alt+e/g guarda · esc/q descarta (confirma si hay cambios pendientes).
`)
}
