package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	args := os.Args[1:]
	command := "tui"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}

	switch command {
	case "tui":
		os.Exit(runTUI(args))
	case "inventory":
		os.Exit(runInventory(args))
	case "triage":
		os.Exit(runTriage(args))
	case "watch":
		os.Exit(runWatch(args))
	case "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `uso: tui [tui|inventory|triage|watch] [flags]

  tui        interfaz de terminal (por defecto; --fixtures, --no-color, --distro, --host, --min-severity)
  inventory  inventario local de servicios y CVEs (--json, --fixtures, --distro, --host, --min-severity)
  triage     lista o cambia el estado de un hallazgo (--set, --state, --note, --json)
  watch      vigilancia periódica con avisos al SIEM (--once, --interval, --webhook, --syslog, --distro)

--distro acepta auto, debian, arch o windows (--distro=windows --fixtures corre la demo Windows).
`)
}
