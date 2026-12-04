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
	case "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `uso: tui [tui|inventory] [flags]

  tui        interfaz de terminal (por defecto; --fixtures, --no-color, --min-severity)
  inventory  inventario local de servicios y CVEs (--json, --fixtures, --min-severity)
`)
}
