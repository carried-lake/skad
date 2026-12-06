package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/store"
	"github.com/fabian/api-noticias-y-cves/internal/triage"
)

// runTriage implementa `tui triage`: lista o cambia el estado de un hallazgo.
func runTriage(args []string) int {
	return triageCommand(args, os.Stdout, os.Stderr)
}

func triageCommand(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("triage", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dbPath := fs.String("db", "", "archivo SQLite (por defecto en el directorio de datos)")
	set := fs.String("set", "", "clave del hallazgo a clasificar")
	state := fs.String("state", "", "nuevo, en_revision, mitigado o riesgo_aceptado")
	note := fs.String("note", "", "nota libre para el estado")
	jsonOut := fs.Bool("json", false, "emitir JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	local, err := openStore(*dbPath)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	defer local.Close()

	ctx := context.Background()
	if strings.TrimSpace(*set) != "" {
		return guardarTriage(ctx, local, *set, *state, *note, *jsonOut, out, errOut)
	}
	return listarTriage(ctx, local, *jsonOut, out, errOut)
}

func guardarTriage(ctx context.Context, local store.Store, key, estado, note string, jsonOut bool,
	out, errOut io.Writer) int {
	parsed, err := triage.Parse(estado)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}
	entry := store.TriageEntry{
		Key:       key,
		State:     parsed,
		Note:      note,
		UpdatedAt: time.Now().UTC(),
	}
	if err := local.SetTriage(ctx, entry); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	return imprimirEntrada(entry, jsonOut, out, errOut)
}

func listarTriage(ctx context.Context, local store.Store, jsonOut bool, out, errOut io.Writer) int {
	all, err := local.TriageAll(ctx)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	keys := make([]string, 0, len(all))
	for key := range all {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	if jsonOut {
		entries := make([]store.TriageEntry, 0, len(keys))
		for _, key := range keys {
			entries = append(entries, all[key])
		}
		return escribirJSON(out, entries, errOut)
	}

	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CLAVE\tESTADO\tNOTA\tACTUALIZADO")
	for _, key := range keys {
		entry := all[key]
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", entry.Key, entry.State.Label(),
			orDashTexto(entry.Note), entry.UpdatedAt.Format(time.RFC3339))
	}
	tw.Flush()
	return 0
}

func imprimirEntrada(entry store.TriageEntry, jsonOut bool, out, errOut io.Writer) int {
	if jsonOut {
		return escribirJSON(out, entry, errOut)
	}
	fmt.Fprintf(out, "%s\t%s\t%s\n", entry.Key, entry.State.Label(), orDashTexto(entry.Note))
	return 0
}

func escribirJSON(out io.Writer, value any, errOut io.Writer) int {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	if _, err := out.Write(buffer.Bytes()); err != nil {
		return 1
	}
	return 0
}

func orDashTexto(value string) string {
	if strings.TrimSpace(value) == "" {
		return "—"
	}
	return value
}
