package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fabian/skad/internal/audit"
	"github.com/fabian/skad/internal/brief"
	"github.com/fabian/skad/internal/store"
)

type briefStore interface {
	Scan(ctx context.Context, id int64) (*store.Scan, error)
	LatestScan(ctx context.Context) (*store.Scan, error)
	EvidenciasPorFecha(ctx context.Context, desde, hasta time.Time) ([]audit.Observacion, []audit.Evaluacion, error)
	VerificarCadena(ctx context.Context) (*audit.Rotura, error)
}

func runBrief(args []string) int {
	return briefCommand(args, os.Stdout, os.Stderr)
}

func briefCommand(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("brief", flag.ContinueOnError)
	fs.SetOutput(errOut)
	dbPath := fs.String("db", "", "archivo SQLite (por defecto en el directorio de datos)")
	list := fs.Bool("list", false, "listar evaluaciones emitibles del último escaneo")
	jsonOut := fs.Bool("json", false, "emitir JSON con --list")
	key := fs.String("key", "", "clave de la evaluación a renderizar")
	verify := fs.Bool("verify", false, "verificar la cadena de integridad")
	scanID := fs.Int64("scan", 0, "id de escaneo para --list")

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

	switch {
	case *verify:
		return verificarCadena(ctx, local, out, errOut)
	case strings.TrimSpace(*key) != "":
		return imprimirBrief(ctx, local, *key, out, errOut)
	case *list:
		return listarBriefs(ctx, local, *scanID, *jsonOut, out, errOut)
	default:
		fmt.Fprintln(errOut, "error: usá --list, --key <clave> o --verify")
		return 2
	}
}

func verificarCadena(ctx context.Context, local briefStore, out, errOut io.Writer) int {
	rotura, err := local.VerificarCadena(ctx)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	if rotura != nil {
		fmt.Fprintf(out, "rotura: tipo=%s id=%d motivo=%s esperado=%s actual=%s\n",
			rotura.Tipo, rotura.ID, rotura.Motivo, rotura.Esperado, rotura.Actual)
		return 1
	}
	fmt.Fprintln(out, "cadena ok")
	return 0
}

func imprimirBrief(ctx context.Context, local briefStore, clave string, out, errOut io.Writer) int {
	_, evaluaciones, err := local.EvidenciasPorFecha(ctx, time.Time{}, time.Time{})
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	ev, err := brief.Seleccionar(evaluaciones, clave)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	scan, err := local.Scan(ctx, ev.EscaneoID)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	control, _ := audit.ControlPorID(ev.ControlID)
	texto, err := brief.Render(brief.Entrada{
		Evaluacion:    ev,
		Control:       control,
		Observaciones: observacionesReferenciadas(scan.Observations, ev.EvidenciaHashes),
	})
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	fmt.Fprint(out, texto)
	return 0
}

func observacionesReferenciadas(observaciones []audit.Observacion, hashes []string) []audit.Observacion {
	if len(hashes) == 0 {
		return nil
	}
	buscados := make(map[string]bool, len(hashes))
	for _, hash := range hashes {
		buscados[hash] = true
	}
	out := make([]audit.Observacion, 0, len(hashes))
	for _, obs := range observaciones {
		if buscados[obs.Hash] {
			out = append(out, obs)
		}
	}
	return out
}

func listarBriefs(ctx context.Context, local briefStore, scanID int64, jsonOut bool, out, errOut io.Writer) int {
	var (
		scan *store.Scan
		err  error
	)
	if scanID > 0 {
		scan, err = local.Scan(ctx, scanID)
	} else {
		scan, err = local.LatestScan(ctx)
	}
	if errors.Is(err, store.ErrNotFound) {
		scan = &store.Scan{Evaluations: []audit.Evaluacion{}}
	} else if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	evaluaciones := brief.Emitibles(scan.Evaluations)
	if jsonOut {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(evaluaciones); err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 1
		}
		return 0
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CLAVE\tCONTROL\tESTADO\tFECHA")
	for _, ev := range evaluaciones {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", ev.Clave, ev.ControlID, ev.Estado,
			ev.EvaluadaEn.UTC().Format(time.RFC3339))
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	return 0
}
