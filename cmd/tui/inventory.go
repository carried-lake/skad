package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
	"github.com/fabian/api-noticias-y-cves/internal/exposure"
	"github.com/fabian/api-noticias-y-cves/internal/history"
	"github.com/fabian/api-noticias-y-cves/internal/inventory"
)

// demoOptions comparte los flags de inventario y TUI.
func demoOptions(fs *flag.FlagSet) (*bool, *string, *string, *string) {
	fixtures := fs.Bool("fixtures", false, "usar el catálogo JSON de demo/catalog.json")
	mappingPath := fs.String("mapping", inventory.DefaultMappingPath, "ruta del mapping curado")
	catalogPath := fs.String("catalog", inventory.DefaultCatalogPath, "ruta del catálogo JSON")
	dbPath := fs.String("db", "", "archivo SQLite para el historial (por defecto en el directorio de datos)")
	return fixtures, mappingPath, catalogPath, dbPath
}

func runInventory(args []string) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "emitir el inventario como JSON")
	fixtures, mappingPath, catalogPath, dbPath := demoOptions(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	local, err := openStore(*dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer local.Close()

	bundle, err := inventory.Load(ctx, inventory.Options{
		MappingPath: *mappingPath,
		CatalogPath: *catalogPath,
		Fixtures:    *fixtures,
		Saver:       local,
		Enricher:    newEnricher(local, *fixtures),
		Exposure:    &exposure.Options{},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer bundle.Close()

	for _, warning := range bundle.Warnings {
		fmt.Fprintln(os.Stderr, "aviso:", warning)
	}

	if *jsonOut {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(bundle.Output()); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		return 0
	}

	printInventory(os.Stdout, bundle)
	return 0
}

func printInventory(w io.Writer, bundle *inventory.Bundle) {
	inv := bundle.Inventory

	snapshot := inv.Snapshot
	if snapshot == "" {
		snapshot = "—"
	}
	if bundle.Source != "" {
		snapshot = fmt.Sprintf("%s (%s)", snapshot, bundle.Source)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "SNAPSHOT\t%s\n", snapshot)
	fmt.Fprintln(tw, "SERVICIO\tTIPO\tVERSIÓN\tPRODUCTO\tPUERTOS\tAFECTAN/REVISADAS")
	for _, service := range inv.Services {
		counts := "—"
		if service.Catalog {
			counts = fmt.Sprintf("%d/%d", service.CVEs, service.Reviewed)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			service.Name,
			service.Kind,
			orDash(discovery.ShortVersion(service.Version)),
			orDash(service.Product),
			formatPorts(service.PortLabels()),
			counts,
		)
	}
	tw.Flush()

	fmt.Fprintf(w, "\nservicios=%d todas=%d mapeadas=%d revisadas=%d afectan=%d\n",
		inv.Totals.Services,
		inv.Totals.All,
		inv.Totals.Mapped,
		inv.Totals.Reviewed,
		inv.Totals.Affecting,
	)

	if len(bundle.Findings) > 0 {
		fmt.Fprintf(w, "\nEXPOSICIÓN (%d)\n", len(bundle.Findings))
		for _, finding := range bundle.Findings {
			source := finding.Source
			if source == "" {
				source = "—"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
				strings.ToUpper(finding.Severity), finding.Kind,
				finding.Service, source, finding.Evidence)
		}
	}

	printChanges(w, bundle.Diff)
}

func printChanges(w io.Writer, diff *history.Diff) {
	if diff == nil {
		return
	}
	fmt.Fprintln(w, "\nNOVEDADES")
	if !diff.HasPrevious {
		fmt.Fprintln(w, diff.Message)
		return
	}
	fmt.Fprintf(w, "nuevos=%d resueltos=%d cambiados=%d\n",
		len(diff.New), len(diff.Resolved), len(diff.Changed))
	for _, change := range diff.Changed {
		fmt.Fprintf(w, "cambiado\t%s\t%s\t%s\n",
			strings.Join(change.Fields, ","), change.Key, change.State.Severity)
	}
}

func orDash(value string) string {
	if value == "" {
		return "—"
	}
	return value
}

func formatPorts(ports []string) string {
	if len(ports) == 0 {
		return "—"
	}
	return strings.Join(ports, ",")
}
