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
	"time"

	"github.com/fabian/skad/internal/discovery"
	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/history"
	"github.com/fabian/skad/internal/inventory"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/scanpush"
)

// demoFlags comparte los flags de inventario y TUI.
type demoFlags struct {
	Fixtures    *bool
	MappingPath *string
	CatalogPath *string
	DBPath      *string
	MinSeverity *string
	Distro      *string
	Host        *string
}

func demoOptions(fs *flag.FlagSet) demoFlags {
	return demoFlags{
		Fixtures:    fs.Bool("fixtures", false, "usar el host y el catálogo JSON de demo/"),
		MappingPath: fs.String("mapping", inventory.DefaultMappingPath, "ruta del mapping curado"),
		CatalogPath: fs.String("catalog", inventory.DefaultCatalogPath, "ruta del catálogo JSON"),
		DBPath:      fs.String("db", "", "archivo SQLite para el historial (por defecto en el directorio de datos)"),
		MinSeverity: fs.String("min-severity", "", "severidad mínima: critica, alta, media, baja o todas (default ALTA)"),
		Distro:      fs.String("distro", "", "familia de distro: auto, debian, arch o windows (DISTRO)"),
		Host:        fs.String("host", "", "host del escaneo (por defecto el hostname de la máquina)"),
	}
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func runInventory(args []string) int {
	return inventoryCommand(args, os.Stdout, os.Stderr, os.Getenv, os.Hostname)
}

func inventoryCommand(args []string, stdout, stderr io.Writer,
	getenv func(string) string, hostname func() (string, error)) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "emitir el inventario como JSON")
	push := fs.Bool("push", false, "enviar el escaneo al servidor central")
	flags := demoOptions(fs)

	if err := fs.Parse(args); err != nil {
		return 2
	}

	level, err := resolveMinSeverity(*flags.MinSeverity)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	distro, err := resolveDistro(*flags.Distro, getenv)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	var pushCfg scanpush.Config
	if *push {
		effectiveGetenv := func(key string) string {
			if key == "SKAD_HOST" && strings.TrimSpace(*flags.Host) != "" {
				return *flags.Host
			}
			return getenv(key)
		}
		pushCfg, err = scanpush.ConfigFromEnv(effectiveGetenv)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		if !pushCfg.Enabled {
			fmt.Fprintln(stderr,
				"error: scanpush: --push requiere SKAD_SERVER_URL")
			return 2
		}
	}
	host, err := resolveInventoryHost(*flags.Host, *push, getenv, hostname)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	local, err := openStore(*flags.DBPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer local.Close()

	agentID, err := local.AgentID(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	metadata, err := newMetadataChain(local, *flags.Fixtures)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	bundle, err := inventory.Load(ctx, inventory.Options{
		MappingPath:     *flags.MappingPath,
		MappingExplicit: flagWasSet(fs, "mapping"),
		CatalogPath:     *flags.CatalogPath,
		Fixtures:        *flags.Fixtures,
		Distro:          distro,
		CatalogExplicit: flagWasSet(fs, "catalog"),
		Saver:           local,
		CacheStore:      local,
		Enricher:        newEnricher(local, *flags.Fixtures),
		Metadata:        metadata,
		News:            newNews(local, *flags.Fixtures),
		Exposure:        &exposure.Options{},
		MinSeverity:     level,
		Host:            host,
		AgentID:         agentID,
		ScannedAt:       time.Now().UTC(),
		SkadVersion:     version,
	})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer bundle.Close()

	for _, warning := range bundle.Warnings {
		fmt.Fprintln(stderr, "aviso:", warning)
	}

	output := bundle.Output()
	if *jsonOut {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(output); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	} else {
		printInventory(stdout, bundle)
	}

	if *push {
		states, err := local.TriageAll(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "error triage:", err)
			return 1
		}
		client := scanpush.NewClient(pushCfg)
		result, err := client.Push(ctx, scanpush.BuildPayload(output, states))
		if err != nil {
			fmt.Fprintln(stderr, "error push:", err)
			return 1
		}
		fmt.Fprintf(stderr,
			"push ok: host=%s servicios=%d reemplazadas=%d\n",
			result.Host, result.Services, result.Replaced)
	}
	return 0
}

func resolveInventoryHost(flagHost string, push bool,
	getenv func(string) string, hostname func() (string, error)) (string, error) {
	flagHost = strings.TrimSpace(flagHost)
	if flagHost != "" {
		return resolveScanHost(flagHost, hostname)
	}
	if !push {
		return resolveScanHost("", hostname)
	}
	envHost := strings.TrimSpace(getenv("SKAD_HOST"))
	if envHost == "" {
		return "", fmt.Errorf("host: falta host explícito: usá --host o definí SKAD_HOST")
	}
	return resolveScanHost(envHost, hostname)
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

	printPriority(w, bundle.Priority)
	printChanges(w, bundle.Diff)
}

func printPriority(w io.Writer, report priority.Report) {
	if report.LevelLabel == "" {
		return
	}
	fmt.Fprintf(w, "\nPRIORIDAD (severidad >= %s)\n", report.LevelLabel)
	printCandidateList(w, "ACTUAR", report.Actuar)
	printCandidateList(w, "REVISAR", report.Revisar)
	if report.Hidden.Total() > 0 {
		fmt.Fprintf(w, "ocultos: %s\n", report.Hidden.Summary())
	}
}

func printCandidateList(w io.Writer, title string, candidates []priority.Candidate) {
	fmt.Fprintf(w, "%s (%d)\n", title, len(candidates))
	for _, candidate := range candidates {
		marks := ""
		if candidate.KEV {
			marks += " KEV"
		}
		if candidate.News {
			marks += " EXP"
		}
		if candidate.EPSS != nil {
			marks += fmt.Sprintf(" EPSS %.5f", *candidate.EPSS)
		}
		id := candidate.CVEID
		if id == "" {
			id = candidate.Kind
		}
		fmt.Fprintf(w, "  %s\t%s\t%s\t%s%s\n",
			strings.ToUpper(severityText(candidate.Severity)), id,
			candidate.Service, candidate.Evidence, marks)
	}
}

func severityText(value string) string {
	return priority.ParseSeverity(value).Label()
}

func printChanges(w io.Writer, diff *history.Diff) {
	if diff == nil {
		return
	}
	fmt.Fprintln(w, "\nCAMBIOS")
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
