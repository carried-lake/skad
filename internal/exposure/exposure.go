// Package exposure revisa brechas de configuración del host que no dependen
// de una CVE: Telnet, accesos SSH sin uso y servicios en todas las interfaces.
package exposure

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fabian/skad/internal/discovery"
)

// Tipos de hallazgo de exposición.
const (
	KindTelnet        = "telnet"
	KindSSHUnused     = "ssh-unused"
	KindAllInterfaces = "all-interfaces"
)

// Severidades que usa la demo para los hallazgos de exposición.
const (
	SeverityAlta  = "alta"
	SeverityMedia = "media"
)

// DefaultInactiveDays es el umbral de la demo: dos años sin conexión.
const DefaultInactiveDays = 730

// ServiceHost agrupa los hallazgos que no pertenecen a un servicio concreto.
const ServiceHost = "host"

// Finding es un hallazgo de configuración con la evidencia que lo sostiene.
type Finding struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Service  string `json:"service"`
	Evidence string `json:"evidence"`
	Source   string `json:"source,omitempty"`
	Priority string `json:"priority,omitempty"`
}

// KeyUser es un usuario con al menos una llave en authorized_keys.
type KeyUser struct {
	User string
	Path string
	Keys int
}

// KeySource abstrae la lectura de authorized_keys para poder testear.
type KeySource interface {
	Keys(ctx context.Context) ([]KeyUser, []string)
}

// AccessSource abstrae la fuente de últimos accesos SSH.
type AccessSource interface {
	LastAccess(ctx context.Context, users []string) (AccessLog, []string)
}

// NoKeys desactiva la lectura de llaves en la demo determinista.
type NoKeys struct{}

// Keys implementa KeySource sin tocar el host.
func (NoKeys) Keys(context.Context) ([]KeyUser, []string) { return nil, nil }

// NoAccess desactiva las fuentes de últimos accesos en la demo.
type NoAccess struct{}

// LastAccess implementa AccessSource sin ejecutar comandos.
func (NoAccess) LastAccess(context.Context, []string) (AccessLog, []string) {
	return AccessLog{}, nil
}

// HomeKeys lee authorized_keys de los home indicados. Homes admite globs; si
// está vacío usa /root y /home/*.
type HomeKeys struct {
	Homes []string
}

// Options configura las revisiones de exposición.
type Options struct {
	// InactiveDays es el umbral de SSH sin uso; 0 usa DefaultInactiveDays.
	InactiveDays int
	// Runner ejecuta lastlog, lastlog2 y last; nil usa el runner real.
	Runner discovery.Runner
	// Keys lee authorized_keys; nil usa HomeKeys o WindowsKeys según el SO.
	Keys KeySource
	// Access lee los últimos accesos; nil usa lastlog/wtmp o el registro 4624.
	Access AccessSource
	// Now permite fijar el reloj en los tests.
	Now func() time.Time
}

// Review ejecuta las tres revisiones y devuelve los hallazgos ordenados y los
// avisos de revisiones incompletas.
func Review(ctx context.Context, inv *discovery.Inventory, opts Options) ([]Finding, []string) {
	if inv == nil {
		return nil, nil
	}
	rev := ReviewConDetalle(ctx, inv, opts)
	return rev.Findings, rev.Warnings
}

// ReviewTelnet reporta un hallazgo por socket en TCP 23. La severidad es alta
// si el ámbito es todas y media en el resto.
func ReviewTelnet(services []discovery.Service, listening []discovery.ListeningPort) []Finding {
	findings := make([]Finding, 0)
	covered := false

	for _, service := range services {
		if service.Kind == discovery.KindWindowsHost {
			continue
		}
		for _, port := range service.Listening {
			if port.Port != 23 {
				continue
			}
			covered = true
			findings = append(findings, telnetFinding(service.Name, port))
		}
	}

	for _, port := range listening {
		if port.Port != 23 || covered {
			continue
		}
		findings = append(findings, telnetFinding("tcp/23", port))
	}
	sortFindings(findings)
	return findings
}

func telnetFinding(service string, port discovery.ListeningPort) Finding {
	severity := SeverityMedia
	if port.Scope == discovery.ScopeTodas {
		severity = SeverityAlta
	}
	return Finding{
		ID:       fmt.Sprintf("exposure:%s:%s", KindTelnet, service),
		Kind:     KindTelnet,
		Severity: severity,
		Service:  service,
		Evidence: evidenceFor(port),
	}
}

// ReviewAllInterfaces reporta servicios con puertos en todas las interfaces.
// Excluye TCP 23 (lo cubre Telnet) y reporta puertos sin servicio como tcp/<puerto>.
func ReviewAllInterfaces(services []discovery.Service, listening []discovery.ListeningPort) []Finding {
	type group struct {
		ports []discovery.ListeningPort
	}
	groups := make(map[string]*group)
	covered := make(map[int]bool)

	for _, service := range services {
		if service.Kind == discovery.KindWindowsHost {
			continue
		}
		key := service.Product
		if key == "" {
			key = service.Name
		}
		for _, port := range service.Listening {
			covered[port.Port] = true
			if port.Port == 23 || port.Scope != discovery.ScopeTodas {
				continue
			}
			if groups[key] == nil {
				groups[key] = &group{}
			}
			groups[key].ports = append(groups[key].ports, port)
		}
	}

	findings := make([]Finding, 0)
	for service, entries := range groups {
		if len(entries.ports) == 0 {
			continue
		}
		findings = append(findings, Finding{
			ID:       fmt.Sprintf("exposure:%s:%s", KindAllInterfaces, service),
			Kind:     KindAllInterfaces,
			Severity: SeverityMedia,
			Service:  service,
			Evidence: evidenceFor(entries.ports...),
		})
	}

	for _, port := range listening {
		if port.Port == 23 || covered[port.Port] || port.Scope != discovery.ScopeTodas {
			continue
		}
		service := fmt.Sprintf("tcp/%d", port.Port)
		findings = append(findings, Finding{
			ID:       fmt.Sprintf("exposure:%s:%s", KindAllInterfaces, service),
			Kind:     KindAllInterfaces,
			Severity: SeverityMedia,
			Service:  service,
			Evidence: evidenceFor(port),
		})
	}
	sortFindings(findings)
	return findings
}

// ReviewSSH reporta usuarios con llaves en authorized_keys y sin conexión en
// más de InactiveDays. Indica la fuente de últimos accesos usada.
func ReviewSSH(ctx context.Context, services []discovery.Service, opts Options) ([]Finding, []string) {
	findings, warnings, _, _, _, _ := reviewSSHDetalle(ctx, services, opts)
	return findings, warnings
}

func sshServiceName(services []discovery.Service) string {
	for _, service := range services {
		name := strings.ToLower(service.Name)
		if service.Product == "openssh" || name == "ssh" || name == "sshd" || strings.HasPrefix(name, "ssh") {
			return service.Name
		}
	}
	return ServiceHost
}

// AccessRecord es un usuario que supera el umbral de inactividad.
type AccessRecord struct {
	User  string
	Raw   string
	Never bool
}

// AccessLog guarda la fuente usada y los usuarios inactivos encontrados.
type AccessLog struct {
	Source  string
	Records map[string]AccessRecord
}

// defaultKeys elige las rutas de llaves según el sistema operativo.
func defaultKeys() KeySource {
	if runtime.GOOS == "windows" {
		return WindowsKeys{}
	}
	return HomeKeys{}
}

// accessSource elige lastlog/wtmp en Linux y el registro 4624 en Windows.
func accessSource(opts Options) AccessSource {
	if opts.Access != nil {
		return opts.Access
	}
	if runtime.GOOS == "windows" {
		return WindowsAccess{Runner: opts.Runner, Days: opts.InactiveDays, Now: opts.Now}
	}
	return LinuxAccess{Runner: opts.Runner, Days: opts.InactiveDays, Now: opts.Now}
}

// LinuxAccess conserva la cadena lastlog, lastlog2 y wtmp.
type LinuxAccess struct {
	Runner discovery.Runner
	Days   int
	Now    func() time.Time
}

// LastAccess implementa AccessSource en Linux.
func (l LinuxAccess) LastAccess(ctx context.Context, users []string) (AccessLog, []string) {
	access, avisos := l.LastAccessConDetalle(ctx, users)
	return access, mensajesAvisos(avisos)
}

// LastAccessConDetalle implementa accessConDetalle en Linux.
func (l LinuxAccess) LastAccessConDetalle(ctx context.Context, users []string) (AccessLog, []Aviso) {
	if l.Runner == nil {
		aviso := Aviso{
			ChequeoID: ChequeoSSHAcceso, Fuente: "últimos accesos",
			FuenteFaltante: "lastlog,lastlog2,wtmp",
			MotivoFaltante: "sin runner de últimos accesos",
			Mensaje:        "SSH: sin runner para leer los últimos accesos",
		}
		return AccessLog{}, []Aviso{aviso}
	}
	now := l.Now
	if now == nil {
		now = time.Now
	}
	days := l.Days
	if days <= 0 {
		days = DefaultInactiveDays
	}
	return loadAccessDetalle(ctx, l.Runner, days, now)
}

func loadAccessDetalle(ctx context.Context, runner discovery.Runner, days int, now func() time.Time) (AccessLog, []Aviso) {
	daysArg := strconv.Itoa(days)
	var failures []string

	if out, err := runner.Run(ctx, "lastlog", "-b", daysArg); err == nil {
		return AccessLog{Source: "lastlog", Records: indexAccess(parseLastlog(out))}, nil
	} else {
		failures = append(failures, "lastlog: "+err.Error())
	}
	if out, err := runner.Run(ctx, "lastlog2", "-b", daysArg); err == nil {
		return AccessLog{Source: "lastlog2", Records: indexAccess(parseLastlog(out))}, nil
	} else {
		failures = append(failures, "lastlog2: "+err.Error())
	}
	if out, err := runner.Run(ctx, "last", "-F", "-n", "1000"); err == nil {
		return AccessLog{Source: "wtmp", Records: indexAccess(parseLast(out, now(), days))}, nil
	} else {
		failures = append(failures, "wtmp: "+err.Error())
	}

	detalle := strings.Join(failures, "; ")
	return AccessLog{}, []Aviso{{
		ChequeoID:       ChequeoSSHAcceso,
		Fuente:          "últimos accesos",
		FuenteFaltante:  "lastlog,lastlog2,wtmp",
		PermisoFaltante: detalle,
		MotivoFaltante:  "sin fuente de últimos accesos",
		Mensaje: "SSH: sin fuente de últimos accesos; la revisión de usuarios inactivos quedó incompleta (" +
			detalle + ")",
	}}
}

// loadAccess conserva el contrato de texto para tests existentes.
func loadAccess(ctx context.Context, runner discovery.Runner, days int, now func() time.Time) (AccessLog, []string) {
	access, avisos := loadAccessDetalle(ctx, runner, days, now)
	return access, mensajesAvisos(avisos)
}

func indexAccess(records []AccessRecord) map[string]AccessRecord {
	index := make(map[string]AccessRecord, len(records))
	for _, record := range records {
		if _, ok := index[record.User]; !ok {
			index[record.User] = record
		}
	}
	return index
}

// parseLastlog interpreta lastlog/lastlog2 ejecutados con -b. Cualquier fila
// listada ya supera el umbral; solo se conserva el usuario y la línea cruda.
func parseLastlog(data []byte) []AccessRecord {
	records := make([]AccessRecord, 0)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Username") || strings.HasPrefix(line, "Usuario") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		lower := strings.ToLower(line)
		never := strings.Contains(lower, "never logged") || strings.Contains(lower, "nunca")
		records = append(records, AccessRecord{User: fields[0], Raw: line, Never: never})
	}
	return records
}

// parseLast interpreta `last -F` (wtmp) y conserva solo la última conexión de
// cada usuario si supera el umbral. Las fechas que no se entienden se omiten.
func parseLast(data []byte, now time.Time, days int) []AccessRecord {
	latest := make(map[string]time.Time)
	raw := make(map[string]string)

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "wtmp begins") || strings.HasPrefix(line, "reboot") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] == "reboot" {
			continue
		}
		user := fields[0]
		if strings.Contains(strings.ToLower(line), "still logged in") ||
			strings.Contains(strings.ToLower(line), "todavía conectado") {
			continue
		}
		last, ok := parseLastDate(fields)
		if !ok {
			continue
		}
		if known, ok := latest[user]; ok && !last.After(known) {
			continue
		}
		latest[user] = last
		raw[user] = line
	}

	records := make([]AccessRecord, 0, len(latest))
	limit := time.Duration(days) * 24 * time.Hour
	for user, last := range latest {
		if now.Sub(last) <= limit {
			continue
		}
		records = append(records, AccessRecord{User: user, Raw: raw[user]})
	}
	return records
}

func parseLastDate(fields []string) (time.Time, bool) {
	for i := 0; i+3 < len(fields); i++ {
		month, ok := monthNumber(fields[i])
		if !ok {
			continue
		}
		day, err := strconv.Atoi(fields[i+1])
		if err != nil {
			return time.Time{}, false
		}
		clock := fields[i+2]
		year, err := strconv.Atoi(fields[i+3])
		if err != nil {
			return time.Time{}, false
		}
		parsed, err := time.Parse("2006-01-02 15:04:05",
			fmt.Sprintf("%d-%02d-%02d %s", year, int(month), day, clock))
		if err != nil {
			return time.Time{}, false
		}
		return parsed, true
	}
	return time.Time{}, false
}

func monthNumber(token string) (time.Month, bool) {
	value := strings.ToLower(strings.TrimSuffix(token, "."))
	months := map[string]time.Month{
		"jan": time.January, "january": time.January,
		"feb": time.February, "february": time.February,
		"mar": time.March, "march": time.March, "marzo": time.March,
		"apr": time.April, "april": time.April, "abr": time.April,
		"may": time.May, "mayo": time.May,
		"jun": time.June, "june": time.June, "junio": time.June,
		"jul": time.July, "july": time.July, "julio": time.July,
		"aug": time.August, "august": time.August, "ago": time.August,
		"sep": time.September, "september": time.September, "set": time.September,
		"oct": time.October, "october": time.October, "octubre": time.October,
		"nov": time.November, "november": time.November, "noviembre": time.November,
		"dec": time.December, "december": time.December, "dic": time.December,
	}
	month, ok := months[value]
	return month, ok
}

// Keys implementa KeySource leyendo authorized_keys de los home declarados.
func (h HomeKeys) Keys(ctx context.Context) ([]KeyUser, []string) {
	keys, avisos := h.KeysConDetalle(ctx)
	return keys, mensajesAvisos(avisos)
}

// KeysConDetalle implementa keysConDetalle en Linux.
func (h HomeKeys) KeysConDetalle(ctx context.Context) ([]KeyUser, []Aviso) {
	homes := h.Homes
	if len(homes) == 0 {
		homes = []string{"/root", "/home/*"}
	}

	keys := make([]KeyUser, 0)
	var avisos []Aviso
	for _, pattern := range homes {
		if err := ctx.Err(); err != nil {
			avisos = append(avisos, Aviso{
				ChequeoID: ChequeoSSHLlaves, Fuente: "authorized_keys",
				MotivoFaltante: "revisión interrumpida",
				Mensaje:        "SSH: revisión interrumpida: " + err.Error(),
			})
			break
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			avisos = append(avisos, Aviso{
				ChequeoID: ChequeoSSHLlaves, Fuente: "authorized_keys",
				MotivoFaltante: fmt.Sprintf("patrón inválido %s", pattern),
				Mensaje:        fmt.Sprintf("SSH: patrón inválido %s: %v", pattern, err),
			})
			continue
		}
		for _, home := range matches {
			path := filepath.Join(home, ".ssh", "authorized_keys")
			data, err := os.ReadFile(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				avisos = append(avisos, Aviso{
					ChequeoID: ChequeoSSHLlaves, Fuente: "authorized_keys",
					PermisoFaltante: err.Error(),
					Mensaje:         fmt.Sprintf("SSH: no se pudo leer %s: %v", path, err),
				})
				continue
			}
			count := countKeys(data)
			if count == 0 {
				continue
			}
			keys = append(keys, KeyUser{User: filepath.Base(home), Path: path, Keys: count})
		}
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].User < keys[j].User })
	return keys, avisos
}

func countKeys(data []byte) int {
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count++
	}
	return count
}

func evidenceFor(entries ...discovery.ListeningPort) string {
	parts := make([]string, 0, len(entries))
	seen := make(map[string]bool)
	for _, entry := range entries {
		addresses := entry.Addresses
		if len(addresses) == 0 {
			addresses = []string{"*"}
		}
		for _, address := range addresses {
			part := net.JoinHostPort(address, strconv.Itoa(entry.Port))
			if seen[part] {
				continue
			}
			seen[part] = true
			parts = append(parts, part)
		}
	}
	sort.Strings(parts)
	return "ss: " + strings.Join(parts, ", ") + " (todas)"
}

func sortFindings(findings []Finding) {
	rank := func(severity string) int {
		if severity == SeverityAlta {
			return 2
		}
		if severity == SeverityMedia {
			return 1
		}
		return 0
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if rank(findings[i].Severity) != rank(findings[j].Severity) {
			return rank(findings[i].Severity) > rank(findings[j].Severity)
		}
		return findings[i].ID < findings[j].ID
	})
}

func scopeRank(scope string) int {
	switch scope {
	case discovery.ScopeTodas:
		return 3
	case discovery.ScopeRed:
		return 2
	case discovery.ScopeLoopback:
		return 1
	default:
		return 0
	}
}
