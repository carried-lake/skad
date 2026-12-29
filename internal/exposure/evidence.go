package exposure

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/discovery"
)

// Identificadores de chequeo y estados estructurados.
const (
	ChequeoPuertos   = "puertos"
	ChequeoSSHLlaves = "ssh-llaves"
	ChequeoSSHAcceso = "ssh-ultimo-acceso"
	EstadoCompleto   = "completo"
	EstadoIncompleto = "incompleto"
)

// Aviso es una incompletitud estructurada de un chequeo.
type Aviso struct {
	ChequeoID       string
	Fuente          string
	FuenteFaltante  string
	PermisoFaltante string
	MotivoFaltante  string
	Mensaje         string
}

// ChequeoEvidencia describe qué se ejecutó y si quedó completo.
type ChequeoEvidencia struct {
	ChequeoID       string
	Metodo          string
	Salida          string
	CodigoSalida    int
	Estado          string
	Fuente          string
	FuenteFaltante  string
	PermisoFaltante string
	MotivoFaltante  string
}

// UsuarioInactivo es un usuario con llaves SSH que supera el umbral.
type UsuarioInactivo struct {
	Usuario string
	Ruta    string
	Fecha   string
	Fuente  string
	Nunca   bool
}

// Revision es el resultado estructurado de exposure.Review.
type Revision struct {
	Findings  []Finding
	Warnings  []string
	Puertos   ChequeoEvidencia
	SSHLlaves ChequeoEvidencia
	SSHAccess ChequeoEvidencia
	Usuarios  []KeyUser
	Inactivos []UsuarioInactivo
}

type keysConDetalle interface {
	KeysConDetalle(context.Context) ([]KeyUser, []Aviso)
}

type accessConDetalle interface {
	LastAccessConDetalle(context.Context, []string) (AccessLog, []Aviso)
}

// ReviewConDetalle ejecuta las revisiones y devuelve hallazgos, avisos y
// resultados estructurados por chequeo.
func ReviewConDetalle(ctx context.Context, inv *discovery.Inventory, opts Options) Revision {
	if inv == nil {
		return Revision{}
	}
	if opts.InactiveDays <= 0 {
		opts.InactiveDays = DefaultInactiveDays
	}
	if opts.Runner == nil {
		opts.Runner = discovery.ExecRunner{}
	}
	if opts.Keys == nil {
		opts.Keys = defaultKeys()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	rev := Revision{Puertos: resultadoPuertos(inv)}
	findings := ReviewTelnet(inv.All, inv.Listening)
	findings = append(findings, ReviewAllInterfaces(inv.All, inv.Listening)...)
	ssh, warnings, llaves, acceso, usuarios, inactivos := reviewSSHDetalle(ctx, inv.All, opts)
	findings = append(findings, ssh...)
	sortFindings(findings)

	rev.Findings = findings
	rev.Warnings = warnings
	rev.SSHLlaves = llaves
	rev.SSHAccess = acceso
	rev.Usuarios = usuarios
	rev.Inactivos = inactivos
	return rev
}

func resultadoPuertos(inv *discovery.Inventory) ChequeoEvidencia {
	result := ChequeoEvidencia{ChequeoID: ChequeoPuertos, Metodo: metodoPuertos(inv)}
	if inv.Listening == nil {
		result.Estado = EstadoIncompleto
		result.MotivoFaltante = "sin observación de puertos"
		result.Salida = ""
		return result
	}
	result.Estado = EstadoCompleto
	result.Salida = salidaPuertos(inv.Listening)
	return result
}

func metodoPuertos(inv *discovery.Inventory) string {
	switch {
	case inv.Distro == discovery.FamilyWindows:
		return "GetExtendedTcpTable"
	case inv.PackageSource == discovery.SourceFixtures:
		return "fixtures:puertos"
	default:
		return "ss -ltnH"
	}
}

func salidaPuertos(listening []discovery.ListeningPort) string {
	if len(listening) == 0 {
		return "sin puertos en escucha"
	}
	lines := make([]string, 0, len(listening))
	for _, entry := range listening {
		addresses := append([]string(nil), entry.Addresses...)
		if len(addresses) == 0 {
			addresses = []string{"*"}
		}
		sort.Strings(addresses)
		for _, address := range addresses {
			lines = append(lines, fmt.Sprintf("%s:%d scope=%s", address, entry.Port, entry.Scope))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// reviewSSHDetalle comparte la ejecución entre ReviewSSH y ReviewConDetalle.
func reviewSSHDetalle(ctx context.Context, services []discovery.Service, opts Options) (
	[]Finding, []string, ChequeoEvidencia, ChequeoEvidencia, []KeyUser, []UsuarioInactivo,
) {
	if opts.InactiveDays <= 0 {
		opts.InactiveDays = DefaultInactiveDays
	}
	if opts.Keys == nil {
		opts.Keys = defaultKeys()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	keys, avisosKeys := leerLlaves(ctx, opts.Keys)
	warnings := mensajesAvisos(avisosKeys)
	llaves := ChequeoEvidencia{
		ChequeoID: ChequeoSSHLlaves,
		Metodo:    "authorized_keys metadatos",
		Salida:    salidaLlaves(keys),
		Estado:    EstadoCompleto,
	}
	completarIncompleto(&llaves, avisosKeys)
	accesoVacio := ChequeoEvidencia{
		ChequeoID: ChequeoSSHAcceso,
		Metodo:    "no ejecutado",
		Salida:    "sin llaves que revisar",
		Estado:    EstadoCompleto,
	}
	if len(keys) == 0 {
		return nil, warnings, llaves, accesoVacio, keys, nil
	}

	users := make([]string, 0, len(keys))
	for _, key := range keys {
		users = append(users, key.User)
	}
	access, avisosAcceso := leerAcceso(ctx, accessSource(opts), users, opts)
	warnings = append(warnings, mensajesAvisos(avisosAcceso)...)

	acceso := ChequeoEvidencia{
		ChequeoID: ChequeoSSHAcceso,
		Metodo:    metodoAcceso(access.Source, opts.InactiveDays),
		Estado:    EstadoCompleto,
		Fuente:    access.Source,
		Salida:    salidaAcceso(access),
	}
	completarIncompleto(&acceso, avisosAcceso)
	if access.Source == "" {
		return nil, warnings, llaves, acceso, keys, nil
	}

	service := sshServiceName(services)
	findings := make([]Finding, 0, len(keys))
	inactivos := make([]UsuarioInactivo, 0, len(keys))
	for _, key := range keys {
		record, ok := access.Records[key.User]
		if !ok {
			continue
		}
		evidence := fmt.Sprintf("authorized_keys %s · %s", key.Path, record.Raw)
		fecha := record.Raw
		if record.Never {
			evidence = fmt.Sprintf("authorized_keys %s · sin conexiones registradas", key.Path)
			fecha = "sin conexiones registradas"
		}
		findings = append(findings, Finding{
			ID:       fmt.Sprintf("exposure:%s:%s", KindSSHUnused, key.User),
			Kind:     KindSSHUnused,
			Severity: SeverityMedia,
			Service:  service,
			Evidence: evidence,
			Source:   access.Source,
		})
		inactivos = append(inactivos, UsuarioInactivo{
			Usuario: key.User,
			Ruta:    key.Path,
			Fecha:   fecha,
			Fuente:  access.Source,
			Nunca:   record.Never,
		})
	}
	return findings, warnings, llaves, acceso, keys, inactivos
}

func leerLlaves(ctx context.Context, source KeySource) ([]KeyUser, []Aviso) {
	if detalle, ok := source.(keysConDetalle); ok {
		return detalle.KeysConDetalle(ctx)
	}
	keys, warnings := source.Keys(ctx)
	avisos := make([]Aviso, 0, len(warnings))
	for _, warning := range warnings {
		avisos = append(avisos, Aviso{ChequeoID: ChequeoSSHLlaves, MotivoFaltante: warning, Mensaje: warning})
	}
	return keys, avisos
}

func leerAcceso(ctx context.Context, source AccessSource, users []string, opts Options) (AccessLog, []Aviso) {
	if detalle, ok := source.(accessConDetalle); ok {
		return detalle.LastAccessConDetalle(ctx, users)
	}
	access, warnings := source.LastAccess(ctx, users)
	avisos := make([]Aviso, 0, len(warnings))
	for _, warning := range warnings {
		avisos = append(avisos, Aviso{ChequeoID: ChequeoSSHAcceso, MotivoFaltante: warning, Mensaje: warning})
	}
	return access, avisos
}

func completarIncompleto(result *ChequeoEvidencia, avisos []Aviso) {
	if len(avisos) == 0 {
		return
	}
	result.Estado = EstadoIncompleto
	for _, aviso := range avisos {
		if result.Fuente == "" && aviso.Fuente != "" {
			result.Fuente = aviso.Fuente
		}
		if result.FuenteFaltante == "" && aviso.FuenteFaltante != "" {
			result.FuenteFaltante = aviso.FuenteFaltante
		}
		if result.PermisoFaltante == "" && aviso.PermisoFaltante != "" {
			result.PermisoFaltante = aviso.PermisoFaltante
		}
		if result.MotivoFaltante == "" && aviso.MotivoFaltante != "" {
			result.MotivoFaltante = aviso.MotivoFaltante
		}
	}
	if result.MotivoFaltante == "" && result.PermisoFaltante == "" {
		result.MotivoFaltante = avisos[0].Mensaje
	}
}

func mensajesAvisos(avisos []Aviso) []string {
	out := make([]string, 0, len(avisos))
	for _, aviso := range avisos {
		if aviso.Mensaje != "" {
			out = append(out, aviso.Mensaje)
		}
	}
	return out
}

func salidaLlaves(keys []KeyUser) string {
	if len(keys) == 0 {
		return "sin usuarios con llaves"
	}
	lines := make([]string, 0, len(keys))
	for _, key := range keys {
		lines = append(lines, fmt.Sprintf("usuario=%s ruta=%s llaves=%d", key.User, key.Path, key.Keys))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func salidaAcceso(access AccessLog) string {
	if access.Source == "" {
		return ""
	}
	lines := make([]string, 0, len(access.Records))
	for user, record := range access.Records {
		fecha := record.Raw
		if record.Never {
			fecha = "sin conexiones registradas"
		}
		lines = append(lines, fmt.Sprintf("fuente=%s usuario=%s ultimo_acceso=%s", access.Source, user, fecha))
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return "sin usuarios inactivos sobre el umbral"
	}
	return strings.Join(lines, "\n")
}

func metodoAcceso(source string, days int) string {
	switch source {
	case "lastlog":
		return fmt.Sprintf("lastlog -b %d", days)
	case "lastlog2":
		return fmt.Sprintf("lastlog2 -b %d", days)
	case "wtmp":
		return "last -F -n 1000"
	case windowsAccessSource:
		return "wevtutil qe Security EventID=4624"
	default:
		return "lastlog|lastlog2|wtmp|wevtutil"
	}
}

// Los métodos de detalle de los orígenes concretos viven en sus archivos.
func (NoKeys) KeysConDetalle(context.Context) ([]KeyUser, []Aviso) { return nil, nil }

func (NoAccess) LastAccessConDetalle(context.Context, []string) (AccessLog, []Aviso) {
	return AccessLog{}, nil
}
