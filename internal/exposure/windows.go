package exposure

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fabian/skad/internal/discovery"
)

const windowsAccessSource = "security-log-4624"

// Profile es un perfil de usuario de Windows.
type Profile struct {
	User string
	Dir  string
}

// WindowsKeys lee authorized_keys de OpenSSH for Windows.
type WindowsKeys struct {
	Profiles    func() ([]Profile, []string)
	ReadFile    func(string) ([]byte, error)
	ProgramData string
}

// Keys implementa KeySource con las rutas de OpenSSH for Windows.
func (w WindowsKeys) Keys(ctx context.Context) ([]KeyUser, []string) {
	keys, avisos := w.KeysConDetalle(ctx)
	return keys, mensajesAvisos(avisos)
}

// KeysConDetalle implementa keysConDetalle en Windows.
func (w WindowsKeys) KeysConDetalle(ctx context.Context) ([]KeyUser, []Aviso) {
	profiles := []Profile{}
	profileWarnings := []string{}
	if w.Profiles != nil {
		profiles, profileWarnings = w.Profiles()
	} else {
		profiles, profileWarnings = windowsProfiles()
	}
	avisos := make([]Aviso, 0, len(profileWarnings))
	for _, warning := range profileWarnings {
		avisos = append(avisos, Aviso{
			ChequeoID: ChequeoSSHLlaves, Fuente: "ProfileList",
			MotivoFaltante: warning, Mensaje: warning,
		})
	}
	read := w.ReadFile
	if read == nil {
		read = os.ReadFile
	}

	keys := make([]KeyUser, 0, len(profiles)+1)
	for _, candidate := range windowsKeyCandidates(profiles, w.programData()) {
		if err := ctx.Err(); err != nil {
			avisos = append(avisos, Aviso{
				ChequeoID: ChequeoSSHLlaves, Fuente: "authorized_keys",
				MotivoFaltante: "revisión interrumpida",
				Mensaje:        "SSH: revisión interrumpida: " + err.Error(),
			})
			break
		}
		data, err := read(candidate.Path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			avisos = append(avisos, Aviso{
				ChequeoID: ChequeoSSHLlaves, Fuente: "authorized_keys",
				PermisoFaltante: err.Error(),
				Mensaje:         fmt.Sprintf("SSH: no se pudo leer %s: %v", candidate.Path, err),
			})
			continue
		}
		count := countKeys(data)
		if count == 0 {
			continue
		}
		keys = append(keys, KeyUser{User: candidate.User, Path: candidate.Path, Keys: count})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].User < keys[j].User })
	return keys, avisos
}

func (w WindowsKeys) programData() string {
	if strings.TrimSpace(w.ProgramData) != "" {
		return w.ProgramData
	}
	if value := strings.TrimSpace(os.Getenv("ProgramData")); value != "" {
		return value
	}
	return `C:\ProgramData`
}

func windowsKeyCandidates(profiles []Profile, programData string) []KeyUser {
	candidates := []KeyUser{{
		User: "administrators",
		Path: filepath.Join(programData, "ssh", "administrators_authorized_keys"),
	}}
	for _, profile := range profiles {
		user := strings.TrimSpace(profile.User)
		if user == "" {
			user = filepath.Base(strings.TrimSpace(profile.Dir))
		}
		if user == "" || strings.TrimSpace(profile.Dir) == "" {
			continue
		}
		candidates = append(candidates, KeyUser{
			User: user,
			Path: filepath.Join(profile.Dir, ".ssh", "authorized_keys"),
		})
	}
	return candidates
}

// WindowsAccess lee los últimos accesos del registro de seguridad (4624).
type WindowsAccess struct {
	Runner discovery.Runner
	Days   int
	Now    func() time.Time
}

// LastAccess implementa AccessSource en Windows.
func (w WindowsAccess) LastAccess(ctx context.Context, users []string) (AccessLog, []string) {
	access, avisos := w.LastAccessConDetalle(ctx, users)
	return access, mensajesAvisos(avisos)
}

// LastAccessConDetalle implementa accessConDetalle en Windows.
func (w WindowsAccess) LastAccessConDetalle(ctx context.Context, users []string) (AccessLog, []Aviso) {
	if w.Runner == nil {
		aviso := Aviso{
			ChequeoID: ChequeoSSHAcceso, Fuente: windowsAccessSource,
			FuenteFaltante: windowsAccessSource,
			MotivoFaltante: "sin runner de registro 4624",
			Mensaje:        "SSH: sin runner para leer el registro de seguridad 4624",
		}
		return AccessLog{}, []Aviso{aviso}
	}
	out, err := w.Runner.Run(ctx, "wevtutil", "qe", "Security",
		`/q:*[System[(EventID=4624)]]`, "/rd:true", "/c:1000", "/f:xml")
	if err != nil {
		return AccessLog{}, []Aviso{{
			ChequeoID: ChequeoSSHAcceso, Fuente: windowsAccessSource,
			FuenteFaltante:  windowsAccessSource,
			PermisoFaltante: err.Error(),
			MotivoFaltante:  "registro de seguridad 4624 no disponible",
			Mensaje: "SSH: registro de seguridad 4624 no disponible; la revisión de usuarios inactivos quedó incompleta: " +
				err.Error(),
		}}
	}
	now := w.Now
	if now == nil {
		now = time.Now
	}
	days := w.Days
	if days <= 0 {
		days = DefaultInactiveDays
	}
	records, err := parseSecurityLog4624(out, now(), days)
	if err != nil {
		return AccessLog{}, []Aviso{{
			ChequeoID: ChequeoSSHAcceso, Fuente: windowsAccessSource,
			FuenteFaltante: windowsAccessSource,
			MotivoFaltante: err.Error(),
			Mensaje: "SSH: registro de seguridad 4624 con formato inesperado; la revisión quedó incompleta: " +
				err.Error(),
		}}
	}
	return AccessLog{Source: windowsAccessSource, Records: indexAccess(records)}, nil
}

type securityEventXML struct {
	System struct {
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// parseSecurityLog4624 conserva el último acceso por usuario inactivo.
func parseSecurityLog4624(data []byte, now time.Time, days int) ([]AccessRecord, error) {
	events, err := decodeSecurityEvents(data)
	if err != nil {
		return nil, err
	}

	latest := make(map[string]time.Time)
	for _, event := range events {
		when, err := event.when()
		if err != nil {
			continue
		}
		user := event.user()
		if skipWindowsUser(user) {
			continue
		}
		if known, ok := latest[user]; !ok || when.After(known) {
			latest[user] = when
		}
	}

	limit := time.Duration(days) * 24 * time.Hour
	records := make([]AccessRecord, 0, len(latest))
	for user, when := range latest {
		if now.Sub(when) <= limit {
			continue
		}
		records = append(records, AccessRecord{
			User: user,
			Raw:  windowsAccessSource + " " + when.UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].User < records[j].User })
	return records, nil
}

func decodeSecurityEvents(data []byte) ([]securityEventXML, error) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	events := make([]securityEventXML, 0)
	sawRoot := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "Events":
			sawRoot = true
		case "Event":
			sawRoot = true
			var event securityEventXML
			if err := decoder.DecodeElement(&event, &start); err != nil {
				return nil, err
			}
			events = append(events, event)
		default:
			if !sawRoot {
				return nil, fmt.Errorf("formato inesperado: elemento raíz <%s>", start.Name.Local)
			}
		}
	}
	if !sawRoot {
		return nil, fmt.Errorf("formato inesperado: XML sin eventos")
	}
	return events, nil
}

func (e securityEventXML) when() (time.Time, error) {
	raw := strings.TrimSpace(e.System.TimeCreated.SystemTime)
	if raw == "" {
		return time.Time{}, fmt.Errorf("evento sin TimeCreated")
	}
	return time.Parse(time.RFC3339Nano, raw)
}

func (e securityEventXML) user() string {
	for _, field := range e.EventData.Data {
		if strings.EqualFold(strings.TrimSpace(field.Name), "TargetUserName") {
			return strings.TrimSpace(field.Value)
		}
	}
	return ""
}

func skipWindowsUser(user string) bool {
	user = strings.TrimSpace(user)
	if user == "" || strings.HasSuffix(user, "$") {
		return true
	}
	switch strings.ToUpper(user) {
	case "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE":
		return true
	}
	upper := strings.ToUpper(user)
	return strings.HasPrefix(upper, "DWM-") || strings.HasPrefix(upper, "UMFD-")
}
