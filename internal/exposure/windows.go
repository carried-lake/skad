package exposure

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fabian/api-noticias-y-cves/internal/discovery"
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
	profiles := []Profile{}
	warnings := []string{}
	if w.Profiles != nil {
		profiles, warnings = w.Profiles()
	} else {
		profiles, warnings = windowsProfiles()
	}
	read := w.ReadFile
	if read == nil {
		read = os.ReadFile
	}

	keys := make([]KeyUser, 0, len(profiles)+1)
	for _, candidate := range windowsKeyCandidates(profiles, w.programData()) {
		if err := ctx.Err(); err != nil {
			warnings = append(warnings, "SSH: revisión interrumpida: "+err.Error())
			break
		}
		data, err := read(candidate.Path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("SSH: no se pudo leer %s: %v", candidate.Path, err))
			continue
		}
		count := countKeys(data)
		if count == 0 {
			continue
		}
		keys = append(keys, KeyUser{User: candidate.User, Path: candidate.Path, Keys: count})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].User < keys[j].User })
	return keys, warnings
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
	if w.Runner == nil {
		return AccessLog{}, []string{"SSH: sin runner para leer el registro de seguridad 4624"}
	}
	out, err := w.Runner.Run(ctx, "wevtutil", "qe", "Security",
		`/q:*[System[(EventID=4624)]]`, "/rd:true", "/c:1000", "/f:json")
	if err != nil {
		return AccessLog{}, []string{
			"SSH: registro de seguridad 4624 no disponible; la revisión de usuarios inactivos quedó incompleta: " + err.Error(),
		}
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
		return AccessLog{}, []string{
			"SSH: registro de seguridad 4624 con formato inesperado; la revisión quedó incompleta: " + err.Error(),
		}
	}
	return AccessLog{Source: windowsAccessSource, Records: indexAccess(records)}, nil
}

type securityEvent struct {
	Event struct {
		System struct {
			TimeCreated struct {
				Attributes struct {
					SystemTime string `json:"SystemTime"`
				} `json:"#attributes"`
				SystemTime string `json:"SystemTime"`
			} `json:"TimeCreated"`
		} `json:"System"`
		EventData struct {
			Data []struct {
				Attributes struct {
					Name string `json:"Name"`
				} `json:"#attributes"`
				Text  string `json:"#text"`
				Value string `json:"Value"`
			} `json:"Data"`
		} `json:"EventData"`
	} `json:"Event"`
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

func decodeSecurityEvents(data []byte) ([]securityEvent, error) {
	var events []securityEvent
	if err := json.Unmarshal(data, &events); err == nil {
		return events, nil
	}
	var single securityEvent
	if err := json.Unmarshal(data, &single); err != nil {
		return nil, err
	}
	return []securityEvent{single}, nil
}

func (e securityEvent) when() (time.Time, error) {
	raw := strings.TrimSpace(e.Event.System.TimeCreated.Attributes.SystemTime)
	if raw == "" {
		raw = strings.TrimSpace(e.Event.System.TimeCreated.SystemTime)
	}
	if raw == "" {
		return time.Time{}, fmt.Errorf("evento sin TimeCreated")
	}
	return time.Parse(time.RFC3339, raw)
}

func (e securityEvent) user() string {
	for _, field := range e.Event.EventData.Data {
		if strings.EqualFold(field.Attributes.Name, "TargetUserName") {
			if field.Text != "" {
				return strings.TrimSpace(field.Text)
			}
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
