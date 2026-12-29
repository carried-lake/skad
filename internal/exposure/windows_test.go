package exposure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const securityLog4624 = `<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2024-01-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">alice</Data><Data Name="TargetDomainName">LAB</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2023-01-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">alice</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2026-11-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">bob</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2022-01-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">WIN-LAB$</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2022-01-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">SYSTEM</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2022-01-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">DWM-1</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><TimeCreated SystemTime="2022-01-01T10:00:00.000000000Z"/></System>
  <EventData><Data Name="TargetUserName">UMFD-1</Data></EventData>
</Event>
</Events>`

func TestParseSecurityLog4624(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	records, err := parseSecurityLog4624([]byte(securityLog4624), now, DefaultInactiveDays)
	if err != nil {
		t.Fatalf("parseSecurityLog4624: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("registros = %+v, quiero solo alice", records)
	}
	if records[0].User != "alice" {
		t.Fatalf("usuario = %q", records[0].User)
	}
	if !strings.Contains(records[0].Raw, "2024-01-01") {
		t.Fatalf("se tomó un evento viejo: %q", records[0].Raw)
	}
}

func TestParseSecurityLog4624Invalido(t *testing.T) {
	if _, err := parseSecurityLog4624([]byte(`<Events><Event>`), time.Now(), DefaultInactiveDays); err == nil {
		t.Fatal("un XML inválido debe devolver error")
	}
	if _, err := parseSecurityLog4624([]byte(`<Otro/>`), time.Now(), DefaultInactiveDays); err == nil {
		t.Fatal("un XML con raíz inesperada debe devolver error")
	}
}

func TestWindowsSSHKeys(t *testing.T) {
	programData := t.TempDir()
	writeKeyFile(t, filepath.Join(programData, "ssh", "administrators_authorized_keys"), "ssh-ed25519 AAAA admin\n")

	profile := t.TempDir()
	writeKeyFile(t, filepath.Join(profile, ".ssh", "authorized_keys"), "ssh-ed25519 AAAA uno\nssh-rsa BBBB dos\n")

	absent := t.TempDir()
	denied := t.TempDir()
	deniedPath := filepath.Join(denied, ".ssh", "authorized_keys")

	keys := WindowsKeys{
		ProgramData: programData,
		Profiles: func() ([]Profile, []string) {
			return []Profile{
				{User: "labuser", Dir: profile},
				{User: "ausente", Dir: absent},
				{User: "denegado", Dir: denied},
			}, nil
		},
		ReadFile: func(path string) ([]byte, error) {
			if path == deniedPath {
				return nil, errors.New("acceso denegado")
			}
			return os.ReadFile(path)
		},
	}

	users, warnings := keys.Keys(context.Background())
	if len(users) != 2 {
		t.Fatalf("usuarios con llaves = %+v", users)
	}
	if users[0].User != "administrators" || users[0].Keys != 1 {
		t.Fatalf("administrators = %+v", users[0])
	}
	if users[1].User != "labuser" || users[1].Keys != 2 {
		t.Fatalf("labuser = %+v", users[1])
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], deniedPath) {
		t.Fatalf("warnings = %+v", warnings)
	}
}

func writeKeyFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

type fakeAccess struct {
	access   AccessLog
	warnings []string
}

func (f fakeAccess) LastAccess(ctx context.Context, users []string) (AccessLog, []string) {
	return f.access, f.warnings
}

func TestReviewSSHPreservaLinux(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"lastlog -b 730": []byte("Username Port From Latest\nalice pts/0 10.0.0.1 Tue Jan 1 10:00:00 -0300 2024\n"),
	}}
	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Keys:   fakeKeys{keys: []KeyUser{{User: "alice", Path: "/home/alice/.ssh/authorized_keys", Keys: 1}}},
		Runner: runner,
	})
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(findings) != 1 || findings[0].Source != "lastlog" {
		t.Fatalf("findings = %+v", findings)
	}
}

func TestReviewSSHWindowsIncompleto(t *testing.T) {
	access := fakeAccess{warnings: []string{"SSH: registro de seguridad 4624 sin auditoría; la revisión quedó incompleta"}}
	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Keys:   fakeKeys{keys: []KeyUser{{User: "alice", Path: `C:\Users\alice\.ssh\authorized_keys`, Keys: 1}}},
		Access: access,
	})
	if len(findings) != 0 {
		t.Fatalf("no debe reportar usuarios inactivos: %+v", findings)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "4624") {
		t.Fatalf("warnings = %+v", warnings)
	}
}

func TestWindowsAccessSource(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"wevtutil qe Security /q:*[System[(EventID=4624)]] /rd:true /c:1000 /f:xml": []byte(securityLog4624),
	}}
	source := WindowsAccess{Runner: runner, Days: DefaultInactiveDays,
		Now: func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }}

	access, warnings := source.LastAccess(context.Background(), []string{"alice"})
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v", warnings)
	}
	if access.Source != "security-log-4624" {
		t.Fatalf("fuente = %q", access.Source)
	}
	if _, ok := access.Records["alice"]; !ok {
		t.Fatalf("registros = %+v", access.Records)
	}
}

func TestWindowsAccessSourceFormatoInvalido(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{
		"wevtutil qe Security /q:*[System[(EventID=4624)]] /rd:true /c:1000 /f:xml": []byte(`<Events><Event>`),
	}}
	source := WindowsAccess{Runner: runner, Days: DefaultInactiveDays,
		Now: func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }}

	access, warnings := source.LastAccess(context.Background(), []string{"alice"})
	if len(warnings) != 1 || !strings.Contains(warnings[0], "4624") {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(access.Records) != 0 {
		t.Fatalf("no debe inventar registros: %+v", access.Records)
	}
}

func TestWindowsAccessSourceErrorRunner(t *testing.T) {
	runner := &fakeRunner{errs: map[string]error{
		"wevtutil qe Security /q:*[System[(EventID=4624)]] /rd:true /c:1000 /f:xml": errors.New("exit status 87"),
	}}
	source := WindowsAccess{Runner: runner, Days: DefaultInactiveDays}

	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Keys:   fakeKeys{keys: []KeyUser{{User: "alice", Keys: 1, Path: "x"}}},
		Access: source,
	})
	if len(findings) != 0 {
		t.Fatalf("findings = %+v", findings)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "4624") || !strings.Contains(warnings[0], "exit status 87") {
		t.Fatalf("warnings = %+v", warnings)
	}
}

func TestWindowsAccessSourceSinPermiso(t *testing.T) {
	runner := &fakeRunner{outputs: map[string][]byte{}}
	source := WindowsAccess{Runner: runner, Days: DefaultInactiveDays}

	findings, warnings := ReviewSSH(context.Background(), nil, Options{
		Keys:   fakeKeys{keys: []KeyUser{{User: "alice", Keys: 1, Path: "x"}}},
		Access: source,
	})
	if len(findings) != 0 {
		t.Fatalf("findings = %+v", findings)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "4624") {
		t.Fatalf("warnings = %+v", warnings)
	}
}
