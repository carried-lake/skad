package exposure

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/discovery"
)

func TestReviewEstructurado(t *testing.T) {
	root := t.TempDir()
	home := sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza-secreta bob@demo\n")

	inv := &discovery.Inventory{
		All: []discovery.Service{{
			Name: "telnetd", Kind: "systemd",
			Listening: []discovery.ListeningPort{listening(23, discovery.ScopeTodas, "0.0.0.0")},
		}},
		Listening: []discovery.ListeningPort{listening(23, discovery.ScopeTodas, "0.0.0.0")},
	}
	runner := &fakeRunner{outputs: map[string][]byte{
		"lastlog -b 730": []byte(lastlogFixture),
	}}

	rev := ReviewConDetalle(context.Background(), inv, Options{
		Runner: runner,
		Keys:   HomeKeys{Homes: []string{home}},
		Now:    func() time.Time { return time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC) },
	})
	if len(rev.Findings) == 0 || len(rev.Warnings) != 0 {
		t.Fatalf("findings/warnings = %d/%v", len(rev.Findings), rev.Warnings)
	}
	if rev.Puertos.Estado != EstadoCompleto || rev.Puertos.Metodo == "" ||
		!strings.Contains(rev.Puertos.Salida, ":23") {
		t.Fatalf("puertos = %+v", rev.Puertos)
	}
	if rev.SSHLlaves.Estado != EstadoCompleto || !strings.Contains(rev.SSHLlaves.Salida, "bob") {
		t.Fatalf("llaves = %+v", rev.SSHLlaves)
	}
	if strings.Contains(rev.SSHLlaves.Salida, "AAAAB3Nza-secreta") {
		t.Fatalf("la salida de llaves contiene el valor de la clave: %q", rev.SSHLlaves.Salida)
	}
	if rev.SSHAccess.Estado != EstadoCompleto || rev.SSHAccess.Fuente != "lastlog" ||
		!strings.Contains(rev.SSHAccess.Salida, "bob") {
		t.Fatalf("acceso = %+v", rev.SSHAccess)
	}
	if len(rev.Inactivos) != 1 || rev.Inactivos[0].Usuario != "bob" ||
		rev.Inactivos[0].Fecha == "" || rev.Inactivos[0].Fuente != "lastlog" {
		t.Fatalf("inactivos = %+v", rev.Inactivos)
	}
}

type fakeKeysDetalle struct {
	keys   []KeyUser
	avisos []Aviso
}

func (f fakeKeysDetalle) Keys(context.Context) ([]KeyUser, []string) {
	var w []string
	for _, aviso := range f.avisos {
		w = append(w, aviso.Mensaje)
	}
	return f.keys, w
}

func (f fakeKeysDetalle) KeysConDetalle(context.Context) ([]KeyUser, []Aviso) {
	return f.keys, f.avisos
}

func TestSSHSinFuenteEstructurado(t *testing.T) {
	root := t.TempDir()
	home := sshHome(t, root, "bob", "ssh-ed25519 AAAAB3Nza bob@demo\n")
	runner := &fakeRunner{errs: map[string]error{
		"lastlog -b 730":  errors.New("sin lastlog"),
		"lastlog2 -b 730": errors.New("sin lastlog2"),
		"last -F -n 1000": errors.New("sin wtmp"),
	}}

	rev := ReviewConDetalle(context.Background(), &discovery.Inventory{}, Options{
		Runner: runner,
		Keys:   HomeKeys{Homes: []string{home}},
	})
	if len(rev.Findings) != 0 || len(rev.Warnings) != 1 {
		t.Fatalf("findings/warnings = %d/%v", len(rev.Findings), rev.Warnings)
	}
	if rev.SSHAccess.Estado != EstadoIncompleto {
		t.Fatalf("acceso = %+v", rev.SSHAccess)
	}
	if !strings.Contains(rev.SSHAccess.FuenteFaltante, "lastlog") ||
		!strings.Contains(rev.SSHAccess.FuenteFaltante, "wtmp") {
		t.Fatalf("fuente faltante = %+v", rev.SSHAccess)
	}
	if rev.SSHAccess.PermisoFaltante == "" && rev.SSHAccess.MotivoFaltante == "" {
		t.Fatalf("incompletitud sin permiso/motivo: %+v", rev.SSHAccess)
	}

	revPermiso := ReviewConDetalle(context.Background(), &discovery.Inventory{}, Options{
		Runner: &fakeRunner{outputs: map[string][]byte{"lastlog -b 730": []byte(lastlogFixture)}},
		Keys: fakeKeysDetalle{
			keys: []KeyUser{{User: "bob", Path: "/home/bob/.ssh/authorized_keys", Keys: 1}},
			avisos: []Aviso{{
				ChequeoID: ChequeoSSHLlaves, Fuente: "authorized_keys",
				PermisoFaltante: "permiso denegado",
				Mensaje:         "SSH: no se pudo leer /home/ana/.ssh/authorized_keys: permiso denegado",
			}},
		},
	})
	if revPermiso.SSHLlaves.Estado != EstadoIncompleto {
		t.Fatalf("llaves = %+v", revPermiso.SSHLlaves)
	}
	if !strings.Contains(revPermiso.SSHLlaves.PermisoFaltante, "permiso denegado") {
		t.Fatalf("permiso faltante = %+v", revPermiso.SSHLlaves)
	}
	if len(revPermiso.Warnings) != 1 || !strings.Contains(revPermiso.Warnings[0], "permiso denegado") {
		t.Fatalf("warnings = %v", revPermiso.Warnings)
	}
}
