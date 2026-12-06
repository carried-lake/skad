package discovery

import (
	"context"
	"testing"
)

func TestBackendDebianConservaSalida(t *testing.T) {
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "dpkg-query" && args[0] == "-W":
			return []byte("apache2-bin\tapache2\t2.4.71-1~deb13u1\n"), nil
		case name == "dpkg-query" && args[0] == "-S":
			return []byte("apache2-bin: /usr/sbin/apachectl\n"), nil
		}
		return nil, nil
	}}

	backend := DpkgBackend{}
	if backend.Family() != FamilyDebian || backend.Name() != "dpkg" {
		t.Fatalf("backend = %s/%s, quiero debian/dpkg", backend.Family(), backend.Name())
	}

	packages, err := backend.Packages(context.Background(), runner)
	if err != nil {
		t.Fatalf("Packages: %v", err)
	}
	if len(packages) != 1 || packages[0].SourceName() != "apache2" {
		t.Fatalf("paquetes = %+v", packages)
	}

	owners, err := backend.Owners(context.Background(), runner, []string{"/usr/sbin/apachectl"})
	if err != nil {
		t.Fatalf("Owners: %v", err)
	}
	if owners["/usr/sbin/apachectl"] != "apache2-bin" {
		t.Fatalf("dueños = %+v", owners)
	}
}
