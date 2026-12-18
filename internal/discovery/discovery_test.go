package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeRunner struct {
	run func(name string, args []string) ([]byte, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return f.run(name, args)
}

func writeMapping(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("escribir mapping: %v", err)
	}
	return path
}

const testMapping = `{
  "apache2": {"label": "Apache", "sources": ["apache2"], "units": ["apache2"], "images": [], "ports": [80, 443], "catalog": true},
  "samba": {"label": "Samba", "sources": ["samba"], "units": ["smbd", "nmbd"], "images": ["samba"], "ports": [139, 445], "catalog": true},
  "nfs-utils": {"label": "NFS", "sources": ["nfs-utils"], "units": ["nfs-server", "nfs-mountd"], "images": [], "ports": [2049, 111], "catalog": true},
  "mysql": {"label": "MySQL", "sources": ["mysql-server"], "units": ["mysql"], "images": ["mysql"], "ports": [3306], "catalog": false}
}`

func fixtureRunner(t *testing.T, list, show, packages, owners, sockets, containers string) *fakeRunner {
	t.Helper()
	return &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "list-units":
			return []byte(list), nil
		case name == "systemctl" && len(args) > 0 && args[0] == "show":
			return []byte(show), nil
		case name == "dpkg-query" && len(args) > 0 && args[0] == "-W":
			return []byte(packages), nil
		case name == "dpkg-query" && len(args) > 0 && args[0] == "-S":
			return []byte(owners), nil
		case name == "ss":
			return []byte(sockets), nil
		case name == "podman":
			return []byte(containers), nil
		default:
			t.Fatalf("comando inesperado: %s %v", name, args)
			return nil, errors.New("inesperado")
		}
	}}
}

func discoverFixture(t *testing.T, list, show, packages, owners, sockets, containers string) *Inventory {
	t.Helper()
	mapping, err := LoadMapping(writeMapping(t, testMapping))
	if err != nil {
		t.Fatalf("cargar mapping: %v", err)
	}
	inv, err := DiscoverWith(context.Background(), fixtureRunner(t, list, show, packages, owners, sockets, containers), mapping,
		Selection{Family: FamilyDebian, Backend: DpkgBackend{}, Source: SourceOSRelease})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	return inv
}

func TestParseUnitListSaltaUnidadesVacias(t *testing.T) {
	units, err := parseUnitList([]byte(`[{"unit":"apache2.service","description":"Apache"},{"unit":""}]`))
	if err != nil {
		t.Fatalf("parseUnitList: %v", err)
	}
	if len(units) != 1 || units[0].Name != "apache2.service" || units[0].Description != "Apache" {
		t.Fatalf("units = %+v", units)
	}
}

func TestParseUnitShowAcumulaExecStart(t *testing.T) {
	show := `ExecStart={ path=/usr/sbin/nfsdcld ; argv[]=/usr/sbin/nfsdcld ; ignore_errors=no }
ExecStart={ path=/usr/sbin/rpc.nfsd ; argv[]=/usr/sbin/rpc.nfsd 8 ; ignore_errors=no }
Id=nfs-server.service

ExecStart= ; 
Id=sin-exec.service
`
	units := parseUnitShow([]byte(show))
	nfs := units["nfs-server.service"]
	if len(nfs.ExecStart) != 2 {
		t.Fatalf("ExecStart = %+v, quiero 2 entradas", nfs.ExecStart)
	}
	if got := nfs.ExecStart[1].Path; got != "/usr/sbin/rpc.nfsd" {
		t.Errorf("segunda ruta = %q", got)
	}
	if _, ok := units["sin-exec.service"]; !ok {
		t.Error("no se registró la unidad sin ExecStart")
	}
}

func TestUnitPathsExtraeWrapper(t *testing.T) {
	unit := Unit{Name: "nfs-server.service", ExecStart: []ExecStart{{
		Path: "/bin/sh",
		Argv: []string{"/bin/sh", "-c", `"/usr/sbin/rpc.nfsd 8"`},
	}}}
	want := []string{"/usr/sbin/rpc.nfsd"}
	if got := unit.Paths(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Paths() = %v, quiero %v", got, want)
	}
}

func TestParsePackageListYSourceName(t *testing.T) {
	packages, err := parsePackageList([]byte(
		"apache2-bin\tapache2\t2.4.71-1~deb13u1\n" +
			"samba\tsamba (4.22.11+dfsg-1)\t2:4.22.11+dfsg-0+deb13u1\n" +
			"libc6:amd64\t\t2.41-12\n"))
	if err != nil {
		t.Fatalf("parsePackageList: %v", err)
	}
	if len(packages) != 3 {
		t.Fatalf("len = %d, quiero 3", len(packages))
	}
	if got := packages[1].SourceName(); got != "samba" {
		t.Errorf("SourceName binNMU = %q, quiero samba", got)
	}
	if got := packages[2].SourceName(); got != "libc6" {
		t.Errorf("SourceName sin Source = %q, quiero libc6", got)
	}
}

func TestParseSearchOwnersVariosPaquetes(t *testing.T) {
	owners := parseSearchOwners([]byte(
		"apache2: /usr/sbin/apachectl\n" +
			"libc6:amd64, libc6-dbg: /lib/x86_64-linux-gnu/libc.so.6\n" +
			"dpkg-query: no se encontró nada para /no/existe\n"))
	if got := owners["/usr/sbin/apachectl"]; got != "apache2" {
		t.Errorf("owner apachectl = %q", got)
	}
	if got := owners["/lib/x86_64-linux-gnu/libc.so.6"]; got != "libc6" {
		t.Errorf("owner libc = %q", got)
	}
	if _, ok := owners["/no/existe"]; ok {
		t.Error("se registró una ruta inexistente")
	}
}

func TestParseListeningAmbitoYDedupe(t *testing.T) {
	sockets := `LISTEN 0 4096 0.0.0.0:23 0.0.0.0:*
LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*
LISTEN 0 4096 [::]:22 [::]:*
LISTEN 0 511 *:80 *:*
LISTEN 0 4096 127.0.0.1:80 0.0.0.0:*
LISTEN 0 4096 [::1]:631 [::]:*
LISTEN 0 4096 192.168.1.20:8080 0.0.0.0:*
LISTEN 0 4096 0.0.0.0:445 0.0.0.0:*
LISTEN 0 4096 [::]:445 [::]:*
LISTEN 0 4096 [::ffff:127.0.0.1]:3306 *:*
`
	ports, err := parseListening([]byte(sockets))
	if err != nil {
		t.Fatalf("parseListening: %v", err)
	}
	want := []ListeningPort{
		{Port: 22, Scope: ScopeTodas, Addresses: []string{"::"}},
		{Port: 23, Scope: ScopeTodas, Addresses: []string{"0.0.0.0"}},
		{Port: 80, Scope: ScopeTodas, Addresses: []string{"*", "127.0.0.1"}},
		{Port: 445, Scope: ScopeTodas, Addresses: []string{"0.0.0.0", "::"}},
		{Port: 631, Scope: ScopeLoopback, Addresses: []string{"::1"}},
		{Port: 3306, Scope: ScopeLoopback, Addresses: []string{"::ffff:127.0.0.1"}},
		{Port: 5432, Scope: ScopeLoopback, Addresses: []string{"127.0.0.1"}},
		{Port: 8080, Scope: ScopeRed, Addresses: []string{"192.168.1.20"}},
	}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("ports = %#v, quiero %#v", ports, want)
	}
}

func TestIntersectPortsConservaAmbito(t *testing.T) {
	listening := []ListeningPort{
		{Port: 80, Scope: ScopeTodas, Addresses: []string{"0.0.0.0"}},
		{Port: 443, Scope: ScopeRed, Addresses: []string{"192.168.1.20"}},
		{Port: 8080, Scope: ScopeLoopback, Addresses: []string{"127.0.0.1"}},
	}
	declared := []int{443, 80}

	ports := intersectPorts(declared, listening)
	if want := []int{443, 80}; !reflect.DeepEqual(ports, want) {
		t.Fatalf("ports = %v, quiero %v", ports, want)
	}

	details := intersectListening(declared, listening)
	want := []ListeningPort{listening[1], listening[0]}
	if !reflect.DeepEqual(details, want) {
		t.Fatalf("listening = %#v, quiero %#v", details, want)
	}
}

func TestSplitImage(t *testing.T) {
	cases := []struct{ image, repo, tag string }{
		{"docker.io/library/mysql:8.0.31", "docker.io/library/mysql", "8.0.31"},
		{"nginx", "nginx", "latest"},
		{"localhost:5000/app:1.2", "localhost:5000/app", "1.2"},
		{"repo@sha256:abc", "repo", "latest"},
	}
	for _, tc := range cases {
		repo, tag := splitImage(tc.image)
		if repo != tc.repo || tag != tc.tag {
			t.Errorf("splitImage(%q) = (%q,%q), quiero (%q,%q)", tc.image, repo, tag, tc.repo, tc.tag)
		}
	}
}

func TestParseContainersSinPuertos(t *testing.T) {
	containers, err := parseContainers([]byte(`[
	  {"Names":["compras-mysql8"],"Image":"docker.io/library/mysql:8.0.31","State":"running","Ports":null}
	]`))
	if err != nil {
		t.Fatalf("parseContainers: %v", err)
	}
	if len(containers) != 1 {
		t.Fatalf("len = %d, quiero 1", len(containers))
	}
	if containers[0].Repo != "docker.io/library/mysql" || containers[0].Tag != "8.0.31" {
		t.Errorf("repo/tag = %q/%q", containers[0].Repo, containers[0].Tag)
	}
	if len(containers[0].Ports) != 0 {
		t.Errorf("ports = %v, quiero ninguno", containers[0].Ports)
	}
}

func TestMappingLookups(t *testing.T) {
	mapping, err := LoadMapping(writeMapping(t, testMapping))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}

	if product, ok := mapping.ProductByUnit("smbd.service"); !ok || product.Key != "samba" {
		t.Errorf("smbd.service = %+v, %v", product, ok)
	}
	if product, ok := mapping.ProductBySource("nfs-utils"); !ok || product.Key != "nfs-utils" {
		t.Errorf("nfs-utils = %+v, %v", product, ok)
	}
	if product, ok := mapping.ProductByImage("docker.io/library/mysql"); !ok || product.Key != "mysql" {
		t.Errorf("imagen mysql = %+v, %v", product, ok)
	}
	if _, ok := mapping.ProductByUnit("cron"); ok {
		t.Error("cron no debería estar mapeado")
	}
}

func TestDemoMappingCargaPuertos(t *testing.T) {
	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping demo: %v", err)
	}
	product, ok := mapping.Product("apache2")
	if !ok {
		t.Fatal("apache2 no está en el mapping de la demo")
	}
	if want := []int{80, 443}; !reflect.DeepEqual(product.Ports, want) {
		t.Fatalf("puertos apache2 = %v, quiero %v", product.Ports, want)
	}

	if product, ok := mapping.ProductByUnit("nfs-server"); !ok || product.Key != "nfs-utils" {
		t.Errorf("fallback nfs-server = %+v, %v", product, ok)
	}
	if product, ok := mapping.ProductByImage("docker.io/library/httpd"); !ok || product.Key != "httpd" {
		t.Errorf("fallback imagen httpd = %+v, %v", product, ok)
	}
}

func TestDiscoverApacheResuelvePorExecStart(t *testing.T) {
	inv := discoverFixture(t,
		`[{"unit":"apache2.service","description":"Apache"},{"unit":"cron.service","description":"cron"},{"unit":"systemd-journald.service","description":"journal"}]`,
		`ExecStart={ path=/usr/sbin/apachectl ; argv[]=/usr/sbin/apachectl start ; ignore_errors=no }
Id=apache2.service

ExecStart={ path=/usr/sbin/cron ; argv[]=/usr/sbin/cron -f ; ignore_errors=no }
Id=cron.service

Id=systemd-journald.service
`,
		"apache2-bin\tapache2\t2.4.71-1~deb13u1\ncron\tcron\t3.0-4\n",
		"apache2: /usr/sbin/apachectl\ncron: /usr/sbin/cron\n",
		"LISTEN 0 511 *:80 *:*\nLISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n",
		`[]`)

	if len(inv.Services) != 1 {
		t.Fatalf("relevantes = %d, quiero 1", len(inv.Services))
	}
	if len(inv.All) != 2 {
		t.Fatalf("todas = %d, quiero 2 (sin systemd-journald)", len(inv.All))
	}

	apache := inv.Services[0]
	if apache.Name != "apache2" || apache.Kind != KindSystemd || apache.Unit != "apache2.service" {
		t.Errorf("servicio = %+v", apache)
	}
	if apache.Product != "apache2" || !apache.Mapped || !apache.Catalog {
		t.Errorf("producto = %q mapped=%v catalog=%v", apache.Product, apache.Mapped, apache.Catalog)
	}
	if apache.Version != "2.4.71-1~deb13u1" {
		t.Errorf("version = %q", apache.Version)
	}
	if want := []int{80, 443}; !reflect.DeepEqual(apache.Ports, want) {
		t.Errorf("ports = %v, quiero %v", apache.Ports, want)
	}
	wantListening := []ListeningPort{
		{Port: 80, Scope: ScopeTodas, Addresses: []string{"*"}},
		{Port: 443, Scope: ScopeTodas, Addresses: []string{"0.0.0.0"}},
	}
	if !reflect.DeepEqual(apache.Listening, wantListening) {
		t.Errorf("listening = %#v, quiero %#v", apache.Listening, wantListening)
	}
}

func TestDiscoverNFSConWrapper(t *testing.T) {
	inv := discoverFixture(t,
		`[{"unit":"nfs-server.service","description":"NFS"}]`,
		`ExecStart={ path=/bin/sh ; argv[]=/bin/sh -c "/usr/sbin/rpc.nfsd 8" ; ignore_errors=no }
Id=nfs-server.service
`,
		"nfs-kernel-server\tnfs-utils\t1:2.8.3-1\n",
		"nfs-kernel-server: /usr/sbin/rpc.nfsd\n",
		"LISTEN 0 4096 0.0.0.0:2049 0.0.0.0:*\nLISTEN 0 4096 0.0.0.0:111 0.0.0.0:*\n",
		`[]`)

	if len(inv.Services) != 1 {
		t.Fatalf("relevantes = %d, quiero 1", len(inv.Services))
	}
	nfs := inv.Services[0]
	if nfs.Product != "nfs-utils" {
		t.Errorf("producto = %q, quiero nfs-utils", nfs.Product)
	}
	if nfs.Version != "1:2.8.3-1" {
		t.Errorf("version = %q", nfs.Version)
	}
	if want := []int{2049, 111}; !reflect.DeepEqual(nfs.Ports, want) {
		t.Errorf("ports = %v, quiero %v", nfs.Ports, want)
	}
}

func TestDiscoverSambaEpochYDedupeTotales(t *testing.T) {
	inv := discoverFixture(t,
		`[{"unit":"smbd.service","description":"SMB"},{"unit":"nmbd.service","description":"NMBD"}]`,
		`ExecStart={ path=/usr/sbin/smbd ; argv[]=/usr/sbin/smbd --foreground ; ignore_errors=no }
Id=smbd.service

ExecStart={ path=/usr/sbin/nmbd ; argv[]=/usr/sbin/nmbd --foreground ; ignore_errors=no }
Id=nmbd.service
`,
		"samba\tsamba\t2:4.22.11+dfsg-0+deb13u1\n",
		"samba: /usr/sbin/smbd\nsamba: /usr/sbin/nmbd\n",
		"LISTEN 0 50 0.0.0.0:445 0.0.0.0:*\nLISTEN 0 50 0.0.0.0:139 0.0.0.0:*\n",
		`[]`)

	if len(inv.All) != 2 {
		t.Fatalf("todas = %d, quiero 2", len(inv.All))
	}
	for _, service := range inv.All {
		if service.Product != "samba" || service.Version != "2:4.22.11+dfsg-0+deb13u1" {
			t.Errorf("servicio %s = %+v", service.Name, service)
		}
		if got := ShortVersion(service.Version); got != "4.22.11+dfsg" {
			t.Errorf("ShortVersion = %q", got)
		}
		if want := []int{139, 445}; !reflect.DeepEqual(service.Ports, want) {
			t.Errorf("ports = %v, quiero %v", service.Ports, want)
		}
	}

	inv.SetCounts(map[string]Count{"samba": {Reviewed: 206, Affecting: 0}})
	if inv.Totals.Reviewed != 206 {
		t.Errorf("total revisadas = %d, quiero 206 (producto único)", inv.Totals.Reviewed)
	}
	if inv.Totals.Services != 2 {
		t.Errorf("servicios mapeados = %d, quiero 2", inv.Totals.Services)
	}
}

func TestDiscoverContenedorSinPuertos(t *testing.T) {
	inv := discoverFixture(t,
		`[]`, ``, "mysql-server-8.0\tmysql-server\t8.0.31\n", ``,
		"LISTEN 0 4096 [::ffff:127.0.0.1]:3306 *:*\n",
		`[{"Names":["compras-mysql8"],"Image":"docker.io/library/mysql:8.0.31","State":"running","Ports":null}]`)

	if len(inv.Services) != 1 {
		t.Fatalf("relevantes = %d, quiero 1", len(inv.Services))
	}
	mysql := inv.Services[0]
	if mysql.Kind != KindContainer || mysql.Name != "compras-mysql8" {
		t.Errorf("servicio = %+v", mysql)
	}
	if mysql.Product != "mysql" || mysql.Catalog {
		t.Errorf("producto = %q catalog = %v", mysql.Product, mysql.Catalog)
	}
	if mysql.Version != "8.0.31" {
		t.Errorf("version = %q", mysql.Version)
	}
	if len(mysql.Ports) != 0 {
		t.Errorf("ports = %v, quiero none (sin publicar)", mysql.Ports)
	}
}

func TestDiscoverDedupeContenedores(t *testing.T) {
	inv := discoverFixture(t,
		`[]`, ``, "", ``,
		"",
		`[{"Names":["dup"],"Image":"mysql:8.0.31","State":"running","Ports":null},
		  {"Names":["dup"],"Image":"mysql:8.0.31","State":"running","Ports":null}]`)
	if len(inv.All) != 1 {
		t.Fatalf("todas = %d, quiero 1 tras dedupe", len(inv.All))
	}
}

func TestDiscoverFiltraInternas(t *testing.T) {
	inv := discoverFixture(t,
		`[{"unit":"systemd-journald.service"},{"unit":"systemd-logind.service"},{"unit":"dbus.service"},{"unit":"polkit.service"},{"unit":"user@1000.service"},{"unit":"cron.service"}]`,
		`ExecStart={ path=/usr/sbin/cron ; argv[]=/usr/sbin/cron -f ; ignore_errors=no }
Id=cron.service
`,
		"cron\tcron\t3.0-4\n",
		"cron: /usr/sbin/cron\n",
		"",
		`[]`)

	if len(inv.All) != 1 || inv.All[0].Name != "cron" {
		t.Fatalf("todas = %+v, quiero solo cron", inv.All)
	}
	if inv.All[0].Mapped {
		t.Error("cron no debería estar mapeado")
	}
	if inv.All[0].Version != "3.0-4" {
		t.Errorf("version = %q", inv.All[0].Version)
	}
}

func TestShortVersion(t *testing.T) {
	cases := map[string]string{
		"2:4.22.11+dfsg-0+deb13u1": "4.22.11+dfsg",
		"2.4.71-1~deb13u1":         "2.4.71",
		"1:2.8.3-1":                "2.8.3",
		"8.0.31":                   "8.0.31",
		"":                         "",
	}
	for version, want := range cases {
		if got := ShortVersion(version); got != want {
			t.Errorf("ShortVersion(%q) = %q, quiero %q", version, got, want)
		}
	}
}

func TestReadOwnersUsaSalidaParcialConError(t *testing.T) {
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		return []byte("apache2: /usr/sbin/apachectl\n"), errors.New("exit status 1")
	}}
	owners, err := readOwners(context.Background(), runner, []string{"/usr/sbin/apachectl", "/no/existe"})
	if err != nil {
		t.Fatalf("readOwners: %v", err)
	}
	if owners["/usr/sbin/apachectl"] != "apache2" {
		t.Errorf("owners = %v", owners)
	}
}

func TestDiscoverPropagaErrorDeSystemctl(t *testing.T) {
	mapping, err := LoadMapping(writeMapping(t, testMapping))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		return nil, errors.New("systemd no responde")
	}}
	if _, err := Discover(context.Background(), runner, mapping); err == nil {
		t.Fatal("Discover devolvió nil con systemctl roto")
	}
}

func TestDiscoverReintentaTimeoutDeDpkg(t *testing.T) {
	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	attempts := 0
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "list-units":
			return []byte(`[{"unit":"fsidd.service","description":"NFS FSID Daemon"}]`), nil
		case name == "systemctl" && args[0] == "show":
			return []byte("Id=fsidd.service\nExecStart={ path=/usr/sbin/fsidd ; argv[]=/usr/sbin/fsidd ; }\n\n"), nil
		case name == "dpkg-query" && args[0] == "-W":
			attempts++
			if attempts == 1 {
				return nil, context.DeadlineExceeded
			}
			return []byte("nfs-kernel-server\tnfs-utils\t1:2.8.3-1\n"), nil
		case name == "dpkg-query" && args[0] == "-S":
			return []byte("nfs-kernel-server: /usr/sbin/fsidd\n"), nil
		case name == "ss":
			return []byte(""), nil
		case name == "podman":
			return []byte(`[]`), nil
		}
		return nil, nil
	}}

	inv, err := DiscoverWith(context.Background(), runner, mapping,
		Selection{Family: FamilyDebian, Backend: DpkgBackend{}, Source: SourceOSRelease})
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("intentos de dpkg-query = %d, quiero 2", attempts)
	}
	if len(inv.Warnings) != 0 {
		t.Fatalf("warnings inesperados tras reintento: %v", inv.Warnings)
	}
	if len(inv.Services) != 1 || inv.Services[0].Name != "fsidd" ||
		inv.Services[0].Product != "nfs-utils" || inv.Services[0].Version != "1:2.8.3-1" {
		t.Fatalf("servicios = %+v", inv.Services)
	}
}

func TestDiscoverRpcbindNoHeredaNfsUtils(t *testing.T) {
	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	if product, ok := mapping.ProductByUnit("rpcbind"); !ok || product.Key != "rpcbind" {
		t.Fatalf("rpcbind = %+v, %v", product, ok)
	}
	runner := fixtureRunner(t,
		`[{"unit":"rpcbind.service","description":"RPC bind portmap service"}]`,
		"Id=rpcbind.service\nExecStart={ path=/usr/sbin/rpcbind ; argv[]=/usr/sbin/rpcbind -w ; }\n\n",
		"rpcbind\trpcbind\t1.2.8-1\nnfs-kernel-server\tnfs-utils\t1:2.8.3-1\n",
		"rpcbind: /usr/sbin/rpcbind\n",
		"LISTEN 0 4096 0.0.0.0:111 0.0.0.0:*\n",
		`[]`)
	inv, err := DiscoverWith(context.Background(), runner, mapping,
		Selection{Family: FamilyDebian, Backend: DpkgBackend{}, Source: SourceOSRelease})
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if len(inv.Services) != 1 {
		t.Fatalf("relevantes = %+v", inv.Services)
	}
	rpcbind := inv.Services[0]
	if rpcbind.Product != "rpcbind" || rpcbind.Version != "1.2.8-1" || rpcbind.Catalog {
		t.Fatalf("rpcbind = %+v, no debe heredar nfs-utils", rpcbind)
	}
}

func TestDiscoverMantieneFsiddSinPaquetes(t *testing.T) {
	mapping, err := LoadMapping("../../demo/mapping.json")
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "list-units":
			return []byte(`[{"unit":"fsidd.service","description":"NFS FSID Daemon"}]`), nil
		case name == "systemctl" && args[0] == "show":
			return []byte("Id=fsidd.service\nExecStart={ path=/usr/sbin/fsidd ; argv[]=/usr/sbin/fsidd ; }\n\n"), nil
		case name == "dpkg-query" && args[0] == "-W":
			return nil, context.DeadlineExceeded
		case name == "ss":
			return []byte(""), nil
		case name == "podman":
			return []byte(`[]`), nil
		}
		return nil, nil
	}}

	inv, err := DiscoverWith(context.Background(), runner, mapping,
		Selection{Family: FamilyDebian, Backend: DpkgBackend{}, Source: SourceOSRelease})
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if len(inv.Services) != 1 || inv.Services[0].Name != "fsidd" || inv.Services[0].Product != "nfs-utils" {
		t.Fatalf("sin versiones fsidd debe seguir siendo relevante: %+v", inv.Services)
	}
	if len(inv.Warnings) == 0 {
		t.Fatal("debía conservar el aviso de versiones no disponibles")
	}
}

func TestDiscoverSinPuertosAgregaWarning(t *testing.T) {
	mapping, err := LoadMapping(writeMapping(t, testMapping))
	if err != nil {
		t.Fatalf("LoadMapping: %v", err)
	}
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch {
		case name == "systemctl" && args[0] == "list-units":
			return []byte(`[]`), nil
		case name == "dpkg-query":
			return []byte(""), nil
		case name == "ss":
			return nil, errors.New("ss no está")
		case name == "podman":
			return []byte(`[]`), nil
		}
		return nil, nil
	}}
	inv, err := DiscoverWith(context.Background(), runner, mapping,
		Selection{Family: FamilyDebian, Backend: DpkgBackend{}, Source: SourceOSRelease})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(inv.Warnings) != 1 || !strings.Contains(inv.Warnings[0], "puertos") {
		t.Fatalf("warnings = %v", inv.Warnings)
	}
}
