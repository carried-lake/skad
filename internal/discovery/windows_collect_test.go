package discovery

import (
	"errors"
	"strings"
	"testing"
)

func TestWindowsServicesFromSCM(t *testing.T) {
	records := []scmRecord{
		{Name: "sshd", DisplayName: "OpenSSH SSH Server", Type: scmTypeWin32OwnProcess, State: scmStateRunning, PID: 1234, ImagePath: `C:\Program Files\OpenSSH\sshd.exe`},
		{Name: "Spooler", DisplayName: "Print Spooler", Type: scmTypeWin32ShareProcess, State: scmStateRunning, PID: 4321},
		{Name: "disk", DisplayName: "Disk", Type: scmTypeKernelDriver, State: scmStateRunning, PID: 4},
		{Name: "nfs", DisplayName: "NFS", Type: scmTypeFileSystemDriver, State: scmStateRunning, PID: 5},
		{Name: "stopped", DisplayName: "Stopped", Type: scmTypeWin32OwnProcess, State: scmStateStopped, PID: 0},
	}

	services := windowsServicesFromSCM(records)
	if len(services) != 2 {
		t.Fatalf("servicios = %+v, quiero solo Win32 en ejecución", services)
	}
	if services[0].Name != "sshd" || services[0].PID != 1234 || !strings.HasSuffix(services[0].ImagePath, "sshd.exe") {
		t.Fatalf("sshd = %+v", services[0])
	}
	if services[1].Name != "Spooler" {
		t.Fatalf("segundo servicio = %+v", services[1])
	}
}

func TestWindowsSoftwareFromRegistry(t *testing.T) {
	entries := []registryEntry{
		{View: "64", Name: "OpenSSH for Windows", Version: "9.5.0.0", InstallLocation: `C:\Program Files\OpenSSH`},
		{View: "64", Name: "OpenSSH for Windows", Version: "9.5.0.0"},
		{View: "WOW6432Node", Name: "Aplicación 32 bits", Version: "1.0.0"},
		{View: "64", Name: "Componente", Version: "1.0.0", SystemComponent: true},
		{View: "64", Name: "KB5000001", Version: "1.0.0"},
		{View: "64", Name: "Hijo", Version: "1.0.0", ParentKeyName: "Padre"},
		{View: "64", Name: "Sin versión"},
	}

	software := windowsSoftwareFromRegistry(entries)
	if len(software) != 2 {
		t.Fatalf("software = %+v", software)
	}
	if software[0].Name != "Aplicación 32 bits" || software[1].Name != "OpenSSH for Windows" {
		t.Fatalf("orden/nombres = %+v", software)
	}
	if software[1].InstallLocation != `C:\Program Files\OpenSSH` {
		t.Fatalf("no se prefirió la entrada con InstallLocation: %+v", software[1])
	}
}

func TestWindowsListenersFromTCPTable(t *testing.T) {
	rows := []tcpRow{
		{Address: "0.0.0.0", Port: 445, PID: 4},
		{Address: "0.0.0.0", Port: 445, PID: 4},
		{Address: "127.0.0.1", Port: 5432, PID: 100},
		{Address: "::", Port: 80, PID: 5},
		{Address: "::1", Port: 631, PID: 6},
		{Address: "192.168.1.5", Port: 22, PID: 7},
	}

	listeners := windowsListenersFromTCPTable(rows)
	if len(listeners) != 5 {
		t.Fatalf("listeners = %+v", listeners)
	}
	byPort := make(map[int]TCPListener)
	for _, listener := range listeners {
		byPort[listener.Port] = listener
	}
	if byPort[80].Address != "::" || byPort[22].PID != 7 {
		t.Fatalf("listeners = %+v", byPort)
	}

	scoped := windowsListening(listeners)
	for _, port := range scoped {
		switch port.Port {
		case 445, 80:
			if port.Scope != ScopeTodas {
				t.Fatalf("puerto %d scope = %q, quiero todas", port.Port, port.Scope)
			}
		case 5432, 631:
			if port.Scope != ScopeLoopback && port.Scope != ScopeTodas {
				t.Fatalf("puerto %d scope = %q", port.Port, port.Scope)
			}
		case 22:
			if port.Scope != ScopeRed {
				t.Fatalf("puerto 22 scope = %q, quiero red", port.Scope)
			}
		}
	}
}

func TestWindowsListenerOwner(t *testing.T) {
	services := map[uint32]string{1234: "sshd"}
	processes := map[uint32]string{4321: `C:\Program Files\App\app.exe`}

	if owner := windowsListenerOwner(1234, services, processes); owner != "sshd" {
		t.Fatalf("dueño de servicio = %q", owner)
	}
	if owner := windowsListenerOwner(4321, services, processes); owner != `C:\Program Files\App\app.exe` {
		t.Fatalf("dueño de proceso = %q", owner)
	}
	if owner := windowsListenerOwner(9999, services, processes); owner != "" {
		t.Fatalf("PID inaccesible = %q, quiero vacío", owner)
	}
}

func TestWindowsCollectorDegradaSinPermisos(t *testing.T) {
	data, err := collectWindowsData(windowsSources{
		Host: func() (HostInfo, error) {
			return HostInfo{ProductName: "Windows 11 Pro", Build: "26100.1500"}, nil
		},
		Services: func() ([]WindowsService, error) {
			return nil, errors.New("acceso denegado al SCM")
		},
		Software: func() ([]WindowsSoftware, error) {
			return nil, errors.New("acceso denegado al registro")
		},
		Listeners: func() ([]TCPListener, error) {
			return []TCPListener{{Port: 22, Address: "0.0.0.0", PID: 1}}, nil
		},
	})
	if err != nil {
		t.Fatalf("collectWindowsData: %v", err)
	}
	if data.Host.ProductName != "Windows 11 Pro" {
		t.Fatalf("host = %+v", data.Host)
	}
	if len(data.Listeners) != 1 {
		t.Fatalf("listeners = %+v", data.Listeners)
	}
	if len(data.Warnings) != 2 {
		t.Fatalf("warnings = %+v", data.Warnings)
	}
	if !warningsContainText(data.Warnings, "SCM") || !warningsContainText(data.Warnings, "registro") {
		t.Fatalf("warnings poco accionables: %+v", data.Warnings)
	}
}

func warningsContainText(warnings []string, needle string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, needle) {
			return true
		}
	}
	return false
}
