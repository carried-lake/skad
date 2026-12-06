package discovery

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Tipos y estados crudos del Service Control Manager.
const (
	scmTypeKernelDriver      = 0x01
	scmTypeFileSystemDriver  = 0x02
	scmTypeWin32OwnProcess   = 0x10
	scmTypeWin32ShareProcess = 0x20
	scmStateStopped          = 0x01
	scmStateRunning          = 0x04
	scmTypeWin32             = scmTypeWin32OwnProcess | scmTypeWin32ShareProcess
)

// scmRecord es una fila de EnumServicesStatusEx ya resuelta con su ImagePath.
type scmRecord struct {
	Name        string
	DisplayName string
	Type        uint32
	State       uint32
	PID         uint32
	ImagePath   string
}

// registryEntry es una entrada de las claves Uninstall del registro.
type registryEntry struct {
	View            string
	Name            string
	Version         string
	Publisher       string
	InstallLocation string
	SystemComponent bool
	ParentKeyName   string
}

// tcpRow es una fila de GetExtendedTcpTable ya normalizada.
type tcpRow struct {
	Address string
	Port    int
	PID     uint32
}

type windowsSources struct {
	Host      func() (HostInfo, error)
	Services  func() ([]WindowsService, error)
	Software  func() ([]WindowsSoftware, error)
	Listeners func() ([]TCPListener, error)
}

var windowsKBName = regexp.MustCompile(`(?i)^KB[0-9]+$`)

func windowsServicesFromSCM(records []scmRecord) []WindowsService {
	services := make([]WindowsService, 0, len(records))
	for _, record := range records {
		if record.Type&scmTypeWin32 == 0 || record.State != scmStateRunning {
			continue
		}
		services = append(services, WindowsService{
			Name:        record.Name,
			DisplayName: record.DisplayName,
			State:       "running",
			ImagePath:   record.ImagePath,
			PID:         record.PID,
		})
	}
	return services
}

func windowsSoftwareFromRegistry(entries []registryEntry) []WindowsSoftware {
	index := make(map[string]int)
	software := make([]WindowsSoftware, 0, len(entries))
	for _, entry := range entries {
		if !isInstalledSoftware(entry) {
			continue
		}
		key := strings.ToLower(entry.Name) + "\x00" + entry.Version
		if position, ok := index[key]; ok {
			if software[position].InstallLocation == "" && entry.InstallLocation != "" {
				software[position].InstallLocation = entry.InstallLocation
			}
			continue
		}
		index[key] = len(software)
		software = append(software, WindowsSoftware{
			Name:            entry.Name,
			Version:         entry.Version,
			Publisher:       entry.Publisher,
			InstallLocation: entry.InstallLocation,
		})
	}
	sort.SliceStable(software, func(i, j int) bool {
		return strings.ToLower(software[i].Name) < strings.ToLower(software[j].Name)
	})
	return software
}

func isInstalledSoftware(entry registryEntry) bool {
	if strings.TrimSpace(entry.Name) == "" || strings.TrimSpace(entry.Version) == "" {
		return false
	}
	if entry.SystemComponent || strings.TrimSpace(entry.ParentKeyName) != "" {
		return false
	}
	return !windowsKBName.MatchString(strings.TrimSpace(entry.Name))
}

func windowsListenersFromTCPTable(rows []tcpRow) []TCPListener {
	seen := make(map[string]bool)
	listeners := make([]TCPListener, 0, len(rows))
	for _, row := range rows {
		if row.Port <= 0 || row.Port > 65535 || strings.TrimSpace(row.Address) == "" {
			continue
		}
		key := row.Address + "\x00" + strconv.Itoa(row.Port) + "\x00" + strconv.FormatUint(uint64(row.PID), 10)
		if seen[key] {
			continue
		}
		seen[key] = true
		listeners = append(listeners, TCPListener{Address: row.Address, Port: row.Port, PID: row.PID})
	}
	sort.SliceStable(listeners, func(i, j int) bool {
		if listeners[i].Port != listeners[j].Port {
			return listeners[i].Port < listeners[j].Port
		}
		return listeners[i].Address < listeners[j].Address
	})
	return listeners
}

func windowsListenerOwner(pid uint32, services, processes map[uint32]string) string {
	if name, ok := services[pid]; ok {
		return name
	}
	if name, ok := processes[pid]; ok {
		return name
	}
	return ""
}

func collectWindowsData(sources windowsSources) (WindowsData, error) {
	data := WindowsData{
		Services:  []WindowsService{},
		Software:  []WindowsSoftware{},
		Listeners: []TCPListener{},
		Warnings:  []string{},
	}

	if sources.Host != nil {
		host, err := sources.Host()
		if err != nil {
			data.Warnings = append(data.Warnings, "host Windows no disponible: "+err.Error())
		} else {
			data.Host = host
		}
	}
	if sources.Services != nil {
		services, err := sources.Services()
		if err != nil {
			data.Warnings = append(data.Warnings, "SCM sin permiso para enumerar servicios: "+err.Error())
		} else {
			data.Services = services
		}
	}
	if sources.Software != nil {
		software, err := sources.Software()
		if err != nil {
			data.Warnings = append(data.Warnings, "registro sin permiso para leer software: "+err.Error())
		} else {
			data.Software = software
		}
	}
	if sources.Listeners != nil {
		listeners, err := sources.Listeners()
		if err != nil {
			data.Warnings = append(data.Warnings, "puertos TCP no disponibles: "+err.Error())
		} else {
			data.Listeners = listeners
		}
	}
	return data, nil
}
