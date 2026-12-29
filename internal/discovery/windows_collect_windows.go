//go:build windows

package discovery

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	tcpTableOwnerPIDListener = 3
	afInet                   = 2
	afInet6                  = 23
	serviceBufferSize        = 64 << 10
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	State         uint32
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	OwningPID     uint32
}

// collectWindows compone las fuentes nativas y degrada cada fallo a warning.
func collectWindows(ctx context.Context) (WindowsData, error) {
	if err := ctx.Err(); err != nil {
		return WindowsData{}, err
	}
	data, err := collectWindowsData(windowsSources{
		Host:      hostFromRegistry,
		Services:  servicesFromSCM,
		Software:  softwareFromRegistry,
		Listeners: listenersFromTCPTable,
	})
	if err != nil {
		return data, err
	}
	data.Host = normalizeWindowsHost(data.Host)
	annotateListenerOwners(&data)
	return data, nil
}

func annotateListenerOwners(data *WindowsData) {
	services := make(map[uint32]string)
	for _, service := range data.Services {
		services[service.PID] = service.Name
	}
	processes := make(map[uint32]string)
	for i := range data.Listeners {
		pid := data.Listeners[i].PID
		if _, ok := services[pid]; !ok {
			if name := queryProcessImage(pid); name != "" {
				processes[pid] = name
			}
		}
		data.Listeners[i].Owner = windowsListenerOwner(pid, services, processes)
	}
}

func hostFromRegistry() (HostInfo, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return HostInfo{}, err
	}
	defer key.Close()

	host := HostInfo{}
	host.ProductName, _, _ = key.GetStringValue("ProductName")
	host.DisplayVersion, _, _ = key.GetStringValue("DisplayVersion")
	build, _, _ := key.GetStringValue("CurrentBuildNumber")
	host.Edition, _, _ = key.GetStringValue("EditionID")
	ubr, _, _ := key.GetIntegerValue("UBR")
	host.Build = build
	if ubr > 0 {
		host.Build = build + "." + strconv.FormatUint(ubr, 10)
	}
	host.Architecture = windowsArchitecture(runtime.GOARCH)
	return host, nil
}

func windowsArchitecture(goarch string) string {
	switch goarch {
	case "amd64":
		return "x64"
	case "arm64":
		return "ARM64"
	default:
		return goarch
	}
}

func servicesFromSCM() ([]WindowsService, error) {
	mgr, err := windows.OpenSCManager(nil, nil,
		windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(mgr)

	records := make([]scmRecord, 0)
	var resume uint32
	for {
		buffer := make([]byte, serviceBufferSize)
		var needed, returned uint32
		err = windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO,
			windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL,
			&buffer[0], uint32(len(buffer)), &needed, &returned, &resume, nil)
		if err != nil {
			if !errors.Is(err, windows.ERROR_MORE_DATA) {
				return nil, err
			}
			buffer = make([]byte, needed)
			err = windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO,
				windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL,
				&buffer[0], uint32(len(buffer)), &needed, &returned, &resume, nil)
			if err != nil {
				return nil, err
			}
		}
		records = append(records, parseSCMBuffer(mgr, buffer, returned)...)
		if returned == 0 || resume == 0 {
			break
		}
	}
	return windowsServicesFromSCM(records), nil
}

func parseSCMBuffer(mgr windows.Handle, buffer []byte, count uint32) []scmRecord {
	records := make([]scmRecord, 0, count)
	size := unsafe.Sizeof(windows.ENUM_SERVICE_STATUS_PROCESS{})
	base := unsafe.Pointer(&buffer[0])
	for i := uint32(0); i < count; i++ {
		entry := (*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Add(base, uintptr(i)*size))
		name := windows.UTF16PtrToString(entry.ServiceName)
		records = append(records, scmRecord{
			Name:        name,
			DisplayName: windows.UTF16PtrToString(entry.DisplayName),
			Type:        entry.ServiceStatusProcess.ServiceType,
			State:       entry.ServiceStatusProcess.CurrentState,
			PID:         entry.ServiceStatusProcess.ProcessId,
			ImagePath:   serviceImagePath(mgr, name),
		})
	}
	return records
}

func serviceImagePath(mgr windows.Handle, name string) string {
	service, err := windows.OpenService(mgr, windows.StringToUTF16Ptr(name), windows.SERVICE_QUERY_CONFIG)
	if err == nil {
		defer windows.CloseServiceHandle(service)
		buffer := make([]byte, serviceBufferSize)
		config := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buffer[0]))
		var needed uint32
		if err := windows.QueryServiceConfig(service, config, uint32(len(buffer)), &needed); err == nil {
			return windows.UTF16PtrToString(config.BinaryPathName)
		}
	}
	return registryServiceImagePath(name)
}

func registryServiceImagePath(name string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\`+name, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue("ImagePath")
	if err != nil {
		return ""
	}
	return value
}

func softwareFromRegistry() ([]WindowsSoftware, error) {
	type target struct {
		root registry.Key
		path string
		view string
	}
	targets := []target{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "64"},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "WOW6432Node"},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "HKCU"},
	}

	entries := make([]registryEntry, 0)
	var firstErr error
	for _, target := range targets {
		readUninstallKey(target.root, target.path, target.view, &entries, &firstErr)
	}
	if len(entries) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return windowsSoftwareFromRegistry(entries), nil
}

func readUninstallKey(root registry.Key, path, view string, entries *[]registryEntry, firstErr *error) {
	key, err := registry.OpenKey(root, path, registry.READ)
	if err != nil {
		if *firstErr == nil {
			*firstErr = err
		}
		return
	}
	defer key.Close()

	names, err := key.ReadSubKeyNames(-1)
	if err != nil {
		if *firstErr == nil {
			*firstErr = err
		}
		return
	}
	for _, name := range names {
		sub, err := registry.OpenKey(key, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		entry := registryEntry{View: view}
		entry.Name, _, _ = sub.GetStringValue("DisplayName")
		entry.Version, _, _ = sub.GetStringValue("DisplayVersion")
		entry.Publisher, _, _ = sub.GetStringValue("Publisher")
		entry.InstallLocation, _, _ = sub.GetStringValue("InstallLocation")
		entry.ParentKeyName, _, _ = sub.GetStringValue("ParentKeyName")
		if value, _, err := sub.GetIntegerValue("SystemComponent"); err == nil {
			entry.SystemComponent = value != 0
		}
		sub.Close()
		*entries = append(*entries, entry)
	}
}

func listenersFromTCPTable() ([]TCPListener, error) {
	rows := make([]tcpRow, 0)
	var firstErr error
	for _, family := range []uint32{afInet, afInet6} {
		familyRows, err := tcpRowsForFamily(family)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		rows = append(rows, familyRows...)
	}
	if len(rows) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return windowsListenersFromTCPTable(rows), nil
}

func tcpRowsForFamily(family uint32) ([]tcpRow, error) {
	var size uint32
	status, _, _ := procGetExtendedTcpTable.Call(0,
		uintptr(unsafe.Pointer(&size)), 1, uintptr(family), tcpTableOwnerPIDListener, 0)
	if status != 0 && status != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, fmt.Errorf("iphlpapi: tamaño de tabla TCP: %w", syscallErrno(status))
	}
	if size == 0 {
		return nil, nil
	}

	buffer := make([]byte, size)
	status, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)), 1, uintptr(family), tcpTableOwnerPIDListener, 0)
	if status != 0 {
		return nil, fmt.Errorf("iphlpapi: GetExtendedTcpTable: %w", syscallErrno(status))
	}
	if family == afInet {
		return parseTCP4Table(buffer), nil
	}
	return parseTCP6Table(buffer), nil
}

func parseTCP4Table(buffer []byte) []tcpRow {
	if len(buffer) < 4 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buffer[0]))
	size := unsafe.Sizeof(mibTCPRowOwnerPID{})
	base := unsafe.Pointer(&buffer[4])
	rows := make([]tcpRow, 0, count)
	for i := uint32(0); i < count; i++ {
		entry := (*mibTCPRowOwnerPID)(unsafe.Add(base, uintptr(i)*size))
		address := net.IPv4(byte(entry.LocalAddr), byte(entry.LocalAddr>>8),
			byte(entry.LocalAddr>>16), byte(entry.LocalAddr>>24)).String()
		rows = append(rows, tcpRow{
			Address: address,
			Port:    int(bits.ReverseBytes16(uint16(entry.LocalPort))),
			PID:     entry.OwningPID,
		})
	}
	return rows
}

func parseTCP6Table(buffer []byte) []tcpRow {
	if len(buffer) < 4 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buffer[0]))
	size := unsafe.Sizeof(mibTCP6RowOwnerPID{})
	base := unsafe.Pointer(&buffer[4])
	rows := make([]tcpRow, 0, count)
	for i := uint32(0); i < count; i++ {
		entry := (*mibTCP6RowOwnerPID)(unsafe.Add(base, uintptr(i)*size))
		address := net.IP(entry.LocalAddr[:]).String()
		if entry.LocalScopeID != 0 && strings.Contains(address, "%") == false {
			address += "%" + strconv.FormatUint(uint64(entry.LocalScopeID), 10)
		}
		rows = append(rows, tcpRow{
			Address: address,
			Port:    int(bits.ReverseBytes16(uint16(entry.LocalPort))),
			PID:     entry.OwningPID,
		})
	}
	return rows
}

func queryProcessImage(pid uint32) string {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)

	buffer := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buffer[:size])
}

func syscallErrno(status uintptr) error {
	if status == 0 {
		return nil
	}
	return windows.Errno(status)
}
