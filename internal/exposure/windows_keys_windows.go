//go:build windows

package exposure

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// windowsProfiles enumera ProfileList y devuelve usuario y directorio.
func windowsProfiles() ([]Profile, []string) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.READ)
	if err != nil {
		return nil, []string{"SSH: no se pudo leer ProfileList: " + err.Error()}
	}
	defer key.Close()

	names, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return nil, []string{"SSH: no se pudo enumerar ProfileList: " + err.Error()}
	}
	profiles := make([]Profile, 0, len(names))
	for _, name := range names {
		sub, err := registry.OpenKey(key, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dir, _, err := sub.GetStringValue("ProfileImagePath")
		sub.Close()
		if err != nil || strings.TrimSpace(dir) == "" {
			continue
		}
		profiles = append(profiles, Profile{User: filepath.Base(dir), Dir: dir})
	}
	return profiles, nil
}
