//go:build !windows

package exposure

// windowsProfiles no enumera perfiles fuera de Windows.
func windowsProfiles() ([]Profile, []string) {
	return nil, nil
}
