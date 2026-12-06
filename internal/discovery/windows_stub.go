//go:build !windows

package discovery

import "context"

// collectWindows no puede leer APIs nativas fuera de Windows.
func collectWindows(ctx context.Context) (WindowsData, error) {
	return WindowsData{}, ErrWindowsOnly
}
