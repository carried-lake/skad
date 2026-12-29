package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeFileInfo struct {
	size int64
	mode os.FileMode
}

func (f fakeFileInfo) Name() string       { return "scans.db" }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

func TestResolveDefaultPathErroresEstadistica(t *testing.T) {
	getenv := func(key string) string {
		if key == "XDG_DATA_HOME" {
			return "/datos"
		}
		return ""
	}
	nuevo := filepath.Join("/datos", "skad", "scans.db")
	heredado := filepath.Join("/datos", "api-noticias-y-cves", "scans.db")
	regularVacio := fakeFileInfo{mode: 0o644}
	casos := []struct {
		name     string
		stat     statFunc
		wantPath string
	}{
		{
			name: "error en historial nuevo",
			stat: func(name string) (os.FileInfo, error) {
				if name == nuevo {
					return nil, os.ErrPermission
				}
				return nil, os.ErrNotExist
			},
			wantPath: nuevo,
		},
		{
			name: "error en heredado con nuevo ausente",
			stat: func(name string) (os.FileInfo, error) {
				if name == nuevo {
					return nil, os.ErrNotExist
				}
				return nil, os.ErrPermission
			},
			wantPath: heredado,
		},
		{
			name: "error en heredado con nuevo vacío",
			stat: func(name string) (os.FileInfo, error) {
				if name == nuevo {
					return regularVacio, nil
				}
				return nil, os.ErrPermission
			},
			wantPath: heredado,
		},
	}

	for _, caso := range casos {
		t.Run(caso.name, func(t *testing.T) {
			_, err := resolveDefaultPath("linux", getenv, "/home/lab", caso.stat)
			if err == nil {
				t.Fatalf("quiero error que mencione %q", caso.wantPath)
			}
			if !strings.Contains(err.Error(), caso.wantPath) {
				t.Fatalf("error = %q, quiero que mencione %q", err, caso.wantPath)
			}
		})
	}
}
