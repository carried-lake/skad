package discovery

import (
	"context"
	"testing"
)

func TestRelease(t *testing.T) {
	cases := []struct {
		name    string
		release string
		family  string
		want    string
		ok      bool
	}{
		{
			name:    "debian",
			release: "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n",
			family:  FamilyDebian,
			want:    "Debian:13",
			ok:      true,
		},
		{
			name:    "ubuntu",
			release: "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
			family:  FamilyDebian,
			want:    "Ubuntu:24.04",
			ok:      true,
		},
		{
			name:    "derivada con UBUNTU_CODENAME",
			release: "ID=linuxmint\nID_LIKE=ubuntu\nVERSION_ID=22\nUBUNTU_CODENAME=noble\n",
			family:  FamilyDebian,
			want:    "Ubuntu:24.04",
			ok:      true,
		},
		{
			name:    "arch no usa OSV",
			release: "ID=arch\n",
			family:  FamilyArch,
			want:    "",
			ok:      false,
		},
		{
			name:    "release desconocida",
			release: "ID=fedora\nVERSION_ID=41\n",
			family:  FamilyUnknown,
			want:    "",
			ok:      false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			release := ParseRelease([]byte(tc.release))
			if got := release.Family(); got != tc.family {
				t.Errorf("familia = %q, quiero %q", got, tc.family)
			}
			got, ok := release.Ecosystem()
			if got != tc.want || ok != tc.ok {
				t.Errorf("ecosistema = %q/%v, quiero %q/%v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestReleaseSO(t *testing.T) {
	release := ParseRelease([]byte("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n"))
	if release.Name != "Ubuntu" || release.Version != "24.04" {
		t.Fatalf("release = %+v", release)
	}
	if release.OSName() != "Ubuntu" || release.OSVersion() != "24.04" {
		t.Fatalf("SO = %q/%q", release.OSName(), release.OSVersion())
	}

	fallback := ParseRelease([]byte("ID=debian\nVERSION_CODENAME=trixie\n"))
	if fallback.OSName() != "Debian" || fallback.OSVersion() != "13" {
		t.Fatalf("SO con respaldo = %q/%q", fallback.OSName(), fallback.OSVersion())
	}
}

func TestDiscoverWithIncluyeSO(t *testing.T) {
	mapping := &Mapping{products: map[string]Product{}}
	_ = mapping
	runner := &fakeRunner{run: func(name string, args []string) ([]byte, error) {
		switch name {
		case "systemctl":
			if len(args) > 0 && args[0] == "list-units" {
				return []byte(`[]`), nil
			}
		case "ss":
			return []byte(""), nil
		case "podman":
			return []byte(`[]`), nil
		}
		return nil, nil
	}}
	selection := Selection{
		Family:  FamilyDebian,
		Source:  SourceOSRelease,
		Release: ParseRelease([]byte("NAME=\"Debian\"\nID=debian\nVERSION_ID=13\n")),
	}
	inv, err := DiscoverWith(context.Background(), runner, mapping, selection)
	if err != nil {
		t.Fatalf("DiscoverWith: %v", err)
	}
	if inv.OSName != "Debian" || inv.OSVersion != "13" {
		t.Fatalf("SO del inventario = %q/%q", inv.OSName, inv.OSVersion)
	}
}

func TestDetectExponeRelease(t *testing.T) {
	selection, err := Detect(nil, nil, DetectOptions{
		OSRelease: []byte("ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n"),
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if selection.Release.VersionID != "13" || selection.Release.VersionCodename != "trixie" {
		t.Fatalf("release = %+v", selection.Release)
	}
	if ecosystem, ok := selection.Release.Ecosystem(); !ok || ecosystem != "Debian:13" {
		t.Fatalf("ecosistema = %q/%v", ecosystem, ok)
	}
}
