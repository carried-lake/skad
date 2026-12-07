package discovery

import "testing"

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
