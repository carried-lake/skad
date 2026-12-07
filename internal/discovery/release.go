package discovery

import "strings"

// Release son los campos de /etc/os-release que necesita la fuente nativa.
type Release struct {
	ID              string
	VersionID       string
	VersionCodename string
	UbuntuCodename  string
	IDLike          string

	fields map[string]string
}

var ubuntuCodenameVersion = map[string]string{
	"bionic":   "18.04",
	"focal":    "20.04",
	"jammy":    "22.04",
	"kinetic":  "22.10",
	"lunar":    "23.04",
	"mantic":   "23.10",
	"noble":    "24.04",
	"oracular": "24.10",
	"plucky":   "25.04",
	"questing": "25.10",
	"resolute": "26.04",
}

var debianCodenameVersion = map[string]string{
	"buster":   "10",
	"bullseye": "11",
	"bookworm": "12",
	"trixie":   "13",
	"forky":    "14",
	"sid":      "unstable",
}

// ParseRelease lee /etc/os-release conservando los campos que usa OSV.
func ParseRelease(data []byte) Release {
	fields := parseOSRelease(data)
	return Release{
		ID:              strings.TrimSpace(fields["ID"]),
		VersionID:       strings.TrimSpace(fields["VERSION_ID"]),
		VersionCodename: strings.TrimSpace(fields["VERSION_CODENAME"]),
		UbuntuCodename:  strings.TrimSpace(fields["UBUNTU_CODENAME"]),
		IDLike:          strings.TrimSpace(fields["ID_LIKE"]),
		fields:          fields,
	}
}

// Family aplica los mismos IDs que la detección de distro.
func (r Release) Family() string {
	if r.fields == nil {
		return FamilyUnknown
	}
	return familyFromOSRelease(r.fields)
}

// Ecosystem devuelve el ecosistema OSV soportado, si existe.
func (r Release) Ecosystem() (string, bool) {
	switch strings.ToLower(r.ID) {
	case "debian":
		if value := r.VersionID; value != "" {
			return "Debian:" + value, true
		}
		if value := debianCodenameVersion[strings.ToLower(r.VersionCodename)]; value != "" {
			return "Debian:" + value, true
		}
	case "ubuntu":
		if value := r.VersionID; value != "" {
			return "Ubuntu:" + value, true
		}
		if value := ubuntuCodenameVersion[strings.ToLower(r.VersionCodename)]; value != "" {
			return "Ubuntu:" + value, true
		}
	}

	if value := ubuntuCodenameVersion[strings.ToLower(r.UbuntuCodename)]; value != "" {
		return "Ubuntu:" + value, true
	}

	for _, token := range strings.Fields(strings.ToLower(r.IDLike)) {
		switch token {
		case "ubuntu":
			if r.VersionID != "" {
				return "Ubuntu:" + r.VersionID, true
			}
		case "debian":
			if r.VersionID != "" {
				return "Debian:" + r.VersionID, true
			}
		}
	}

	if debianIDs[strings.ToLower(r.ID)] {
		if value := debianCodenameVersion[strings.ToLower(r.VersionCodename)]; value != "" {
			return "Debian:" + value, true
		}
		if r.VersionID != "" {
			return "Debian:" + r.VersionID, true
		}
	}
	return "", false
}
