package remediation

import (
	"fmt"
	"strings"

	"github.com/fabian/api-noticias-y-cves/internal/priority"
)

// sourceMSRC marca los hallazgos del catálogo de Microsoft.
const sourceMSRC = "msrc"

func cvePlan(candidate priority.Candidate, env Env) Plan {
	if strings.TrimSpace(candidate.FixedVersion) == "" {
		return cveSinVersionPlan(candidate)
	}
	switch {
	case matchesEnv(env, "debian", "dpkg"):
		return cveDebianPlan(candidate)
	case matchesEnv(env, "arch", "pacman"):
		return cveArchPlan(candidate)
	case strings.EqualFold(env.Family, "windows") || strings.EqualFold(candidate.Source, sourceMSRC):
		return cveWindowsPlan(candidate)
	default:
		return cveGenericPlan(candidate)
	}
}

// matchesEnv exige la familia y, si hay backend, que sea el reconocido.
func matchesEnv(env Env, family, backend string) bool {
	if !strings.EqualFold(env.Family, family) {
		return false
	}
	return env.Backend == "" || strings.EqualFold(env.Backend, backend)
}

func cveSinVersionPlan(candidate priority.Candidate) Plan {
	plan := Plan{Summary: "La fuente no publica una versión corregida para esta CVE."}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Revisa el aviso del proveedor sobre %s para confirmar el alcance y la mitigación.",
			packageName(candidate))},
		Step{Text: "Reduce la exposición: cierra el puerto o limita el acceso a la red interna."},
		Step{Text: "Reevalúa el triage del hallazgo y vuelve a escanear con r cuando haya parche."},
	)
	return plan
}

func packageName(candidate priority.Candidate) string {
	name := strings.TrimSpace(candidate.Service)
	if name == "" {
		return "el paquete afectado"
	}
	return name
}

func fixedVersion(candidate priority.Candidate) string {
	return strings.TrimSpace(candidate.FixedVersion)
}

func cveSummary(candidate priority.Candidate) string {
	return fmt.Sprintf("Actualizar %s a %s.", packageName(candidate), fixedVersion(candidate))
}

func rescanStep() Step {
	return Step{Text: "Reinicia el servicio afectado y vuelve a escanear con r."}
}

func cveDebianPlan(candidate priority.Candidate) Plan {
	name := packageName(candidate)
	plan := Plan{Summary: cveSummary(candidate)}
	plan.Steps = append(plan.Steps,
		Step{Text: "Actualiza el paquete.",
			Command: fmt.Sprintf("sudo apt install --only-upgrade %s", name)},
		Step{Text: "Verifica la versión instalada.",
			Command: fmt.Sprintf("dpkg-query -W -f='${Version}' %s", name)},
		rescanStep(),
	)
	return plan
}

func cveArchPlan(candidate priority.Candidate) Plan {
	name := packageName(candidate)
	plan := Plan{Summary: cveSummary(candidate)}
	plan.Steps = append(plan.Steps,
		Step{Text: "Actualiza el sistema con una actualización completa: Arch no admite actualizaciones parciales.",
			Command: "sudo pacman -Syu"},
		Step{Text: "Verifica la versión instalada.",
			Command: fmt.Sprintf("pacman -Q %s", name)},
		rescanStep(),
	)
	return plan
}

func cveWindowsPlan(candidate priority.Candidate) Plan {
	name := packageName(candidate)
	version := fixedVersion(candidate)
	plan := Plan{}
	update := Step{}
	if kb := kbToken(version); kb != "" {
		plan.Summary = fmt.Sprintf("Aplicar la actualización %s en %s.", kb, name)
		update.Text = fmt.Sprintf("Instala la actualización acumulativa %s desde Windows Update.", kb)
	} else {
		plan.Summary = fmt.Sprintf("Actualizar %s al build %s.", name, version)
		update.Text = fmt.Sprintf("Instala la actualización acumulativa que incluye el build %s desde Windows Update.", version)
	}
	plan.Steps = append(plan.Steps,
		update,
		Step{Text: "Confirma el build instalado y reinicia el equipo."},
		Step{Text: "Volvé a escanear con r para confirmar que la CVE ya no aparece."},
	)
	return plan
}

// kbToken extrae el identificador KB de la versión corregida, si existe.
func kbToken(value string) string {
	upper := strings.ToUpper(value)
	for i := 0; i+2 < len(upper); i++ {
		if upper[i] != 'K' || upper[i+1] != 'B' {
			continue
		}
		end := i + 2
		for end < len(upper) && upper[end] >= '0' && upper[end] <= '9' {
			end++
		}
		if end > i+2 {
			return upper[i:end]
		}
	}
	return ""
}

func cveGenericPlan(candidate priority.Candidate) Plan {
	plan := Plan{Summary: cveSummary(candidate)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Actualiza %s a la versión corregida con el gestor del sistema.",
			packageName(candidate))},
		Step{Text: fmt.Sprintf("Verifica que la versión instalada sea %s o posterior.", fixedVersion(candidate))},
		rescanStep(),
	)
	return plan
}

func telnetPlan(candidate priority.Candidate) Plan {
	port := portNumber(candidate.Port)
	if port == "" {
		port = "23"
	}
	plan := Plan{Summary: fmt.Sprintf("Deshabilitar Telnet y bloquear el puerto %s.", port)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Identifica el proceso que escucha en el puerto %s.", port),
			Command: fmt.Sprintf("ss -ltnp 'sport = :%s'", port)},
		Step{Text: "Deshabilita el servicio o bloquea el puerto en el firewall (referencia).",
			Command: fmt.Sprintf("sudo ufw deny %s/tcp", port)},
		Step{Text: "Verifica que el puerto ya no escucha.",
			Command: fmt.Sprintf("ss -ltnp 'sport = :%s'", port)},
	)
	return plan
}

// portNumber extrae el puerto de valores como "23/todas".
func portNumber(value string) string {
	value = strings.TrimSpace(value)
	if index := strings.Index(value, "/"); index >= 0 {
		value = value[:index]
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return value
}

func sshPlan(candidate priority.Candidate) Plan {
	user := sshUser(candidate.Key)
	subject := "el usuario indicado en la evidencia"
	if user != "" {
		subject = "el usuario " + user
	}
	plan := Plan{Summary: fmt.Sprintf("Revisar la llave SSH sin uso de %s.", subject)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Revisa las llaves de %s en authorized_keys y quita la que ya no se use (acción manual).", subject)},
		Step{Text: fmt.Sprintf("Si el acceso ya no se necesita, deshabilita la cuenta de %s.", subject)},
		Step{Text: "Verifica que esa llave ya no autentique y vuelve a escanear con r."},
	)
	return plan
}

// sshUser extrae el usuario del final de una clave exposure:ssh-unused:<user>.
func sshUser(key string) string {
	index := strings.LastIndex(key, ":")
	if index < 0 || index == len(key)-1 {
		return ""
	}
	return strings.TrimSpace(key[index+1:])
}

func allInterfacesPlan(candidate priority.Candidate) Plan {
	service := strings.TrimSpace(candidate.Service)
	if service == "" {
		service = "el servicio"
	}
	port := portNumber(candidate.Port)
	if port == "" {
		port = evidencePort(candidate.Evidence)
	}

	plan := Plan{Summary: fmt.Sprintf("Limitar %s a loopback o a la red interna.", service)}
	identify := Step{Text: fmt.Sprintf("Identifica el proceso que publica %s.", service)}
	if port != "" {
		identify.Text = fmt.Sprintf("Identifica el proceso que escucha en el puerto %s.", port)
		identify.Command = fmt.Sprintf("ss -ltnp 'sport = :%s'", port)
	}
	plan.Steps = append(plan.Steps, identify,
		Step{Text: "Limita el servicio a loopback o a la red interna en su configuración."},
	)
	firewall := Step{Text: "Si debe seguir siendo público, restringe el origen permitido en el firewall."}
	if port != "" {
		firewall.Command = fmt.Sprintf("sudo ufw allow from <red-interna> to any port %s proto tcp", port)
	}
	plan.Steps = append(plan.Steps, firewall)
	if port != "" {
		plan.Steps = append(plan.Steps, Step{
			Text:    "Verifica el ámbito de escucha del puerto.",
			Command: fmt.Sprintf("ss -ltnp 'sport = :%s'", port),
		})
	} else {
		plan.Steps = append(plan.Steps, Step{Text: "Verifica el ámbito de escucha y vuelve a escanear con r."})
	}
	return plan
}

// evidencePort busca el último ":<puerto>" de la evidencia.
func evidencePort(evidence string) string {
	for i := len(evidence) - 1; i >= 0; i-- {
		if evidence[i] != ':' {
			continue
		}
		end := i + 1
		for end < len(evidence) && evidence[end] >= '0' && evidence[end] <= '9' {
			end++
		}
		if end > i+1 {
			return evidence[i+1 : end]
		}
	}
	return ""
}
