package remediation

import (
	"fmt"
	"strings"

	"github.com/fabian/skad/internal/detect"
	"github.com/fabian/skad/internal/priority"
)

// sourceMSRC marca los hallazgos del catálogo de Microsoft.
const sourceMSRC = "msrc"

// hostPlanCommands agrupa los comandos de referencia de un host Linux o Windows.
type hostPlanCommands struct {
	identify func(port string) string
	block    func(port string) string
	restrict func(port, service string) string
	verify   func(port string) string
}

var linuxCommands = hostPlanCommands{
	identify: func(port string) string { return fmt.Sprintf("ss -ltnp 'sport = :%s'", port) },
	block:    func(port string) string { return fmt.Sprintf("sudo ufw deny %s/tcp", port) },
	restrict: func(port, _ string) string {
		return fmt.Sprintf("sudo ufw allow from <red-interna> to any port %s proto tcp", port)
	},
	verify: func(port string) string { return fmt.Sprintf("ss -ltnp 'sport = :%s'", port) },
}

var windowsCommands = hostPlanCommands{
	identify: func(port string) string {
		return fmt.Sprintf("Get-NetTCPConnection -LocalPort %s -State Listen | Select-Object OwningProcess", port)
	},
	block: func(port string) string {
		return fmt.Sprintf(`New-NetFirewallRule -DisplayName "Block Telnet %s" -Direction Inbound -Protocol TCP -LocalPort %s -Action Block`, port, port)
	},
	restrict: func(port, service string) string {
		return fmt.Sprintf(`New-NetFirewallRule -DisplayName "Restrict %s %s" -Direction Inbound -Protocol TCP -LocalPort %s -RemoteAddress <red-interna> -Action Allow`, service, port, port)
	},
	verify: func(port string) string {
		return fmt.Sprintf("Get-NetTCPConnection -LocalPort %s -State Listen", port)
	},
}

func cvePlan(candidate priority.Candidate, env Env, target Target) Plan {
	if cveCovered(candidate) {
		return cveCoveredPlan(candidate)
	}
	if target.Container {
		return cveContainerPlan(candidate, target)
	}
	if inContainer(env) {
		return cveInsideContainerPlan(candidate)
	}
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

func cveCovered(candidate priority.Candidate) bool {
	status := strings.TrimSpace(candidate.Status)
	if status != "" && !strings.EqualFold(status, "afecta") {
		return true
	}
	installed := strings.TrimSpace(candidate.InstalledVersion)
	fixed := strings.TrimSpace(candidate.FixedVersion)
	if !startsDigit(installed) || !startsDigit(fixed) {
		return false
	}
	return detect.Vercmp(installed, fixed) >= 0
}

func startsDigit(value string) bool {
	if value == "" {
		return false
	}
	return value[0] >= '0' && value[0] <= '9'
}

func cveCoveredPlan(candidate priority.Candidate) Plan {
	name := packageName(candidate)
	status := strings.TrimSpace(candidate.Status)
	summary := ""
	if status != "" && !strings.EqualFold(status, "afecta") {
		summary = fmt.Sprintf("%s no afecta a %s; no hay actualización pendiente.",
			orCVE(candidate), name)
	} else {
		summary = fmt.Sprintf("La versión instalada %s de %s ya cubre %s; no hay actualización pendiente.",
			strings.TrimSpace(candidate.InstalledVersion), name, orCVE(candidate))
	}
	return Plan{
		Summary: summary,
		Steps:   []Step{{Text: "No requiere actualización del paquete."}},
	}
}

func orCVE(candidate priority.Candidate) string {
	if id := strings.TrimSpace(candidate.CVEID); id != "" {
		return id
	}
	return "el hallazgo"
}

func cveContainerPlan(candidate priority.Candidate, target Target) Plan {
	name := packageName(candidate)
	version := fixedVersion(candidate)
	subject := containerSubject(candidate, target)
	plan := Plan{Summary: fmt.Sprintf("Actualizar la imagen %s y recrear el contenedor.", subject)}

	identify := Step{Text: "Identifica la imagen actual del contenedor."}
	if target.Name != "" {
		identify.Command = fmt.Sprintf("podman inspect %s --format '{{.ImageName}}'", target.Name)
	} else {
		identify.Command = "podman ps --format '{{.Names}} {{.Image}}'"
	}
	plan.Steps = append(plan.Steps, identify)

	update := Step{Text: fmt.Sprintf("Actualiza la imagen a una versión que incluya el parche de %s o reconstruye la imagen desde su Dockerfile.", name)}
	if target.Image != "" {
		update.Text = fmt.Sprintf("Actualiza %s a una etiqueta que incluya el parche de %s o reconstruye la imagen desde su Dockerfile.", target.Image, name)
		update.Command = fmt.Sprintf("podman pull %s:<tag-corregido>", imageRepo(target.Image))
	} else {
		update.Command = "podman images --format '{{.Repository}}:{{.Tag}}'"
	}
	plan.Steps = append(plan.Steps, update)

	recreate := Step{Text: "Recrea el contenedor desde su despliegue (podman run, compose o unidad systemd) para que use la imagen nueva; `podman restart` no adopta la imagen actualizada y los cambios dentro del contenedor son efímeros."}
	plan.Steps = append(plan.Steps, recreate)

	verify := Step{Text: "Verifica dentro del contenedor que el paquete ya no tenga la versión afectada."}
	if version != "" {
		verify.Text = fmt.Sprintf("Verifica dentro del contenedor que %s sea %s o posterior.", name, version)
	}
	if target.Name != "" {
		verify.Command = fmt.Sprintf("podman exec %s <comando-del-paquete> %s", target.Name, name)
	}
	plan.Steps = append(plan.Steps, verify)
	return plan
}

func cveInsideContainerPlan(candidate priority.Candidate) Plan {
	name := packageName(candidate)
	version := fixedVersion(candidate)
	plan := Plan{Summary: fmt.Sprintf("Corregir la imagen o el despliegue de %s.", name)}
	plan.Steps = append(plan.Steps,
		Step{Text: "skad corre dentro de un contenedor: actualizar el paquete aquí es efímero; corrige la imagen base o el despliegue."},
	)
	verify := Step{Text: "Verifica dentro del contenedor que el paquete ya no tenga la versión afectada tras redesplegar."}
	if version != "" {
		verify.Text = fmt.Sprintf("Tras redesplegar, verifica dentro del contenedor que %s sea %s o posterior.", name, version)
	}
	plan.Steps = append(plan.Steps, verify,
		Step{Text: "Vuelve a escanear con r para confirmar el hallazgo."},
	)
	return plan
}

func containerSubject(candidate priority.Candidate, target Target) string {
	if name := strings.TrimSpace(target.Name); name != "" {
		return `del contenedor "` + name + `"`
	}
	return "del contenedor que publica " + packageName(candidate)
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

// imageRepo quita la etiqueta de una referencia de imagen.
func imageRepo(image string) string {
	image = strings.TrimSpace(image)
	colon := strings.LastIndex(image, ":")
	if colon > strings.LastIndex(image, "/") {
		return image[:colon]
	}
	return image
}

func cveSummary(candidate priority.Candidate) string {
	return fmt.Sprintf("Actualizar %s a %s.", packageName(candidate), fixedVersion(candidate))
}

func restartServiceStep(candidate priority.Candidate, fallback string) Step {
	step := Step{Text: "Reinicia el servicio afectado y vuelve a escanear con r."}
	names := restartUnits(candidate)
	if len(names) == 0 {
		if name := strings.TrimSpace(fallback); name != "" {
			names = []string{name}
		}
	}
	if len(names) > 0 {
		step.Command = "sudo systemctl restart " + strings.Join(names, " ")
	}
	return step
}

func restartUnits(candidate priority.Candidate) []string {
	seen := make(map[string]bool, len(candidate.Units))
	units := make([]string, 0, len(candidate.Units))
	for _, unit := range candidate.Units {
		name := strings.TrimSuffix(strings.TrimSpace(unit), ".service")
		if name == "" || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		units = append(units, name)
	}
	return units
}

func cveDebianPlan(candidate priority.Candidate) Plan {
	name := packageName(candidate)
	plan := Plan{Summary: cveSummary(candidate)}
	plan.Steps = append(plan.Steps,
		Step{Text: "Actualiza el índice de paquetes.",
			Command: "sudo apt update"},
		Step{Text: "Actualiza el paquete.",
			Command: fmt.Sprintf("sudo apt install --only-upgrade %s", name)},
		Step{Text: "Verifica la versión instalada.",
			Command: fmt.Sprintf("dpkg-query -W -f='${Version}' %s", name)},
		restartServiceStep(candidate, name),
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
		restartServiceStep(candidate, name),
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
		restartServiceStep(candidate, packageName(candidate)),
	)
	return plan
}

func telnetPlan(candidate priority.Candidate, env Env, target Target) Plan {
	if target.Container {
		return telnetContainerPlan(candidate, target)
	}
	if inContainer(env) {
		return exposureInsideContainerPlan(candidate)
	}
	if isWindows(env) {
		return telnetWindowsPlan(candidate)
	}
	return telnetLinuxPlan(candidate)
}

func telnetLinuxPlan(candidate priority.Candidate) Plan {
	return telnetHostPlan(candidate, linuxCommands)
}

func telnetWindowsPlan(candidate priority.Candidate) Plan {
	return telnetHostPlan(candidate, windowsCommands)
}

func telnetHostPlan(candidate priority.Candidate, cmds hostPlanCommands) Plan {
	port := telnetPort(candidate)
	plan := Plan{Summary: fmt.Sprintf("Deshabilitar Telnet y bloquear el puerto %s.", port)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Identifica el proceso que escucha en el puerto %s.", port),
			Command: cmds.identify(port)},
		Step{Text: "Deshabilita el servicio Telnet o bloquea el puerto en el firewall (referencia).",
			Command: cmds.block(port)},
		Step{Text: "Verifica que el puerto ya no escucha.",
			Command: cmds.verify(port)},
	)
	return plan
}

func telnetPort(candidate priority.Candidate) string {
	port := portNumber(candidate.Port)
	if port == "" {
		return "23"
	}
	return port
}

func telnetContainerPlan(candidate priority.Candidate, target Target) Plan {
	port := telnetPort(candidate)
	subject := containerSubject(candidate, target)
	ref := containerRef(target)
	plan := Plan{Summary: fmt.Sprintf("Dejar de publicar el puerto %s %s.", port, subject)}
	plan.Steps = append(plan.Steps,
		Step{Text: "Revisa la publicación de puertos del contenedor.",
			Command: fmt.Sprintf("podman port %s", ref)},
		Step{Text: fmt.Sprintf("Publica el puerto solo en loopback (`-p 127.0.0.1:%s:%s`) y recrea el contenedor.", port, port)},
		Step{Text: "Verifica dentro del contenedor que ya no escucha en todas las interfaces.",
			Command: fmt.Sprintf("podman exec %s ss -ltnp 'sport = :%s'", ref, port)},
		Step{Text: "Verifica en el host que el puerto ya no está publicado en 0.0.0.0 (ss no ve los puertos DNAT).",
			Command: fmt.Sprintf("podman port %s", ref)},
	)
	return plan
}

// exposureInsideContainerPlan evita ufw, systemd y reinicios del host.
func exposureInsideContainerPlan(candidate priority.Candidate) Plan {
	service := serviceName(candidate)
	plan := Plan{Summary: fmt.Sprintf("Corregir la imagen o el despliegue de %s.", service)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Ajusta la imagen o el despliegue para limitar %s a loopback o a la red interna.", service)},
		Step{Text: "skad corre dentro de un contenedor: un cambio aquí es efímero; corrige la imagen o el despliegue."},
		Step{Text: "Verifica desde el host que el puerto ya no escucha y vuelve a escanear con r."},
	)
	return plan
}

func containerRef(target Target) string {
	if name := strings.TrimSpace(target.Name); name != "" {
		return name
	}
	return "<contenedor>"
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

func sshPlan(candidate priority.Candidate, env Env, _ Target) Plan {
	if inContainer(env) {
		return sshInsideContainerPlan(candidate)
	}
	if isWindows(env) {
		return sshWindowsPlan(candidate)
	}
	return sshLinuxPlan(candidate)
}

// sshInsideContainerPlan conserva la acción manual sobre authorized_keys.
func sshInsideContainerPlan(candidate priority.Candidate) Plan {
	subject := sshSubject(candidate)
	plan := Plan{Summary: fmt.Sprintf("Revisar la llave SSH sin uso de %s y corregir la imagen o el despliegue.", subject)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Revisa las llaves de %s en authorized_keys y quita la que ya no se use (acción manual).", subject)},
		Step{Text: "skad corre dentro de un contenedor: corrige la imagen o el despliegue para que el cambio persista."},
		Step{Text: "Verifica desde el host que esa llave ya no autentique y vuelve a escanear con r."},
	)
	return plan
}

func sshLinuxPlan(candidate priority.Candidate) Plan {
	subject := sshSubject(candidate)
	plan := Plan{Summary: fmt.Sprintf("Revisar la llave SSH sin uso de %s.", subject)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Revisa las llaves de %s en authorized_keys y quita la que ya no se use (acción manual).", subject)},
		Step{Text: fmt.Sprintf("Si el acceso ya no se necesita, deshabilita la cuenta de %s.", subject)},
		Step{Text: "Verifica que esa llave ya no autentique y vuelve a escanear con r."},
	)
	return plan
}

func sshWindowsPlan(candidate priority.Candidate) Plan {
	subject := sshSubject(candidate)
	user := sshUser(candidate.Key)
	plan := Plan{Summary: fmt.Sprintf("Revisar la llave SSH sin uso de %s.", subject)}
	plan.Steps = append(plan.Steps,
		Step{Text: fmt.Sprintf("Revisa las llaves de %s en authorized_keys o en administrators_authorized_keys y quita la que ya no se use (acción manual).", subject)},
		Step{Text: "Confirma que la cuenta local es la indicada en la evidencia.",
			Command: fmt.Sprintf("Get-LocalUser -Name '%s'", sshUserArg(user))},
		Step{Text: "Si el acceso ya no se necesita, deshabilita la cuenta.",
			Command: fmt.Sprintf("Disable-LocalUser -Name '%s'", sshUserArg(user))},
		Step{Text: "Verifica que esa llave ya no autentique y vuelve a escanear con r."},
	)
	return plan
}

func sshSubject(candidate priority.Candidate) string {
	user := sshUser(candidate.Key)
	if user == "" {
		return "el usuario indicado en la evidencia"
	}
	return "el usuario " + user
}

func sshUserArg(user string) string {
	if user == "" {
		return "<usuario>"
	}
	return user
}

// sshUser extrae el usuario del final de una clave exposure:ssh-unused:<user>.
func sshUser(key string) string {
	index := strings.LastIndex(key, ":")
	if index < 0 || index == len(key)-1 {
		return ""
	}
	return strings.TrimSpace(key[index+1:])
}

func allInterfacesPlan(candidate priority.Candidate, env Env, target Target) Plan {
	if target.Container {
		return allInterfacesContainerPlan(candidate, target)
	}
	if inContainer(env) {
		return exposureInsideContainerPlan(candidate)
	}
	if isWindows(env) {
		return allInterfacesWindowsPlan(candidate)
	}
	return allInterfacesLinuxPlan(candidate)
}

func allInterfacesLinuxPlan(candidate priority.Candidate) Plan {
	return allInterfacesHostPlan(candidate, linuxCommands)
}

func allInterfacesWindowsPlan(candidate priority.Candidate) Plan {
	return allInterfacesHostPlan(candidate, windowsCommands)
}

func allInterfacesHostPlan(candidate priority.Candidate, cmds hostPlanCommands) Plan {
	service := serviceName(candidate)
	port := interfacesPort(candidate)

	plan := Plan{Summary: fmt.Sprintf("Limitar %s a loopback o a la red interna.", service)}
	identify := Step{Text: fmt.Sprintf("Identifica el proceso que publica %s.", service)}
	if port != "" {
		identify.Text = fmt.Sprintf("Identifica el proceso que escucha en el puerto %s.", port)
		identify.Command = cmds.identify(port)
	}
	plan.Steps = append(plan.Steps, identify,
		Step{Text: "Limita el servicio a loopback o a la red interna en su configuración."},
	)
	firewall := Step{Text: "Si debe seguir siendo público, restringe el origen permitido en el firewall."}
	if port != "" {
		firewall.Command = cmds.restrict(port, service)
	}
	plan.Steps = append(plan.Steps, firewall)
	if port != "" {
		plan.Steps = append(plan.Steps, Step{
			Text:    "Verifica el ámbito de escucha del puerto.",
			Command: cmds.verify(port),
		})
	} else {
		plan.Steps = append(plan.Steps, Step{Text: "Verifica el ámbito de escucha y vuelve a escanear con r."})
	}
	return plan
}

func allInterfacesContainerPlan(candidate priority.Candidate, target Target) Plan {
	service := serviceName(candidate)
	port := interfacesPort(candidate)
	subject := containerSubject(candidate, target)
	ref := containerRef(target)
	plan := Plan{Summary: fmt.Sprintf("Limitar %s %s a loopback o a la red interna.", service, subject)}
	identify := Step{Text: "Revisa la publicación de puertos del contenedor.",
		Command: fmt.Sprintf("podman port %s", ref)}
	if port != "" {
		identify.Text = fmt.Sprintf("Revisa la publicación del puerto %s del contenedor.", port)
	}
	plan.Steps = append(plan.Steps, identify)
	if port != "" {
		plan.Steps = append(plan.Steps,
			Step{Text: fmt.Sprintf("Publica el puerto solo en loopback (`-p 127.0.0.1:%s:%s`) y recrea el contenedor.", port, port)},
			Step{Text: "Verifica dentro del contenedor el ámbito de escucha.",
				Command: fmt.Sprintf("podman exec %s ss -ltnp 'sport = :%s'", ref, port)},
			Step{Text: "Verifica desde el host que el puerto no está publicado en 0.0.0.0 (ss no ve los puertos DNAT).",
				Command: fmt.Sprintf("podman port %s", ref)},
		)
		return plan
	}
	plan.Steps = append(plan.Steps,
		Step{Text: "Publica el puerto del contenedor solo en loopback y recrea el contenedor."},
		Step{Text: "Verifica dentro del contenedor y desde el host el ámbito de escucha."},
	)
	return plan
}

func serviceName(candidate priority.Candidate) string {
	service := strings.TrimSpace(candidate.Service)
	if service == "" {
		return "el servicio"
	}
	return service
}

func interfacesPort(candidate priority.Candidate) string {
	port := portNumber(candidate.Port)
	if port == "" {
		return evidencePort(candidate.Evidence)
	}
	return port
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
