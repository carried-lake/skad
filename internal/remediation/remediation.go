// Package remediation arma recomendaciones, pasos y comandos de referencia
// para resolver un hallazgo, sin ejecutar acciones ni consultar la red.
package remediation

import (
	"strings"

	"github.com/fabian/skad/internal/exposure"
	"github.com/fabian/skad/internal/priority"
	"github.com/fabian/skad/internal/runtimeenv"
)

// Env es la familia, el backend y el runtime donde corre skad.
// Runtime vacío significa host; con valor, skad corre en un contenedor.
type Env struct {
	Family  string
	Backend string
	Runtime string
}

// Target indica si el hallazgo pertenece a un servicio contenedor.
type Target struct {
	Container bool
	Name      string
	Image     string
}

// Step es una instrucción breve con un comando opcional de referencia.
type Step struct {
	Text    string
	Command string
}

// Plan es el resumen accionable y los pasos ordenados para un hallazgo.
type Plan struct {
	Summary string
	Context string
	Steps   []Step
}

// For devuelve el plan del hallazgo y false cuando su tipo no tiene guía.
func For(candidate priority.Candidate, env Env, target Target) (Plan, bool) {
	switch candidate.Kind {
	case priority.KindCVE:
		return withContext(cvePlan(candidate, env, target), env, target), true
	case exposure.KindTelnet:
		return withContext(telnetPlan(candidate, env, target), env, target), true
	case exposure.KindSSHUnused:
		return withContext(sshPlan(candidate, env, target), env, target), true
	case exposure.KindAllInterfaces:
		return withContext(allInterfacesPlan(candidate, env, target), env, target), true
	default:
		return Plan{}, false
	}
}

func withContext(plan Plan, env Env, target Target) Plan {
	plan.Context = planContext(env, target)
	return plan
}

// unknownContext es la etiqueta cuando no se detecta la familia.
const unknownContext = "desconocido"

func planContext(env Env, target Target) string {
	base := contextBase(env)
	if target.Container {
		return base + " · " + containerContext(target)
	}
	label := runtimeenv.LabelRuntime(env.Runtime)
	if base == unknownContext && label == "host" {
		return unknownContext
	}
	return base + " · " + label
}

func contextBase(env Env) string {
	family := strings.TrimSpace(env.Family)
	backend := strings.TrimSpace(env.Backend)
	if family == "" || strings.EqualFold(family, "unknown") {
		return unknownContext
	}
	if backend == "" {
		return family
	}
	return family + "/" + backend
}

func containerContext(target Target) string {
	label := runtimeenv.ContainerLabel(runtimeenv.RuntimePodman)
	if name := strings.TrimSpace(target.Name); name != "" {
		return label + ` "` + name + `"`
	}
	return label
}

// inContainer informa si skad corre dentro de un contenedor.
func inContainer(env Env) bool {
	return strings.TrimSpace(env.Runtime) != ""
}

func isWindows(env Env) bool {
	return strings.EqualFold(env.Family, "windows") || strings.EqualFold(env.Backend, "registry")
}
