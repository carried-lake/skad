// Package remediation arma recomendaciones, pasos y comandos de referencia
// para resolver un hallazgo, sin ejecutar acciones ni consultar la red.
package remediation

import (
	"github.com/fabian/api-noticias-y-cves/internal/exposure"
	"github.com/fabian/api-noticias-y-cves/internal/priority"
)

// Env es la familia y el backend de paquetes del host. Vacío significa que no
// se detectó: el plan cae a pasos genéricos.
type Env struct {
	Family  string
	Backend string
}

// Step es una instrucción breve con un comando opcional de referencia.
type Step struct {
	Text    string
	Command string
}

// Plan es el resumen accionable y los pasos ordenados para un hallazgo.
type Plan struct {
	Summary string
	Steps   []Step
}

// For devuelve el plan del hallazgo y false cuando su tipo no tiene guía.
func For(candidate priority.Candidate, env Env) (Plan, bool) {
	switch candidate.Kind {
	case priority.KindCVE:
		return cvePlan(candidate, env), true
	case exposure.KindTelnet:
		return telnetPlan(candidate), true
	case exposure.KindSSHUnused:
		return sshPlan(candidate), true
	case exposure.KindAllInterfaces:
		return allInterfacesPlan(candidate), true
	default:
		return Plan{}, false
	}
}
