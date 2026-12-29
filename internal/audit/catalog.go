package audit

// Marco y edición del catálogo curado embebido.
const (
	MarcoISO27001   = "ISO/IEC 27001:2022"
	EdicionISO27001 = "2022"
)

// Control es una entrada del catálogo curado de controles.
type Control struct {
	Marco        string
	Edicion      string
	ID           string
	Pregunta     string
	QueSeRevisa  string
	CuandoCumple string
	QuedaFuera   string
	Cobertura    Cobertura
}

const controlNoCubierto = "Sin chequeo técnico de skad en este corte."
const cumpleNoEvaluado = "No evaluado por skad; requiere evidencia organizacional o de un change posterior."
const fueraNoCubierto = "Fuera de alcance técnico de skad en este corte."

var catalogo = []Control{
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "4.3",
		Pregunta:    "¿El uso de IA está dentro del alcance del SGSI?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Alcance declarado del SGSI; skad solo muestra uso de IA en hosts.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "A.5.10",
		Pregunta:    "¿Qué política dice qué IA se puede usar y con qué datos?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Política y datos permitidos; falta descubrimiento de IA para contrastar.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "A.5.9",
		Pregunta:    "¿Quién responde por cada agente o modelo?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Asignación de responsables y enlace con inventario de IA.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "6.1.2",
		Pregunta:    "¿Qué riesgos de IA evaluaron, con qué criterio y cuándo?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Evaluación de riesgos y su fecha; los hallazgos solo son insumo.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "6.1.3",
		Pregunta:    "¿Cómo se trata cada riesgo y qué dice la SoA?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "SoA y tratamiento de riesgos, que se mantienen fuera de skad.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "9.1",
		Pregunta:    "¿Cómo miden que los controles funcionan?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Métricas organizacionales; skad solo conserva evaluaciones por escaneo.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "9.2",
		Pregunta:    "¿Qué encontró la última auditoría interna y qué decidió la dirección?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Auditoría interna y revisión por la dirección.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "10.2",
		Pregunta:    "¿Qué no conformidades hubo y cómo verificaron el cierre?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Acción correctiva, verificación y cierre humano.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "5.9",
		Pregunta:    "¿El inventario está completo? ¿Cómo detectan IA no autorizada?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Inventario de IA y detección de IA no autorizada.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "5.19",
		Pregunta:    "¿Qué proveedores reciben datos, bajo qué condiciones, y los usan para entrenar?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Contratos, condiciones y uso de datos para entrenamiento.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "5.34",
		Pregunta:    "¿Hay datos personales en prompts, contextos o logs?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Contenido de prompts y logs; inspeccionarlo sería DLP.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "5.15",
		Pregunta:    "¿A qué puede acceder cada agente y quién lo aprobó?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Configs de agentes/MCP, permisos efectivos y aprobación.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "5.17",
		Pregunta:    "¿Dónde están las claves y cuándo se rotaron?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Ubicación de claves de IA, permisos y rotación.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "8.2",
		Pregunta:    "¿Qué puede ejecutar un agente sin aprobación humana?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Capacidades de ejecución de agentes y aprobaciones en runtime.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "A.8.8",
		Pregunta:     "¿En cuánto tiempo corrigen una vulnerabilidad crítica? Muestre un caso.",
		QueSeRevisa:  "CVEs detectadas por versión exacta contra las fuentes del host.",
		CuandoCumple: "La versión instalada no está afectada o es igual o posterior a la corregida.",
		QuedaFuera:   "Cierre humano, tiempo de corrección entre escaneos y activos fuera del host.",
		Cobertura:    CoberturaParcial,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "8.9",
		Pregunta:    "¿Quién autoriza cambiar un modelo, un servidor MCP o su configuración?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Detección de cambios de configuración y autorización de cambios.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "8.15",
		Pregunta:    "¿Se puede reconstruir qué hizo un agente tal día?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Logs de acciones de agentes; skad solo conserva estado del host.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "5.24",
		Pregunta:    "¿Qué pasa si un agente filtra datos o sigue una instrucción maliciosa?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Plan de incidentes, respuesta y lecciones aprendidas.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "6.3",
		Pregunta:    "¿La gente sabe qué no debe pegar en una IA?",
		QueSeRevisa: controlNoCubierto, CuandoCumple: cumpleNoEvaluado,
		QuedaFuera: "Concienciación y capacitación de las personas.", Cobertura: CoberturaNinguna,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "A.8.5",
		Pregunta:     "Autenticación segura: accesos SSH sin uso",
		QueSeRevisa:  "Llaves en authorized_keys y último acceso registrado de cada usuario.",
		CuandoCumple: "Ningún usuario con llaves supera el umbral de inactividad y la fuente de accesos se pudo leer.",
		QuedaFuera:   "Rotación de claves, necesidad de la cuenta y fuerza de las llaves.",
		Cobertura:    CoberturaParcial,
	},
	{
		Marco: MarcoISO27001, Edicion: EdicionISO27001, ID: "A.8.20",
		Pregunta:     "Seguridad de redes: exposición de servicios",
		QueSeRevisa:  "Sockets TCP en escucha y ámbito de exposición (Telnet y todas las interfaces).",
		CuandoCumple: "No hay Telnet ni servicios escuchando en todas las interfaces en el chequeo.",
		QuedaFuera:   "Firewall, NAT e IP pública; no prueba acceso externo real.",
		Cobertura:    CoberturaParcial,
	},
}

// Catalogo devuelve una copia del catálogo curado embebido.
func Catalogo() []Control {
	return append([]Control(nil), catalogo...)
}

// ControlPorID busca un control por su identificador.
func ControlPorID(id string) (Control, bool) {
	for _, control := range catalogo {
		if control.ID == id {
			return control, true
		}
	}
	return Control{}, false
}
