# TODO: skad

Actualizado: 2026-12-30
Leyenda: `[ ]` pendiente, `[x]` hecho, `[~]` en curso.

Lista accionable: solo lo pendiente. El historial de ítems cerrados con su
evidencia vive en
[`docs/done/2026-12-06-historial.md`](docs/done/2026-12-06-historial.md),
[`openspec/changes/archive/`](openspec/changes/archive/) y el estado por fase en
[`ROADMAP.md`](ROADMAP.md).

Ordenado por prioridad. Un ítem no se marca hecho sin evidencia: test que falla
antes, test que pasa después o comando ejecutado con su salida.

## F5: alertas por email

### [ ] Alertas por email

- **Alcance:** canal email sobre el outbox, dedupe y triage de C8 (no se
  reimplementan webhook ni syslog); preferencias por etiqueta y severidad;
  plantillas; historial de entregas.
- **Prerrequisito:** F2 (cerrada por F7), F3 y C8.
- **Aceptación:** una CVE nueva que matchea genera un email, sin duplicados, y
  el historial muestra qué se envió y cuándo.

## F3: seguimiento de accesibilidad

F3 está cerrado; queda la verificación manual de T11.

### [ ] T11 Verificación manual de accesibilidad

- **Alcance:** recorrido con teclado y lector de pantalla; 375px, 900px y
  1440px sin scroll lateral de página.
- **Prerrequisito:** T11 implementado (breakpoints y criterios de a11y en HTML).
- **Aceptación:** el recorrido no encuentra controles sin foco ni etiquetas
  inaccesibles; los tres anchos no generan scroll horizontal.

## Track B: pendientes

### [ ] B4 Observabilidad

- **Alcance:** request ID y conteos de sync en el log, más retención explícita.
  Las métricas Prometheus (`/metrics`) y la latencia de base en `/health` ya
  están implementadas.
- **Aceptación:** un fallo se puede rastrear desde el log con su request ID.

### [ ] B7 Documentación

- **Alcance:** medir el arranque desde cero y cerrar los huecos que aparezcan.
  La guía de despliegue y backup está en [`docs/despliegue.md`](docs/despliegue.md).
- **Aceptación:** alguien que no conoce el repo lo corre en menos de 10 minutos.

## Combinación práctica para skad

Conjunto de fuentes para cubrir casi todo sin depender de una sola:

| Fuente | Rol | Estado |
| --- | --- | --- |
| `cvelistV5` clonado local | Registro base completo y offline | Pendiente (change aparte; el decodificador CVE 5.x ya existe) |
| CIRCL | API rápida sin límites duros, primera consulta | Implementado |
| KEV + EPSS | Panel de priorización y marcas de explotación | Ya existía; se conserva con su fuente y fecha |
| NVD con key | Enriquecer CPE y CVSS | Implementado |
| EUVD | Respaldo si CVE.org o NVD fallan | Implementado |

Decisiones:

- La cadena se ordena con `CVE_SOURCE_ORDER` (`circl,nvd,euvd` por defecto) y
  registra la fuente de cada campo (`provenance`).
- Sin `NVD_API_KEY` no se consulta NVD: se omite con aviso y se sigue con CIRCL
  o EUVD.
- Nada se presenta como fresco si viene de caché vencida; TUI y servidor
  declaran las fuentes degradadas.
- La TUI resuelve hasta 200 CVEs por corrida, priorizando severidad.

### [ ] cvelistV5 como registro base local

- **Alcance:** clonar/actualizar el repositorio CVE List v5, indexarlo en
  SQLite (`cve_source_cache` o tabla propia) y usarlo como primera fuente de
  disco cuando exista; CIRCL queda para novedades y NVD solo para CPE/CVSS.
- **Prerrequisito:** `add-cve-source-fallback-chain` mergeado (decodificador
  CVE 5.x, cadena y procedencia).
- **Aceptación:** con el clon presente, `inventory --json` resuelve
  descripción y severidad sin red; sin el clon, la cadena actual sigue
  funcionando igual.

El resto de la combinación está implementado en
[`openspec/changes/archive/2026-12-24-add-cve-source-fallback-chain/`](openspec/changes/archive/2026-12-24-add-cve-source-fallback-chain/).

## Notas de planificación

- F7 y el push de escaneos del agente (F8) quedaron cerrados; F5 puede empezar
  sobre el outbox de C8.
- La sincronización de watchlist del agente quedó descartada por
  `define-watchlist-sync-boundary`: la watchlist local (SQLite) y la central
  (PostgreSQL) están aisladas por diseño.
- F4 quedó cerrado con `add-server-deploy` (systemd, Caddy, backup/restore y
  `/metrics`); Dockerfile quedó fuera de alcance.
- D1 se cerró con `harden-defaultpath-fallback`; C10 y C11 están cerrados; la
  release 0.0.1 está publicada (`v0.0.1` y `v0.0.2`).
