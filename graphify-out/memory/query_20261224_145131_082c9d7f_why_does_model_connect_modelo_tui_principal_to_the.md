---
type: "query"
date: "2026-12-24T14:51:31.757391+00:00"
question: "Why does Model connect Modelo TUI principal to the rest of the TUI communities?"
contributor: "graphify"
outcome: "useful"
source_nodes: ["Model", "CVE", "Candidate", "LocalItem", ".Update()", ".handleKey()", ".render()", "contextState", "Environment"]
---

# Q: Why does Model connect Modelo TUI principal to the rest of the TUI communities?

## Answer

Expanded from original query via vocab: [model, tui, candidate, cve, noticias, voz, watchlist, encuesta, mascota, ping, remediacion, triage, detalle]. Model (internal/tui/model.go L84) is the central TUI state struct. Of 242 edges, 52 are intra-community and 190 cross into 21 communities: Interacción TUI (65, via .Update/.handleKey/.visibleServices/.selectedCVE), Detalle CVE en TUI (30, via CVE/.findingsFor/.renderHeader), Watchlist TUI (20), Encuesta de onboarding (19), Contexto y tests TUI (10), footerItems (9), Contexto externo TUI (8), Inventario y utilidades Go (6), Mascota Ping (4), Planes de remediación (3, via Candidate/.remediationTarget), Service/Revisión de inventario/Detección de entorno runtime (3/3/2), and single edges to runTUI, Voz de noticias, TriageEntry, Diff, Level, Source, time.Time, context.Context. Struct fields at model.go L84-L165 hold all subsystems (services, cves, findings, candidates, diff, triage, watchlist, survey, contexts, resources), so Model acts as the union point of the TUI.

## Outcome

- Signal: useful

## Source Nodes

- Model
- CVE
- Candidate
- LocalItem
- .Update()
- .handleKey()
- .render()
- contextState
- Environment