---
type: "query"
date: "2026-12-24T14:57:43.833512+00:00"
question: "How does Model reach the CVE detail view?"
contributor: "graphify"
outcome: "useful"
source_nodes: ["Model", "CVE", ".selectedCVE()", ".currentCVEs()", ".cvesFor()", ".render()", ".renderDetail()", ".detailFieldLines()", ".renderCVERow()", ".renderPopup()"]
---

# Q: How does Model reach the CVE detail view?

## Answer

Expanded from original query via vocab: [model, tui, cve, detalle, inventory, panel, popup]. Trace in graph: Model holds cves []catalog.CVE (internal/tui/model.go L89) and popup *catalog.CVE (L152). Selection: selectedCVE() (model.go L432) -> currentCVEs() (L337) -> cvesFor(service) (L324). Rendering: View() (view.go L39) -> render() (L47) -> renderBody() -> renderDetail() (view.go L1025) -> detailFieldLines() (L1080) + renderCVERow() (L1187). Popup: Enter in inventory/technologies sets m.popup = &cve via selectedCVE() (update.go L512-522); render() checks m.popup first and calls renderPopup() (view.go L61, L1487) which composes popupDescription(), popupVisibleLines(), field(), kevLabel(), epssLabel(), alertLabel(). Scroll handled in handleKey() (update.go L316-326) via popupMaxScroll()/popupPage(); closePopup() (update.go L611) clears popup. Priority view uses openPriorityPopup() (update.go L562) reusing the CVE popup.

## Outcome

- Signal: useful

## Source Nodes

- Model
- CVE
- .selectedCVE()
- .currentCVEs()
- .cvesFor()
- .render()
- .renderDetail()
- .detailFieldLines()
- .renderCVERow()
- .renderPopup()
- .popupVisibleLines()
- .handleKey()
- .openPriorityPopup()