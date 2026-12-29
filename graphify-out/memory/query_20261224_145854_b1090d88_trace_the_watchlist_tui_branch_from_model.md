---
type: "query"
date: "2026-12-24T14:58:54.527125+00:00"
question: "Trace the Watchlist TUI branch from Model"
contributor: "graphify"
outcome: "useful"
source_nodes: ["Model", "LocalItem", "watchlistCVEMatch", ".Init()", ".requestWatchlist()", ".handleSurveyKey()", ".surveyActivate()", ".surveyAdd()", ".sendSurvey()", ".finishSurvey()"]
---

# Q: Trace the Watchlist TUI branch from Model

## Answer

Expanded from original query via vocab: [model, tui, watchlist, localitem, encuesta, survey, cve, detalle, update, init, technologies]. Model has 20 edges into Watchlist TUI: 2 references (LocalItem, watchlistCVEMatch) and 18 methods (.Init, .requestWatchlist, .catalogCommand, .handleSurveyKey, .surveyActivate, .surveyAdd, .surveyConflict, .deleteSurveyItem, .removePendingAdd, .editSurveyText, .requestSurveyDiscard, .skipSurvey, .sendSurvey, .finishSurvey, .closeSurvey, .moveSurvey, .detectedTechnologies, .rebaseSurveyItems). State fields: watchlistItems/watchlistCVEs/watchlistSeq/cursors (model.go L140-146). Load: Init() (model.go L201) -> watchlistAllCmd (watchlist.go L203) -> WatchlistStore.WatchlistAll -> watchlistListMsg handled in Update (update.go L66-77) -> rebaseSurveyItems if survey open -> clampWatchlist -> requestWatchlist(). Matching: requestWatchlist() (watchlist.go L193) increments seq, watchlistProducts() normalizes labels+aliases, watchlistCmd -> catalog.ByProducts -> watchlistMsg (update.go L57-64) -> matchWatchlist (watchlist.go L40) -> clampWatchlist. View: switchView key 4 -> viewTechnologies (update.go L763); renderBody -> renderTechnologiesDetail (view.go L820), watchlistKnown, watchlistCVEsFor, renderWatchlistCVERow (L872), watchlistDetailLines (L883), selectedWatchlistItem/selectedWatchlistCVE (watchlist.go L141/L156). Enter opens CVE popup via selectedWatchlistCVE (update.go L508-515). Survey: maybeOpenSurvey on inventory load (update.go L49), 'e' opens survey from Technologies (update.go L347-350); handleSurveyKey (survey.go L105) drives add/delete/discard/conflict/validation via watchlist.PrepararLocal/PrepararAliases/Normalizar; sendSurvey -> surveySubmitCmd (survey.go L353) calls WatchlistDelete/WatchlistAdd (sqlite watchlist.go) -> surveyResultMsg handled update.go L79-88 -> reload items -> requestWatchlist refresh.

## Outcome

- Signal: useful

## Source Nodes

- Model
- LocalItem
- watchlistCVEMatch
- .Init()
- .requestWatchlist()
- .handleSurveyKey()
- .surveyActivate()
- .surveyAdd()
- .sendSurvey()
- .finishSurvey()
- .renderTechnologiesDetail()
- .renderWatchlistCVERow()
- .watchlistDetailLines()
- .selectedWatchlistCVE()