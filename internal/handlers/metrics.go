package handlers

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type metricRequestKey struct {
	method string
	route  string
	status int
}

type metricDuration struct {
	sum   float64
	count uint64
}

// Metrics es un registro en memoria de métricas básicas del servidor.
type Metrics struct {
	mu         sync.Mutex
	requests   map[metricRequestKey]uint64
	durations  map[string]metricDuration
	ingested   map[string]uint64
	healthPing float64
	healthUp   float64
}

func NewMetrics() *Metrics {
	return &Metrics{
		requests:  make(map[metricRequestKey]uint64),
		durations: make(map[string]metricDuration),
		ingested:  map[string]uint64{"accepted": 0, "rejected": 0},
	}
}

func (m *Metrics) ObserveRequest(method, route string, status int, d time.Duration) {
	if m == nil {
		return
	}
	if route == "" {
		route = "other"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[metricRequestKey{method: method, route: route, status: status}]++
	dur := m.durations[route]
	dur.sum += d.Seconds()
	dur.count++
	m.durations[route] = dur
}

func (m *Metrics) ObserveIngest(accepted bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if accepted {
		m.ingested["accepted"]++
	} else {
		m.ingested["rejected"]++
	}
}

func (m *Metrics) ObserveHealth(d time.Duration, ok bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.healthPing = d.Seconds()
	if ok {
		m.healthUp = 1
	} else {
		m.healthUp = 0
	}
}

func (m *Metrics) WriteTo(w io.Writer) (int64, error) {
	m.mu.Lock()
	requests := make(map[metricRequestKey]uint64, len(m.requests))
	for k, v := range m.requests {
		requests[k] = v
	}
	durations := make(map[string]metricDuration, len(m.durations))
	for k, v := range m.durations {
		durations[k] = v
	}
	ingested := make(map[string]uint64, len(m.ingested))
	for k, v := range m.ingested {
		ingested[k] = v
	}
	healthPing := m.healthPing
	healthUp := m.healthUp
	m.mu.Unlock()

	var b strings.Builder
	b.WriteString("# HELP skad_http_requests_total Peticiones HTTP atendidas.\n")
	b.WriteString("# TYPE skad_http_requests_total counter\n")

	claves := make([]metricRequestKey, 0, len(requests))
	for k := range requests {
		claves = append(claves, k)
	}
	sort.Slice(claves, func(i, j int) bool {
		if claves[i].route != claves[j].route {
			return claves[i].route < claves[j].route
		}
		if claves[i].method != claves[j].method {
			return claves[i].method < claves[j].method
		}
		return claves[i].status < claves[j].status
	})
	for _, k := range claves {
		fmt.Fprintf(&b, "skad_http_requests_total{method=\"%s\",route=\"%s\",status=\"%s\"} %d\n",
			escaparEtiqueta(k.method), escaparEtiqueta(k.route),
			escaparEtiqueta(strconv.Itoa(k.status)), requests[k])
	}

	b.WriteString("# HELP skad_http_request_duration_seconds_sum Suma de duración HTTP por ruta.\n")
	b.WriteString("# TYPE skad_http_request_duration_seconds_sum counter\n")
	rutas := make([]string, 0, len(durations))
	for ruta := range durations {
		rutas = append(rutas, ruta)
	}
	sort.Strings(rutas)
	for _, ruta := range rutas {
		fmt.Fprintf(&b, "skad_http_request_duration_seconds_sum{route=\"%s\"} %s\n",
			escaparEtiqueta(ruta), formatoFloat(durations[ruta].sum))
	}
	b.WriteString("# HELP skad_http_request_duration_seconds_count Cantidad de peticiones HTTP por ruta.\n")
	b.WriteString("# TYPE skad_http_request_duration_seconds_count counter\n")
	for _, ruta := range rutas {
		fmt.Fprintf(&b, "skad_http_request_duration_seconds_count{route=\"%s\"} %d\n",
			escaparEtiqueta(ruta), durations[ruta].count)
	}

	b.WriteString("# HELP skad_scans_ingested_total Ingestiones de escaneo autenticadas por resultado.\n")
	b.WriteString("# TYPE skad_scans_ingested_total counter\n")
	for _, resultado := range []string{"accepted", "rejected"} {
		fmt.Fprintf(&b, "skad_scans_ingested_total{result=\"%s\"} %d\n",
			resultado, ingested[resultado])
	}

	b.WriteString("# HELP skad_health_db_ping_seconds Duración del último ping de base en /health.\n")
	b.WriteString("# TYPE skad_health_db_ping_seconds gauge\n")
	fmt.Fprintf(&b, "skad_health_db_ping_seconds %s\n", formatoFloat(healthPing))
	b.WriteString("# HELP skad_health_db_up Estado del último ping de base en /health.\n")
	b.WriteString("# TYPE skad_health_db_up gauge\n")
	fmt.Fprintf(&b, "skad_health_db_up %s\n", formatoFloat(healthUp))

	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

func escaparEtiqueta(valor string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return replacer.Replace(valor)
}

func formatoFloat(valor float64) string {
	return strconv.FormatFloat(valor, 'g', -1, 64)
}

// MetricsHandler sirve la exposición Prometheus autenticada con API_KEY.
type MetricsHandler struct {
	metrics *Metrics
	apiKey  string
}

func NewMetricsHandler(metrics *Metrics, apiKey string) *MetricsHandler {
	if metrics == nil {
		metrics = NewMetrics()
	}
	return &MetricsHandler{metrics: metrics, apiKey: apiKey}
}

func (h *MetricsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}
	if h.apiKey == "" {
		http.Error(w, "Servicio no disponible: API_KEY no configurada", http.StatusServiceUnavailable)
		return
	}
	if !validAPIKey(h.apiKey, r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, "No autorizado", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := h.metrics.WriteTo(w); err != nil {
		return
	}
}
