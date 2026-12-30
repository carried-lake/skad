package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// ScanHub reparte avisos de escaneos aceptados a las conexiones SSE abiertas.
type ScanHub struct {
	mu   sync.Mutex
	subs map[chan string]struct{}
}

func NewScanHub() *ScanHub {
	return &ScanHub{subs: make(map[chan string]struct{})}
}

func (h *ScanHub) Publish(host string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- host:
		default:
		}
	}
}

func (h *ScanHub) Subscribe() (<-chan string, func()) {
	ch := make(chan string, 1)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, ch)
			close(ch)
			h.mu.Unlock()
		})
	}
	return ch, cancel
}

// LiveHandler mantiene el stream SSE del panel.
type LiveHandler struct {
	Hub       *ScanHub
	Heartbeat time.Duration
	Now       func() time.Time
}

func sesionDeContexto(r *http.Request) *panelSession {
	sesion, _ := r.Context().Value(panelSessionKey{}).(*panelSession)
	return sesion
}

func (h *LiveHandler) ahora() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *LiveHandler) Events(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
		return
	}
	sesion, _ := r.Context().Value(panelSessionKey{}).(*panelSession)
	if sesion == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="panel"`)
		http.Error(w, "No autorizado", http.StatusUnauthorized)
		return
	}
	hub := h.Hub
	if hub == nil {
		http.Error(w, "Stream no disponible", http.StatusServiceUnavailable)
		return
	}

	avisos, cancelar := hub.Subscribe()
	defer cancelar()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	if err := rc.Flush(); err != nil {
		return
	}

	heartbeat := h.Heartbeat
	if heartbeat <= 0 {
		heartbeat = 25 * time.Second
	}
	latido := time.NewTicker(heartbeat)
	defer latido.Stop()

	restante := sesion.expires.Sub(h.ahora())
	if restante <= 0 {
		sesion.cerrar()
		return
	}
	expira := time.NewTimer(restante)
	defer expira.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sesion.done:
			return
		case <-expira.C:
			sesion.cerrar()
			return
		case <-latido.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case host, ok := <-avisos:
			if !ok {
				return
			}
			if err := escribirEventoScan(w, host); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}

func escribirEventoScan(w http.ResponseWriter, host string) error {
	datos, err := json.Marshal(map[string]string{"host": host})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: scan\ndata: %s\n\n", datos)
	return err
}
