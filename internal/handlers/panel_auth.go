package handlers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	panelCookieName   = "panel_session"
	panelCSRFField    = "csrf_token"
	panelSessionTTL   = 12 * time.Hour
	panelLoginLimit   = 5
	panelRequestLimit = 120
	panelRateWindow   = time.Minute
	maxPanelBody      = 1 << 20
)

type panelSession struct {
	csrf    string
	expires time.Time
	done    chan struct{}
	once    sync.Once
}

func (s *panelSession) cerrar() {
	s.once.Do(func() { close(s.done) })
}

type panelSessionKey struct{}

type windowEntry struct {
	start time.Time
	count int
}

type rateWindow struct {
	limit  int
	window time.Duration

	mu   sync.Mutex
	hits map[string]windowEntry
}

func newRateWindow(limit int, window time.Duration) *rateWindow {
	return &rateWindow{limit: limit, window: window, hits: make(map[string]windowEntry)}
}

func (l *rateWindow) allow(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.hits[ip]
	if !ok || now.Sub(entry.start) >= l.window {
		entry = windowEntry{start: now}
	}
	if entry.count >= l.limit {
		retry := l.window - now.Sub(entry.start)
		if retry < 0 {
			retry = 0
		}
		l.hits[ip] = entry
		return false, retry
	}
	entry.count++
	l.hits[ip] = entry
	l.purgarVencidos(now)
	return true, 0
}

func (l *rateWindow) reset(ip string) {
	l.mu.Lock()
	delete(l.hits, ip)
	l.mu.Unlock()
}

func (l *rateWindow) purgarVencidos(now time.Time) {
	if len(l.hits) <= 4096 {
		return
	}
	for ip, entry := range l.hits {
		if now.Sub(entry.start) >= l.window {
			delete(l.hits, ip)
		}
	}
}

// PanelAuth protege el panel con una sesión en memoria y CSRF por formulario.
// Reutiliza API_KEY como credencial única; no hay cuentas ni roles.
type PanelAuth struct {
	apiKey string
	secure bool
	ttl    time.Duration
	now    func() time.Time

	mu       sync.Mutex
	sessions map[string]*panelSession

	loginLimit *rateWindow
	panelLimit *rateWindow
	login      *template.Template
}

func NewPanelAuth(apiKey string, secure bool) *PanelAuth {
	return &PanelAuth{
		apiKey:     apiKey,
		secure:     secure,
		ttl:        panelSessionTTL,
		now:        time.Now,
		sessions:   make(map[string]*panelSession),
		loginLimit: newRateWindow(panelLoginLimit, panelRateWindow),
		panelLimit: newRateWindow(panelRequestLimit, panelRateWindow),
		login: template.Must(template.New("login").ParseFS(
			panelTemplatesFS, "templates/layout.html", "templates/mascota.html", "templates/login.html")),
	}
}

type panelLoginView struct {
	Title       string
	Error       string
	ErrorDetail string
	Aviso       string
	CSRF        string
	EsLogin     bool
	ReturnTo    string
	Ping        MascotaView
}

// Login sirve el formulario y valida la API key. No hay estado autenticado que
// proteger en el POST, así que el formulario público no exige CSRF.
func (a *PanelAuth) Login(w http.ResponseWriter, r *http.Request) {
	a.setHeaders(w)
	ip := remoteIP(r)
	if ok, retry := a.panelLimit.allow(ip, a.now()); !ok {
		w.Header().Set("Retry-After", segundosRetry(retry))
		http.Error(w, "Demasiadas solicitudes", http.StatusTooManyRequests)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.loginGet(w, r)
	case http.MethodPost:
		a.loginPost(w, r)
	default:
		http.Error(w, "Método no permitido", http.StatusMethodNotAllowed)
	}
}

func (a *PanelAuth) loginGet(w http.ResponseWriter, r *http.Request) {
	if sesion, _ := a.sesion(r); sesion != nil {
		http.Redirect(w, r, rutaRetorno(r.URL.Query().Get("return_to")), http.StatusSeeOther)
		return
	}
	a.renderLogin(w, http.StatusOK, "", rutaRetorno(r.URL.Query().Get("return_to")))
}

func (a *PanelAuth) loginPost(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if ok, retry := a.loginLimit.allow(ip, a.now()); !ok {
		w.Header().Set("Retry-After", segundosRetry(retry))
		http.Error(w, "Demasiados intentos de login", http.StatusTooManyRequests)
		return
	}

	if err := parseFormLimitado(w, r); err != nil {
		return
	}
	returnTo := rutaRetorno(r.PostForm.Get("return_to"))
	clave := r.PostForm.Get("clave")
	if !claveValida(a.apiKey, clave) {
		a.renderLogin(w, http.StatusUnauthorized, "Credencial inválida", returnTo)
		return
	}

	token, _, err := a.crearSesion()
	if err != nil {
		slog.Error("panel: no se pudo crear la sesión", "error", err)
		http.Error(w, "No se pudo iniciar la sesión", http.StatusInternalServerError)
		return
	}
	a.loginLimit.reset(ip)
	a.setSessionCookie(w, token)
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

// Logout invalida la sesión y borra la cookie. Se registra detrás de Protect,
// que ya validó el CSRF.
func (a *PanelAuth) Logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(panelCookieName); err == nil {
		a.mu.Lock()
		if sesion := a.sessions[cookie.Value]; sesion != nil {
			sesion.cerrar()
		}
		delete(a.sessions, cookie.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     panelCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Protect exige sesión y, en métodos que mutan estado, el CSRF de la sesión.
// Sin sesión redirige al login sin ejecutar el handler.
func (a *PanelAuth) Protect(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.setHeaders(w)
		ip := remoteIP(r)
		if ok, retry := a.panelLimit.allow(ip, a.now()); !ok {
			w.Header().Set("Retry-After", segundosRetry(retry))
			http.Error(w, "Demasiadas solicitudes", http.StatusTooManyRequests)
			return
		}

		sesion, _ := a.sesion(r)
		if sesion == nil {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				destino := "/login?return_to=" + url.QueryEscape(r.URL.RequestURI())
				http.Redirect(w, r, destino, http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		if !metodoSeguro(r.Method) && !a.csrfValido(w, r, sesion) {
			return
		}

		ctx := context.WithValue(r.Context(), panelSessionKey{}, sesion)
		next(w, r.WithContext(ctx))
	}
}

// ProtectStream exige sesión para SSE y responde 401 en vez de redirigir.
func (a *PanelAuth) ProtectStream(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.setHeaders(w)
		ip := remoteIP(r)
		if ok, retry := a.panelLimit.allow(ip, a.now()); !ok {
			w.Header().Set("Retry-After", segundosRetry(retry))
			http.Error(w, "Demasiadas solicitudes", http.StatusTooManyRequests)
			return
		}
		sesion, _ := a.sesion(r)
		if sesion == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="panel"`)
			http.Error(w, "No autorizado", http.StatusUnauthorized)
			return
		}
		ctx := context.WithValue(r.Context(), panelSessionKey{}, sesion)
		next(w, r.WithContext(ctx))
	}
}

// Headers aplica los headers de seguridad a respuestas públicas del panel.
func (a *PanelAuth) Headers(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.setHeaders(w)
		next(w, r)
	}
}

func (a *PanelAuth) setHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Permissions-Policy", "interest-cohort=()")
}

func (a *PanelAuth) csrfValido(w http.ResponseWriter, r *http.Request, sesion *panelSession) bool {
	if err := parseFormLimitado(w, r); err != nil {
		return false
	}
	token := r.PostForm.Get(panelCSRFField)
	if !iguales(token, sesion.csrf) {
		http.Error(w, "CSRF inválido", http.StatusForbidden)
		return false
	}
	return true
}

func (a *PanelAuth) sesion(r *http.Request) (*panelSession, string) {
	cookie, err := r.Cookie(panelCookieName)
	if err != nil || cookie.Value == "" {
		return nil, ""
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	sesion := a.sessions[cookie.Value]
	if sesion == nil {
		return nil, ""
	}
	if !now.Before(sesion.expires) {
		sesion.cerrar()
		delete(a.sessions, cookie.Value)
		return nil, ""
	}
	return sesion, cookie.Value
}

func (a *PanelAuth) crearSesion() (string, *panelSession, error) {
	token, err := tokenAleatorio()
	if err != nil {
		return "", nil, err
	}
	csrf, err := tokenAleatorio()
	if err != nil {
		return "", nil, err
	}
	now := a.now()
	sesion := &panelSession{csrf: csrf, expires: now.Add(a.ttl), done: make(chan struct{})}

	a.mu.Lock()
	defer a.mu.Unlock()
	for clave, existente := range a.sessions {
		if !now.Before(existente.expires) {
			existente.cerrar()
			delete(a.sessions, clave)
		}
	}
	a.sessions[token] = sesion
	return token, sesion, nil
}

func (a *PanelAuth) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     panelCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   a.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(a.ttl / time.Second),
		Expires:  a.now().Add(a.ttl),
	})
}

func (a *PanelAuth) renderLogin(w http.ResponseWriter, status int, mensaje, returnTo string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	vista := panelLoginView{
		Title: "Entrar al panel", Error: mensaje, EsLogin: true,
		ReturnTo: returnTo, Ping: mascotaLogin(),
	}
	if err := a.login.ExecuteTemplate(w, "layout", vista); err != nil {
		slog.Error("panel: render de login", "error", err)
	}
}

func parseFormLimitado(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxPanelBody)
	if err := r.ParseForm(); err != nil {
		var grande *http.MaxBytesError
		if errors.As(err, &grande) {
			http.Error(w, "Formulario demasiado grande", http.StatusRequestEntityTooLarge)
			return err
		}
		http.Error(w, "Formulario inválido", http.StatusBadRequest)
		return err
	}
	return nil
}

func csrfDe(r *http.Request) string {
	sesion, _ := r.Context().Value(panelSessionKey{}).(*panelSession)
	if sesion == nil {
		return ""
	}
	return sesion.csrf
}

func claveValida(apiKey, clave string) bool {
	if apiKey == "" {
		return false
	}
	return iguales(apiKey, clave)
}

func iguales(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func tokenAleatorio() (string, error) {
	buffer := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		if r.RemoteAddr == "" {
			return "desconocida"
		}
		return r.RemoteAddr
	}
	return host
}

func segundosRetry(d time.Duration) string {
	segundos := int(d / time.Second)
	if d%time.Second != 0 {
		segundos++
	}
	if segundos < 1 {
		segundos = 1
	}
	return strconv.Itoa(segundos)
}

func metodoSeguro(metodo string) bool {
	switch metodo {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}
