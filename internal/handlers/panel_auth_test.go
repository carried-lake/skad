package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fabian/skad/internal/watchlist"
)

const clavePanelTest = "clave-panel-de-prueba"

func nuevaAuthTest() *PanelAuth {
	a := NewPanelAuth(clavePanelTest, false)
	a.now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
	return a
}

func loginPanelTest(t *testing.T, a *PanelAuth) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	req := formRequest(http.MethodPost, "/login", url.Values{
		"clave":     {clavePanelTest},
		"return_to": {"/?severidad=HIGH"},
	})
	a.Login(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login status = %d: %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %d, esperado 1", len(cookies))
	}
	return cookies[0]
}

func TestPanelLoginCreaSesionYRedirige(t *testing.T) {
	a := nuevaAuthTest()
	cookie := loginPanelTest(t, a)

	if cookie.Name != "panel_session" || cookie.Value == "" {
		t.Fatalf("cookie inesperada: %+v", cookie)
	}
	if !cookie.HttpOnly {
		t.Fatalf("cookie debe ser HttpOnly: %+v", cookie)
	}
	if cookie.Secure {
		t.Fatalf("cookie Secure = true con PANEL_COOKIE_SECURE=false: %+v", cookie)
	}
	if cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("cookie SameSite/Path inesperados: %+v", cookie)
	}

	llamado := false
	protected := a.Protect(func(w http.ResponseWriter, r *http.Request) {
		llamado = true
		if csrfDe(r) == "" {
			t.Fatal("el CSRF de la sesión no llegó al contexto")
		}
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	protected(rec, req)
	if rec.Code != http.StatusOK || !llamado {
		t.Fatalf("status = %d, llamado = %v", rec.Code, llamado)
	}
}

func TestPanelLoginRedirigeReturnToRelativo(t *testing.T) {
	a := nuevaAuthTest()
	rec := httptest.NewRecorder()
	a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{
		"clave":     {clavePanelTest},
		"return_to": {"/?severidad=HIGH"},
	}))
	if loc := rec.Header().Get("Location"); loc != "/?severidad=HIGH" {
		t.Fatalf("Location = %q", loc)
	}
}

func TestPanelLoginRechazaClaveIncorrecta(t *testing.T) {
	a := nuevaAuthTest()
	rec := httptest.NewRecorder()
	a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{
		"clave": {"otra-clave"},
	}))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("no se debe emitir cookie con clave incorrecta")
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		"Credencial inválida", `id="error-clave"`, `role="alert"`,
		`aria-invalid="true"`, `aria-describedby="error-clave"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el login fallido: %s", texto, cuerpo)
		}
	}
	if strings.Contains(cuerpo, "Recargar") {
		t.Fatalf("el login no debe ofrecer Recargar: %s", cuerpo)
	}
	if strings.Contains(cuerpo, clavePanelTest) {
		t.Fatal("el HTML no debe repetir la clave esperada")
	}
}

func TestPanelLoginReturnToNoPermiteOtroOrigen(t *testing.T) {
	a := nuevaAuthTest()
	rec := httptest.NewRecorder()
	a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{
		"clave":     {clavePanelTest},
		"return_to": {"https://evil.test/robo"},
	}))
	if loc := rec.Header().Get("Location"); loc != "/" {
		t.Fatalf("Location = %q, esperado /", loc)
	}
}

func TestPanelSesionVencida(t *testing.T) {
	a := nuevaAuthTest()
	ahora := a.now()
	cookie := loginPanelTest(t, a)

	ahora = ahora.Add(13 * time.Hour)
	a.now = func() time.Time { return ahora }

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("no debe llamar al handler con sesión vencida")
	})(rec, req)

	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		t.Fatalf("status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPanelLogout(t *testing.T) {
	a := nuevaAuthTest()
	cookie := loginPanelTest(t, a)

	var csrf string
	a.Protect(func(w http.ResponseWriter, r *http.Request) {
		csrf = csrfDe(r)
		w.WriteHeader(http.StatusOK)
	})(httptest.NewRecorder(), func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie)
		return req
	}())

	rec := httptest.NewRecorder()
	req := formRequest(http.MethodPost, "/logout", url.Values{"csrf_token": {csrf}})
	req.AddCookie(cookie)
	a.Protect(a.Logout)(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("logout status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}

	var borrada *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "panel_session" {
			borrada = c
		}
	}
	if borrada == nil || borrada.MaxAge >= 0 {
		t.Fatalf("la cookie no se borró: %+v", borrada)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("la cookie no debe servir tras el logout")
	})(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status tras logout = %d", rec.Code)
	}
}

func TestPanelProtegeRutasSinSesion(t *testing.T) {
	a := nuevaAuthTest()

	rec := httptest.NewRecorder()
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("no debe llamar al handler sin sesión")
	})(rec, httptest.NewRequest(http.MethodGet, "/cves/CVE-2026-1", nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET status = %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/login?return_to=") || !strings.Contains(loc, "CVE-2026-1") {
		t.Fatalf("Location = %q", loc)
	}

	rec = httptest.NewRecorder()
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("no debe llamar al handler sin sesión")
	})(rec, formRequest(http.MethodPost, "/watchlist", url.Values{"label": {"php"}}))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("POST status = %d, Location = %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestPanelProtegeCSRF(t *testing.T) {
	a := nuevaAuthTest()
	cookie := loginPanelTest(t, a)

	rec := httptest.NewRecorder()
	req := formRequest(http.MethodPost, "/watchlist", url.Values{"label": {"php"}})
	req.AddCookie(cookie)
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("no debe ejecutar el POST sin CSRF")
	})(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}

	otra := nuevaAuthTest()
	otraCookie := loginPanelTest(t, otra)
	var csrfAjeno string
	otra.Protect(func(w http.ResponseWriter, r *http.Request) {
		csrfAjeno = csrfDe(r)
	})(httptest.NewRecorder(), func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(otraCookie)
		return req
	}())

	rec = httptest.NewRecorder()
	req = formRequest(http.MethodPost, "/watchlist", url.Values{
		"label": {"php"}, "csrf_token": {csrfAjeno},
	})
	req.AddCookie(cookie)
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("no debe aceptar el CSRF de otra sesión")
	})(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status con CSRF ajeno = %d", rec.Code)
	}
}

func TestPanelCookieSecure(t *testing.T) {
	a := NewPanelAuth(clavePanelTest, true)
	a.now = func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) }
	cookie := loginPanelTest(t, a)
	if !cookie.Secure {
		t.Fatalf("cookie Secure = false con PANEL_COOKIE_SECURE=true: %+v", cookie)
	}
}

func TestPanelLoginRateLimit(t *testing.T) {
	a := nuevaAuthTest()
	for i := 0; i < 5; i++ {
		rec := httptest.NewRecorder()
		a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{"clave": {"mala"}}))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("intento %d status = %d", i+1, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{"clave": {clavePanelTest}}))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("sexto intento status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("falta Retry-After")
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("el rate limit no debe emitir sesión")
	}
}

func TestPanelLoginRateLimitSeReiniciaConExito(t *testing.T) {
	a := nuevaAuthTest()
	for i := 0; i < 4; i++ {
		rec := httptest.NewRecorder()
		a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{"clave": {"mala"}}))
	}
	rec := httptest.NewRecorder()
	a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{"clave": {clavePanelTest}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("quinto intento status = %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	a.Login(rec, formRequest(http.MethodPost, "/login", url.Values{"clave": {clavePanelTest}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login posterior status = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPanelRateLimitGeneral(t *testing.T) {
	a := nuevaAuthTest()
	a.panelLimit.limit = 2

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		a.Protect(func(w http.ResponseWriter, r *http.Request) {})(rec,
			httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("request %d status = %d", i+1, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	a.Protect(func(http.ResponseWriter, *http.Request) {
		t.Fatal("no debe llegar al handler tras el límite")
	})(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("falta Retry-After")
	}
}

func TestPanelHeadersDeSeguridad(t *testing.T) {
	a := nuevaAuthTest()
	for _, metodo := range []string{http.MethodGet, http.MethodHead} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(metodo, "/login", nil)
		a.Login(rec, req)
		cabeceras := map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
			"Cache-Control":          "no-store",
			"Permissions-Policy":     "interest-cohort=()",
		}
		for nombre, esperado := range cabeceras {
			if got := rec.Header().Get(nombre); got != esperado {
				t.Fatalf("%s %s = %q, esperado %q", metodo, nombre, got, esperado)
			}
		}
		csp := rec.Header().Get("Content-Security-Policy")
		for _, parte := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self'", "style-src 'self'", "img-src 'self'", "form-action 'self'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, parte) {
				t.Fatalf("%s CSP = %q, falta %q", metodo, csp, parte)
			}
		}
	}
}

func TestPanelLoginAccesible(t *testing.T) {
	a := nuevaAuthTest()
	rec := httptest.NewRecorder()
	a.Login(rec, httptest.NewRequest(http.MethodGet, "/login?return_to=%2F%3Fseveridad%3DHIGH", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	for _, texto := range []string{
		`method="post"`, `action="/login"`, `for="clave"`, `id="clave"`,
		`type="password"`, `autocomplete="current-password"`,
		`name="return_to"`, `value="/?severidad=HIGH"`,
		`class="mascota mascota--idle login-mascot"`, `role="img"`, `aria-label="Ping"`,
		`class="brand-mark"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el login", texto)
		}
	}
}

func TestPanelHomeIncluyeCSRF(t *testing.T) {
	a := nuevaAuthTest()
	store := &fakePanelStore{matches: watchlist.MatchResult{}}
	panel := nuevoPanelTest(store, &fakePanelSyncer{})
	cookie := loginPanelTest(t, a)

	var csrf string
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	a.Protect(func(w http.ResponseWriter, r *http.Request) {
		csrf = csrfDe(r)
		panel.Home(w, r)
	})(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	cuerpo := rec.Body.String()
	if csrf == "" {
		t.Fatal("CSRF vacío en la sesión")
	}
	for _, texto := range []string{
		`name="csrf_token" value="` + csrf + `"`,
		`action="/logout"`,
		`action="/watchlist"`,
		`action="/panel/sync"`,
	} {
		if !strings.Contains(cuerpo, texto) {
			t.Fatalf("falta %q en el HTML", texto)
		}
	}
}
