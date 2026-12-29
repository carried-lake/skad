package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fabian/skad/internal/cvesync"
	"github.com/fabian/skad/internal/hackernews"
	"github.com/fabian/skad/internal/nvd"
)

type fakeNewsSourceLento struct {
	llamadas atomic.Int32
	once     sync.Once
	iniciado chan struct{}
	liberar  chan struct{}
}

func (f *fakeNewsSourceLento) GetIDs(ctx context.Context, categoria string) ([]int, error) {
	f.llamadas.Add(1)
	f.once.Do(func() { close(f.iniciado) })
	<-f.liberar
	return nil, nil
}

func (f *fakeNewsSourceLento) GetItem(ctx context.Context, id int) (*hackernews.Item, error) {
	return nil, nil
}

type fakeCVESourceLento struct {
	llamadas atomic.Int32
	once     sync.Once
	iniciado chan struct{}
	liberar  chan struct{}
}

func (f *fakeCVESourceLento) GetRecent(ctx context.Context, since time.Time, maxResults int) ([]nvd.CVE, error) {
	f.llamadas.Add(1)
	f.once.Do(func() { close(f.iniciado) })
	<-f.liberar
	return nil, nil
}

func (f *fakeCVESourceLento) GetByID(context.Context, string) (*nvd.CVE, error) {
	return nil, nil
}

func TestSyncHandlerRechazaSyncSimultaneo(t *testing.T) {
	fuente := &fakeNewsSourceLento{
		iniciado: make(chan struct{}),
		liberar:  make(chan struct{}),
	}
	h := &SyncHandler{Client: fuente, Workers: 1}

	primera := httptest.NewRecorder()
	primeraReq := httptest.NewRequest(http.MethodPost, "/api/noticias/sync", nil)
	primeraDone := make(chan struct{})
	go func() {
		h.Sync(primera, primeraReq)
		close(primeraDone)
	}()

	select {
	case <-fuente.iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer sync no arrancó")
	}

	segunda := httptest.NewRecorder()
	h.Sync(segunda, httptest.NewRequest(http.MethodPost, "/api/noticias/sync", nil))

	if segunda.Code != http.StatusConflict {
		t.Fatalf("segundo sync status = %d, esperado 409: %s", segunda.Code, segunda.Body.String())
	}
	if n := fuente.llamadas.Load(); n != 1 {
		t.Fatalf("GetIDs llamado %d veces, esperado 1", n)
	}

	close(fuente.liberar)
	select {
	case <-primeraDone:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer sync no terminó")
	}
	if primera.Code != http.StatusOK {
		t.Fatalf("primer sync status = %d, esperado 200: %s", primera.Code, primera.Body.String())
	}
}

func TestCVESyncHandlerRechazaSyncSimultaneo(t *testing.T) {
	fuente := &fakeCVESourceLento{
		iniciado: make(chan struct{}),
		liberar:  make(chan struct{}),
	}
	h := &CVESyncHandler{Service: cvesync.New(cvesync.Config{Client: fuente, Days: 7})}

	primera := httptest.NewRecorder()
	primeraReq := httptest.NewRequest(http.MethodPost, "/api/cves/sync", nil)
	primeraDone := make(chan struct{})
	go func() {
		h.Sync(primera, primeraReq)
		close(primeraDone)
	}()

	select {
	case <-fuente.iniciado:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer sync no arrancó")
	}

	segunda := httptest.NewRecorder()
	h.Sync(segunda, httptest.NewRequest(http.MethodPost, "/api/cves/sync", nil))

	if segunda.Code != http.StatusConflict {
		t.Fatalf("segundo sync status = %d, esperado 409: %s", segunda.Code, segunda.Body.String())
	}
	if n := fuente.llamadas.Load(); n != 1 {
		t.Fatalf("GetRecent llamado %d veces, esperado 1", n)
	}

	close(fuente.liberar)
	select {
	case <-primeraDone:
	case <-time.After(2 * time.Second):
		t.Fatal("el primer sync no terminó")
	}
	if primera.Code != http.StatusOK {
		t.Fatalf("primer sync status = %d, esperado 200: %s", primera.Code, primera.Body.String())
	}
}
