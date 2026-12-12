package httpapi

import (
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

const indexHTML = "<html>pentagi app</html>"

// webUI stands in for the built web UI: an index page and one static asset.
func webUI() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    {Data: []byte(indexHTML)},
		"assets/app.js": {Data: []byte("console.log('app')")},
	}
}

func newSPAHandler(t *testing.T, web fstest.MapFS) http.Handler {
	t.Helper()
	srv, err := NewServer(freshDB(t), true, web)
	if err != nil {
		t.Fatalf("NewServer() = %v", err)
	}
	t.Cleanup(srv.Close)
	return srv.Handler()
}

// A client-side route must load the app shell, so deep links survive a reload.
func TestSPAServesTheAppForClientRoutes(t *testing.T) {
	h := newSPAHandler(t, webUI())

	rec := send(h, http.MethodGet, "/flows/42", "", "", nil)
	if rec.Code != http.StatusOK || rec.Body.String() != indexHTML {
		t.Errorf("GET /flows/42 = %d %q, want 200 with the app shell", rec.Code, rec.Body)
	}
}

func TestSPAServesStaticAssets(t *testing.T) {
	h := newSPAHandler(t, webUI())

	rec := send(h, http.MethodGet, "/assets/app.js", "", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console.log") {
		t.Errorf("GET /assets/app.js = %d %q, want the script", rec.Code, rec.Body)
	}
}

// A directory must never be listed, so the client gets the app shell instead.
func TestSPADoesNotListDirectories(t *testing.T) {
	h := newSPAHandler(t, webUI())

	rec := send(h, http.MethodGet, "/assets/", "", "", nil)
	if strings.Contains(rec.Body.String(), "app.js") {
		t.Errorf("GET /assets/ listed the directory: %q", rec.Body)
	}
}

// An unknown API path is a 404, never the app shell.
func TestSPAReturnsNotFoundForUnknownAPIPaths(t *testing.T) {
	h := newSPAHandler(t, webUI())

	rec := send(h, http.MethodGet, "/api/v1/missing", "", "", nil)
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "pentagi app") {
		t.Errorf("GET /api/v1/missing = %d %q, want 404", rec.Code, rec.Body)
	}
}

func TestAPIRoutesTakePrecedenceOverTheApp(t *testing.T) {
	h := newSPAHandler(t, webUI())

	rec := send(h, http.MethodGet, "/healthz", "", "", nil)
	if !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Errorf("GET /healthz = %q, want the API response", rec.Body)
	}
}

func TestNoAppIsServedWithoutAWebDir(t *testing.T) {
	srv, err := NewServer(freshDB(t), true, nil)
	if err != nil {
		t.Fatalf("NewServer() = %v", err)
	}
	t.Cleanup(srv.Close)

	rec := send(srv.Handler(), http.MethodGet, "/flows/42", "", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /flows/42 without a web dir = %d, want 404", rec.Code)
	}
}

// Without index.html the app cannot load, so startup must fail, not the first request.
func TestNewServerRefusesAWebDirWithoutIndex(t *testing.T) {
	_, err := NewServer(freshDB(t), true, fstest.MapFS{"app.js": {Data: []byte("x")}})
	if err == nil {
		t.Error("NewServer() with no index.html = nil error, want one")
	}
}
