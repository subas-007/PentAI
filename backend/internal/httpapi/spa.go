package httpapi

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// spaHandler serves the built web UI. A path that is not a file gets the app
// shell, so client-side routes survive a reload. Directories are never listed,
// and unknown /api paths get a 404 rather than the app.
func spaHandler(web fs.FS, index []byte) http.Handler {
	files := http.FileServerFS(web)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name != "" && isFile(web, name) {
			files.ServeHTTP(w, r)
			return
		}
		// Served from memory: http.FileServer would redirect /index.html to /,
		// which would rewrite the client route the user asked for.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})
}

func isFile(fsys fs.FS, name string) bool {
	info, err := fs.Stat(fsys, name)
	return err == nil && !info.IsDir()
}
