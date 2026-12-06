// Package webui serves the built React panel from inside the control-plane binary.
//
// The panel is a client of the API, not a second backend: it is built by Vite into
// `dist` and embedded here, so a deployment is one binary and one port, and a
// version skew between panel and API is impossible by construction.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

// The stub committed in `dist/index.html` keeps `go build` working on a fresh
// clone; `scripts/build-panel.ps1` replaces it with the real bundle.
//
//go:embed all:dist
var assets embed.FS

// Handler serves the panel with a single-page-application fallback.
//
// Unknown paths return `index.html` so client-side routing works; hashed assets
// under `/assets/` are cached forever, while the shell itself is always revalidated.
func Handler() http.Handler {
	root, err := fs.Sub(assets, "dist")
	if err != nil {
		// Unreachable: the embed directive fails the build if the directory is empty.
		panic("webui: embedded dist directory is missing: " + err.Error())
	}

	files := http.FileServer(http.FS(root))

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		path := strings.TrimPrefix(request.URL.Path, "/")
		if path == "" {
			path = "index.html"
		}

		if _, statErr := fs.Stat(root, path); statErr != nil {
			// A client-side route: let the SPA resolve it.
			request.URL.Path = "/"
			path = "index.html"
		}

		if strings.HasPrefix(path, "assets/") {
			writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			writer.Header().Set("Cache-Control", "no-cache")
		}

		files.ServeHTTP(writer, request)
	})
}
