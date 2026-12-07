package main

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"os"
	"strings"
)

// Convenience constructors used only by tests; production code builds the
// handler with newWebUIHandlerWithBootstrap.
func webUIHandler() http.Handler {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Web UI session initialization failed", http.StatusInternalServerError)
		})
	}
	value := base64.RawURLEncoding.EncodeToString(token)
	return &webUITestHandler{
		Handler:        newWebUIHandlerWithBootstrap("http://127.0.0.1:18765/status", value, value, strings.TrimSpace(os.Getenv("LUCX_PLUGIN_DATA"))),
		bootstrapToken: value,
	}
}

type webUITestHandler struct {
	http.Handler
	bootstrapToken string
}

func (h *webUITestHandler) webUITestBootstrapToken() string {
	return h.bootstrapToken
}

func newWebUIHandlerWithDataDir(statusURL, sessionToken, dataDir string) http.Handler {
	return &webUITestHandler{
		Handler:        newWebUIHandlerWithBootstrap(statusURL, sessionToken, sessionToken, dataDir),
		bootstrapToken: sessionToken,
	}
}
