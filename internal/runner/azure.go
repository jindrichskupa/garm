package runner

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// WriteAzureConfigDir creates an isolated, empty AZURE_CONFIG_DIR (0700)
// so `az` CLI inside a wrapped session never reads host ~/.azure credentials.
func WriteAzureConfigDir(dir string) (string, error) {
	cfgDir, err := os.MkdirTemp(dir, "garm-azure-config-*")
	if err != nil {
		return "", fmt.Errorf("create temp AZURE_CONFIG_DIR: %w", err)
	}
	if err := os.Chmod(cfgDir, 0o700); err != nil {
		_ = os.RemoveAll(cfgDir)
		return "", err
	}
	return cfgDir, nil
}

// AzureTokenFetcher fetches raw Azure MSI JSON bytes for (profile, resource) via garmd.
type AzureTokenFetcher func(ctx context.Context, profile, resource string) ([]byte, error)

// AzureMSIProxy is an optional per-session loopback App Service MSI shim (127.0.0.1:0)
// used when garmd has agent_http disabled (Unix socket only).
type AzureMSIProxy struct {
	profile       string
	expectedToken string
	fetch         AzureTokenFetcher
	ln            net.Listener
	srv           *http.Server
}

// StartAzureMSIProxy starts an ephemeral loopback proxy forwarding Azure MSI requests to garmd.
func StartAzureMSIProxy(profile, expectedToken string, fetch AzureTokenFetcher) (*AzureMSIProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen azure msi proxy: %w", err)
	}
	p := &AzureMSIProxy{
		profile:       profile,
		expectedToken: expectedToken,
		fetch:         fetch,
		ln:            ln,
	}
	p.srv = &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

// Endpoint returns the full HTTP URL suitable for IDENTITY_ENDPOINT / MSI_ENDPOINT.
func (p *AzureMSIProxy) Endpoint() string {
	return "http://" + p.ln.Addr().String() + "/v1/azure/" + p.profile
}

// Close shuts down the ephemeral proxy.
func (p *AzureMSIProxy) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.srv.Shutdown(ctx)
}

// Handler serves Azure App Service MSI requests (verifying X-IDENTITY-HEADER / Secret / Bearer token).
func (p *AzureMSIProxy) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := extractMSIToken(r)
		if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(p.expectedToken)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		res := strings.TrimSpace(r.URL.Query().Get("resource"))
		if res == "" {
			res = strings.TrimSpace(r.URL.Query().Get("scope"))
		}
		data, err := p.fetch(r.Context(), p.profile, res)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
}

func extractMSIToken(r *http.Request) string {
	for _, hdr := range []string{"X-IDENTITY-HEADER", "Secret", "X-Garm-Token"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
		return auth
	}
	return ""
}
