package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jindrichskupa/garm/internal/provider"
)

func TestWriteGCloudConfigAndGCPSanitizeEnv(t *testing.T) {
	cfgDir, err := WriteGCloudConfig(t.TempDir(), "acme-dev-123", "agent-ro@acme-dev-123.iam.gserviceaccount.com")
	if err != nil {
		t.Fatalf("WriteGCloudConfig failed: %v", err)
	}
	defer os.RemoveAll(cfgDir)

	raw, err := os.ReadFile(filepath.Join(cfgDir, "configurations", "config_default"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.Contains(content, "project = acme-dev-123") ||
		!strings.Contains(content, "account = agent-ro@acme-dev-123.iam.gserviceaccount.com") {
		t.Fatalf("unexpected config_default:\n%s", content)
	}

	env := SanitizeEnv([]string{
		"PATH=/usr/bin",
		"GOOGLE_APPLICATION_CREDENTIALS=/Users/dev/key.json",
		"GOOGLE_OAUTH_ACCESS_TOKEN=ya29.leaked",
		"CLOUDSDK_CONFIG=/Users/dev/.config/gcloud",
		"GCE_METADATA_HOST=169.254.169.254",
	}, EnvOptions{
		Token:           "garm_tok",
		GCloudConfigDir: cfgDir,
		GCPProject:      "acme-dev-123",
		GCEMetadataAddr: "127.0.0.1:54321",
	})

	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	for _, stripped := range []string{"GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_OAUTH_ACCESS_TOKEN"} {
		if _, ok := envMap[stripped]; ok {
			t.Fatalf("expected %s to be stripped", stripped)
		}
	}
	if envMap["CLOUDSDK_CONFIG"] != cfgDir {
		t.Fatalf("unexpected CLOUDSDK_CONFIG: %q", envMap["CLOUDSDK_CONFIG"])
	}
	if envMap["GCE_METADATA_HOST"] != "127.0.0.1:54321" || envMap["GCE_METADATA_ROOT"] != "127.0.0.1:54321" {
		t.Fatalf("unexpected GCE metadata env: host=%q root=%q", envMap["GCE_METADATA_HOST"], envMap["GCE_METADATA_ROOT"])
	}
}

func TestGCEMetadataHandler(t *testing.T) {
	profiles := []provider.ProfileMeta{
		{Provider: "gcp", Name: "dev", Project: "acme-dev-123", Account: "agent-ro@acme-dev-123.iam.gserviceaccount.com"},
		{Provider: "gcp", Name: "prod", Project: "acme-prod-456", Account: "agent-ro@acme-prod-456.iam.gserviceaccount.com"},
	}

	var fetched []string
	m := &GCEMetadataServer{
		defaultProfile: "dev",
		profiles: map[string]provider.ProfileMeta{
			"dev":  profiles[0],
			"prod": profiles[1],
		},
		byAccount: map[string]string{
			profiles[0].Account: "dev",
			profiles[1].Account: "prod",
		},
		fetch: func(_ context.Context, prof string) (*provider.Credential, error) {
			fetched = append(fetched, prof)
			return &provider.Credential{
				AccessToken: "ya29.tok-" + prof,
				TokenType:   "Bearer",
				ExpiresIn:   1800,
				Expiration:  time.Now().Add(30 * time.Minute),
			}, nil
		},
	}

	h := m.Handler()

	// 1. Missing Metadata-Flavor header on /computeMetadata/* must return 403.
	req := httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/project/project-id", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without Metadata-Flavor header, got %d", rec.Code)
	}

	// 2. Project ID & universe domain.
	req = httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/project/project-id", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "acme-dev-123" || rec.Header().Get("Metadata-Flavor") != "Google" {
		t.Fatalf("unexpected project-id response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. Recursive service-accounts listing (used by gcloud & google-auth).
	req = httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/instance/service-accounts/default/?recursive=true", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "agent-ro@acme-dev-123.iam.gserviceaccount.com") {
		t.Fatalf("unexpected recursive SA response: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 4. Default token fetch proxies to default GCP profile ("dev").
	req = httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/instance/service-accounts/default/token", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for default token, got %d (%s)", rec.Code, rec.Body.String())
	}
	var tok map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil {
		t.Fatal(err)
	}
	if tok["access_token"] != "ya29.tok-dev" || tok["token_type"] != "Bearer" {
		t.Fatalf("unexpected token payload: %+v", tok)
	}

	// 5. Explicit account email fetches the matching profile ("prod").
	req = httptest.NewRequest(http.MethodGet, "/computeMetadata/v1/instance/service-accounts/agent-ro@acme-prod-456.iam.gserviceaccount.com/token", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ya29.tok-prod") {
		t.Fatalf("unexpected prod token response: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if len(fetched) != 2 || fetched[0] != "dev" || fetched[1] != "prod" {
		t.Fatalf("unexpected fetched profiles: %v", fetched)
	}
}
