package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestWriteAzureConfigDirAndSanitizeEnv(t *testing.T) {
	azDir, err := WriteAzureConfigDir(t.TempDir())
	if err != nil {
		t.Fatalf("WriteAzureConfigDir failed: %v", err)
	}
	defer os.RemoveAll(azDir)

	info, err := os.Stat(azDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 dir, got %v (%v)", info.Mode().Perm(), err)
	}

	env := SanitizeEnv([]string{
		"PATH=/usr/bin",
		"AZURE_CLIENT_SECRET=leaked-secret",
		"ARM_CLIENT_SECRET=leaked-arm",
		"IDENTITY_HEADER=old-header",
		"MSI_SECRET=old-secret",
	}, EnvOptions{
		Token:                 "garm_az_tok",
		AzureConfigDir:        azDir,
		AzureIdentityEndpoint: "http://127.0.0.1:17492/v1/azure/dev",
		AzureSubscription:     "1111-2222",
		AzureTenant:           "aaaa-bbbb",
	})

	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	for _, stripped := range []string{"AZURE_CLIENT_SECRET", "ARM_CLIENT_SECRET"} {
		if _, ok := envMap[stripped]; ok {
			t.Fatalf("expected %s to be stripped", stripped)
		}
	}
	if envMap["IDENTITY_ENDPOINT"] != "http://127.0.0.1:17492/v1/azure/dev" ||
		envMap["IDENTITY_HEADER"] != "garm_az_tok" ||
		envMap["MSI_ENDPOINT"] != "http://127.0.0.1:17492/v1/azure/dev" ||
		envMap["MSI_SECRET"] != "garm_az_tok" ||
		envMap["ARM_USE_MSI"] != "true" ||
		envMap["ARM_SUBSCRIPTION_ID"] != "1111-2222" ||
		envMap["ARM_TENANT_ID"] != "aaaa-bbbb" ||
		envMap["AZURE_CONFIG_DIR"] != azDir {
		t.Fatalf("unexpected Azure env: %+v", envMap)
	}
}

func TestAzureMSIProxyHandler(t *testing.T) {
	var gotProf, gotRes string
	p := &AzureMSIProxy{
		profile:       "dev",
		expectedToken: "garm_secret",
		fetch: func(_ context.Context, profile, resource string) ([]byte, error) {
			gotProf, gotRes = profile, resource
			return []byte(`{"access_token":"eyJ.test","expires_on":"2000000000","token_type":"Bearer"}`), nil
		},
	}
	h := p.Handler()

	// Missing token -> 401.
	req := httptest.NewRequest(http.MethodGet, "/v1/azure/dev?resource=https://storage.azure.com/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without header, got %d", rec.Code)
	}

	// Valid X-IDENTITY-HEADER -> 200 and forwards resource.
	req = httptest.NewRequest(http.MethodGet, "/v1/azure/dev?api-version=2019-08-01&resource=https://storage.azure.com/", nil)
	req.Header.Set("X-IDENTITY-HEADER", "garm_secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"access_token":"eyJ.test"`) {
		t.Fatalf("unexpected 200 response: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotProf != "dev" || gotRes != "https://storage.azure.com/" {
		t.Fatalf("unexpected forwarded args: prof=%q res=%q", gotProf, gotRes)
	}
}
