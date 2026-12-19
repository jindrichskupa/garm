package runner

import (
	"os"
	"strings"
	"testing"

	"github.com/jindrichskupa/garm/internal/provider"
)

func TestWriteAWSConfigAndSanitizeEnv(t *testing.T) {
	dir := t.TempDir()
	profiles := []provider.ProfileMeta{
		{Provider: "aws", Name: "scroll", Region: "eu-west-1"},
		{Provider: "aws", Name: "prod", Region: "us-east-1"},
	}

	path, err := WriteAWSConfig(dir, "/usr/local/bin/garm", profiles, "scroll")
	if err != nil {
		t.Fatalf("WriteAWSConfig failed: %v", err)
	}
	defer os.Remove(path)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	for _, want := range []string{
		"[default]",
		"region = eu-west-1",
		"credential_process = /usr/local/bin/garm cred aws scroll",
		"[profile prod]",
		"credential_process = /usr/local/bin/garm cred aws prod",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("AWS_CONFIG_FILE missing %q:\n%s", want, content)
		}
	}
	if strings.Contains(content, "SecretAccessKey") || strings.Contains(content, "garm_") {
		t.Fatalf("AWS_CONFIG_FILE must contain zero secrets:\n%s", content)
	}

	env := SanitizeEnv([]string{
		"PATH=/usr/bin",
		"AWS_ACCESS_KEY_ID=AKIASECRET",
		"AWS_SECRET_ACCESS_KEY=supersecret",
		"AWS_PROFILE=admin",
		"CREDSD_SOCKET=/var/run/credsd/credsd.sock",
		"GARM_TOKEN=old-token",
	}, EnvOptions{
		Token:         "garm_fresh",
		AgentSocket:   "/tmp/agent.sock",
		AgentHTTP:     "127.0.0.1:17492",
		AWSConfigFile: path,
	})

	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}

	for _, forbidden := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_PROFILE", "CREDSD_SOCKET"} {
		if _, exists := envMap[forbidden]; exists {
			t.Fatalf("expected %s to be stripped from child env", forbidden)
		}
	}
	if envMap["GARM_TOKEN"] != "garm_fresh" {
		t.Fatalf("unexpected GARM_TOKEN: %q", envMap["GARM_TOKEN"])
	}
	if envMap["AWS_SHARED_CREDENTIALS_FILE"] != "/dev/null" {
		t.Fatalf("expected AWS_SHARED_CREDENTIALS_FILE=/dev/null, got %q", envMap["AWS_SHARED_CREDENTIALS_FILE"])
	}
	if envMap["AWS_CONFIG_FILE"] != path {
		t.Fatalf("unexpected AWS_CONFIG_FILE: %q", envMap["AWS_CONFIG_FILE"])
	}
}
