package clicommand

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildkite/go-pipeline"
	"github.com/buildkite/go-pipeline/signature"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/urfave/cli/v3"
)

func startTestVaultTransitServer(t *testing.T, mount, keyName string) (*httptest.Server, *ecdsa.PrivateKey, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/"+mount+"/keys/"+keyName:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":             keyName,
					"type":             "ecdsa-p256",
					"supports_signing": true,
					"latest_version":   2,
					"keys": map[string]any{
						"2": map[string]any{"public_key": pubPEM},
					},
				},
			})
		case (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.URL.Path == "/v1/"+mount+"/sign/"+keyName:
			var req struct {
				Input               string `json:"input"`
				KeyVersion          int    `json:"key_version"`
				HashAlgorithm       string `json:"hash_algorithm"`
				Prehashed           bool   `json:"prehashed"`
				MarshalingAlgorithm string `json:"marshaling_algorithm"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if !req.Prehashed || req.MarshalingAlgorithm != "asn1" || req.KeyVersion != 2 {
				http.Error(w, "unexpected sign parameters", http.StatusBadRequest)
				return
			}
			digest, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sig, err := ecdsa.SignASN1(rand.Reader, priv, digest)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"signature":   "vault:v2:" + base64.StdEncoding.EncodeToString(sig),
					"key_version": 2,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)

	// Export public key to a verification JWKS file using RFC 7638 thumbprint kid.
	pubJWK, err := jwk.Import(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := pubJWK.Set(jwk.AlgorithmKey, jwa.ES256()); err != nil {
		t.Fatal(err)
	}
	if err := jwk.AssignKeyID(pubJWK); err != nil {
		t.Fatal(err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(pubJWK); err != nil {
		t.Fatal(err)
	}
	jwksBytes, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	jwksPath := filepath.Join(t.TempDir(), "verification-jwks.json")
	if err := os.WriteFile(jwksPath, jwksBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	return ts, priv, jwksPath
}

func TestPipelineUploadVaultTransitSignAndOfflineVerify(t *testing.T) {
	ts, _, jwksPath := startTestVaultTransitServer(t, "transit-ci", "bk-sign")

	t.Chdir(t.TempDir())
	t.Setenv("VAULT_ADDR", ts.URL)
	t.Setenv("VAULT_TOKEN", "test-token")
	t.Setenv("BUILDKITE_REPO", "https://github.com/buildkite/example.git")
	t.Setenv("BUILDKITE_AGENT_JWKS_FILE", "")
	t.Setenv("BUILDKITE_AGENT_AWS_KMS_KEY", "")
	t.Setenv("BUILDKITE_AGENT_GCP_KMS_KEY", "")

	if err := os.WriteFile("pipeline.yml", []byte("steps:\n  - command: echo vault-signed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	cmd := *PipelineUploadCommand
	app := &cli.Command{Name: "buildkite-agent", Commands: []*cli.Command{&cmd}, Writer: &stdout, ErrWriter: io.Discard}
	if err := app.Run(t.Context(), []string{
		"buildkite-agent", "upload", "--dry-run",
		"--agent-access-token", "unused-token",
		"--signing-vault-transit-key", "bk-sign",
		"--signing-vault-transit-mount", "transit-ci",
		"--signing-vault-transit-key-version", "2",
		"pipeline.yml",
	}); err != nil {
		t.Fatalf("pipeline upload error = %v", err)
	}

	// Shut down Vault before verifying to guarantee offline verification.
	ts.Close()

	uploaded, err := pipeline.Parse(strings.NewReader(stdout.String()))
	if err != nil {
		t.Fatalf("parsing uploaded pipeline: %v\n%s", err, stdout.String())
	}
	step, ok := uploaded.Steps[0].(*pipeline.CommandStep)
	if !ok || step.Signature == nil {
		t.Fatalf("expected signed command step, got %#v", uploaded.Steps[0])
	}

	verificationJWKS, err := parseAndValidateJWKS(t.Context(), "verification", jwksPath)
	if err != nil {
		t.Fatalf("parseAndValidateJWKS() error = %v", err)
	}
	if err := signature.VerifyStep(t.Context(), step, verificationJWKS, "https://github.com/buildkite/example.git"); err != nil {
		t.Fatalf("VerifyStep() offline error = %v", err)
	}
}

func TestToolSignVaultTransitSignAndOfflineVerify(t *testing.T) {
	ts, _, jwksPath := startTestVaultTransitServer(t, "transit", "static-sign")

	t.Chdir(t.TempDir())
	t.Setenv("VAULT_ADDR", ts.URL)
	t.Setenv("VAULT_TOKEN", "test-token")
	t.Setenv("BUILDKITE_AGENT_JWKS_FILE", "")
	t.Setenv("BUILDKITE_AGENT_AWS_KMS_KEY", "")
	t.Setenv("BUILDKITE_AGENT_GCP_KMS_KEY", "")

	if err := os.WriteFile("pipeline.yml", []byte("steps:\n  - command: echo static-signed\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// tool sign prints the signed pipeline to stdout via fmt.Println.
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = origStdout })

	cmd := *ToolSignCommand
	app := &cli.Command{Name: "buildkite-agent", Commands: []*cli.Command{&cmd}, Writer: w, ErrWriter: io.Discard}
	runErr := app.Run(t.Context(), []string{
		"buildkite-agent", "sign",
		"--repo", "https://github.com/buildkite/example.git",
		"--signing-vault-transit-key", "static-sign",
		"pipeline.yml",
	})
	_ = w.Close()
	outBytes, readErr := io.ReadAll(r)
	_ = r.Close()
	os.Stdout = origStdout

	if runErr != nil {
		t.Fatalf("tool sign error = %v", runErr)
	}
	if readErr != nil {
		t.Fatalf("reading stdout: %v", readErr)
	}

	ts.Close()

	signed, err := pipeline.Parse(bytes.NewReader(outBytes))
	if err != nil {
		t.Fatalf("parsing signed pipeline: %v\n%s", err, string(outBytes))
	}
	step, ok := signed.Steps[0].(*pipeline.CommandStep)
	if !ok || step.Signature == nil {
		t.Fatalf("expected signed command step, got %#v", signed.Steps[0])
	}

	verificationJWKS, err := parseAndValidateJWKS(t.Context(), "verification", jwksPath)
	if err != nil {
		t.Fatalf("parseAndValidateJWKS() error = %v", err)
	}
	if err := signature.VerifyStep(t.Context(), step, verificationJWKS, "https://github.com/buildkite/example.git"); err != nil {
		t.Fatalf("VerifyStep() offline error = %v", err)
	}
}

func TestAgentStartVaultTransitValidationAndOfflineVerification(t *testing.T) {
	t.Setenv("BUILDKITE_AGENT_TOKEN", "")
	t.Setenv("VAULT_ADDR", "")

	t.Run("rejects invalid vault transit key at startup", func(t *testing.T) {
		configPath := filepath.Join(t.TempDir(), "buildkite-agent.cfg")
		if err := os.WriteFile(configPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := *AgentStartCommand
		app := &cli.Command{
			Name:           "buildkite-agent",
			Commands:       []*cli.Command{&cmd},
			ExitErrHandler: func(context.Context, *cli.Command, error) {},
		}
		err := app.Run(t.Context(), []string{
			"buildkite-agent", "start",
			"--config", configPath,
			"--token", "test-token",
			"--endpoint", "http://127.0.0.1:1",
			"--build-path", t.TempDir(),
			"--signing-vault-transit-key", "transit/my-key",
		})
		if err == nil || !strings.Contains(err.Error(), "--signing-vault-transit-mount") {
			t.Fatalf("agent start error = %v, want error pointing to --signing-vault-transit-mount", err)
		}
	})

	t.Run("verification-jwks-file works alongside signing-vault-transit-key without calling Vault", func(t *testing.T) {
		_, _, jwksPath := startTestVaultTransitServer(t, "transit", "bk-sign")

		// Stub Buildkite API rejects registration immediately, proving agent start
		// loaded --verification-jwks-file and accepted --signing-vault-transit-key
		// without needing VAULT_ADDR or contacting Vault.
		apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"stop here"}`))
		}))
		defer apiServer.Close()

		configPath := filepath.Join(t.TempDir(), "buildkite-agent.cfg")
		if err := os.WriteFile(configPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := *AgentStartCommand
		app := &cli.Command{
			Name:           "buildkite-agent",
			Commands:       []*cli.Command{&cmd},
			ExitErrHandler: func(context.Context, *cli.Command, error) {},
		}
		err := app.Run(t.Context(), []string{
			"buildkite-agent", "start",
			"--config", configPath,
			"--token", "test-token",
			"--endpoint", apiServer.URL,
			"--build-path", t.TempDir(),
			"--acquire-job", "job-123",
			"--signing-vault-transit-key", "bk-sign",
			"--signing-vault-transit-mount", "transit-ci",
			"--verification-jwks-file", jwksPath,
		})
		if err == nil || !strings.Contains(err.Error(), "stop here") {
			t.Fatalf("agent start error = %v, want registration rejection after passing signing/verification init", err)
		}
	})
}
