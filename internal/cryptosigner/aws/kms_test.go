package awssigner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/buildkite/go-pipeline"
	"github.com/buildkite/go-pipeline/signature"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const (
	testKeyID = "arn:aws:kms:us-east-1:111122223333:alias/pipeline-signing"
	testRepo  = "https://example.test/repo.git"
)

// fakeKMS serves the subset of the AWS KMS JSON API that KMS uses, backed by a
// local P-256 key.
type fakeKMS struct {
	keyID string
	key   *ecdsa.PrivateKey
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		KeyId            string
		Message          []byte
		MessageType      types.MessageType
		SigningAlgorithm types.SigningAlgorithmSpec
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeKMSError(w, "ValidationException", err.Error())
		return
	}
	if req.KeyId != f.keyID {
		writeKMSError(w, "NotFoundException", fmt.Sprintf("key %q does not exist", req.KeyId))
		return
	}

	var resp any
	switch target := r.Header.Get("X-Amz-Target"); target {
	case "TrentService.GetPublicKey":
		der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
		if err != nil {
			writeKMSError(w, "KMSInternalException", err.Error())
			return
		}
		resp = map[string]any{
			"KeyId":             f.keyID,
			"KeySpec":           types.KeySpecEccNistP256,
			"KeyUsage":          types.KeyUsageTypeSignVerify,
			"PublicKey":         der,
			"SigningAlgorithms": []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecEcdsaSha256},
		}

	case "TrentService.Sign":
		if req.MessageType != types.MessageTypeDigest || req.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha256 {
			writeKMSError(w, "InvalidKeyUsageException", fmt.Sprintf("unsupported MessageType %q / SigningAlgorithm %q", req.MessageType, req.SigningAlgorithm))
			return
		}
		sig, err := ecdsa.SignASN1(rand.Reader, f.key, req.Message)
		if err != nil {
			writeKMSError(w, "KMSInternalException", err.Error())
			return
		}
		resp = map[string]any{
			"KeyId":            f.keyID,
			"Signature":        sig,
			"SigningAlgorithm": req.SigningAlgorithm,
		}

	default:
		writeKMSError(w, "UnknownOperationException", fmt.Sprintf("unsupported operation %q", target))
		return
	}

	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeKMSError(w http.ResponseWriter, code, msg string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": msg})
}

func newTestKMS(t *testing.T) (*KMS, *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256) error = %v", err)
	}

	srv := httptest.NewServer(&fakeKMS{keyID: testKeyID, key: key})
	t.Cleanup(srv.Close)

	client := kms.New(kms.Options{
		Region:           "us-east-1",
		BaseEndpoint:     aws.String(srv.URL),
		Credentials:      aws.AnonymousCredentials{},
		HTTPClient:       srv.Client(),
		RetryMaxAttempts: 1,
	})

	signer, err := NewKMS(client, testKeyID)
	if err != nil {
		t.Fatalf("NewKMS(client, %q) error = %v", testKeyID, err)
	}
	return signer, key
}

func signedTestStep(t *testing.T, signer *KMS) *pipeline.CommandStep {
	t.Helper()

	step := &pipeline.CommandStep{Command: "echo hello"}
	if err := signature.SignSteps(t.Context(), pipeline.Steps{step}, signer, testRepo); err != nil {
		t.Fatalf("signature.SignSteps() error = %v", err)
	}
	return step
}

func TestKMS_KeyID(t *testing.T) {
	t.Parallel()

	signer, _ := newTestKMS(t)

	kid, ok := signer.KeyID()
	if !ok || kid != testKeyID {
		t.Errorf("signer.KeyID() = (%q, %t), want (%q, true)", kid, ok, testKeyID)
	}
}

func TestKMS_SignStepSetsKeyIDProtectedHeader(t *testing.T) {
	t.Parallel()

	signer, _ := newTestKMS(t)
	step := signedTestStep(t, signer)

	protected, _, ok := strings.Cut(step.Signature.Value, ".")
	if !ok {
		t.Fatalf("step.Signature.Value = %q, want a compact JWS", step.Signature.Value)
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(protected)
	if err != nil {
		t.Fatalf("decoding JWS protected header: %v", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		t.Fatalf("json.Unmarshal(%s) error = %v", rawHeader, err)
	}

	if header.Kid != testKeyID {
		t.Errorf("JWS protected header kid = %q, want %q (header: %s)", header.Kid, testKeyID, rawHeader)
	}
	if header.Alg != jwa.ES256().String() {
		t.Errorf("JWS protected header alg = %q, want %q", header.Alg, jwa.ES256().String())
	}
}

func TestKMS_SignedStepVerification(t *testing.T) {
	t.Parallel()

	signer, key := newTestKMS(t)
	step := signedTestStep(t, signer)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256) error = %v", err)
	}

	tests := []struct {
		name    string
		keySet  func(t *testing.T) any
		wantErr bool
	}{
		{
			name: "JWKS with matching kid",
			keySet: func(t *testing.T) any {
				return writeAndLoadJWKS(t, publicJWK(t, &key.PublicKey, testKeyID, jwa.ES256()))
			},
		},
		{
			name: "JWKS with an Ed25519 key and the KMS key",
			keySet: func(t *testing.T) any {
				edPub, _, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatalf("ed25519.GenerateKey() error = %v", err)
				}
				return writeAndLoadJWKS(t,
					publicJWK(t, edPub, "pipeline-signing-v1", jwa.EdDSA()),
					publicJWK(t, &key.PublicKey, testKeyID, jwa.ES256()),
				)
			},
		},
		{
			name: "KMS signer as verifier",
			keySet: func(t *testing.T) any {
				return signer
			},
		},
		{
			name: "JWKS with the right key under a different kid",
			keySet: func(t *testing.T) any {
				return writeAndLoadJWKS(t, publicJWK(t, &key.PublicKey, "arn:aws:kms:us-east-1:111122223333:alias/other", jwa.ES256()))
			},
			wantErr: true,
		},
		{
			name: "JWKS with a different key under the matching kid",
			keySet: func(t *testing.T) any {
				return writeAndLoadJWKS(t, publicJWK(t, &otherKey.PublicKey, testKeyID, jwa.ES256()))
			},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := signature.VerifyStep(t.Context(), step, test.keySet(t), testRepo)
			if gotErr := err != nil; gotErr != test.wantErr {
				t.Errorf("signature.VerifyStep() error = %v, want error = %t", err, test.wantErr)
			}
		})
	}
}

func publicJWK(t *testing.T, pub any, kid string, alg jwa.SignatureAlgorithm) jwk.Key {
	t.Helper()

	key, err := jwk.Import(pub)
	if err != nil {
		t.Fatalf("jwk.Import(%T) error = %v", pub, err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		t.Fatalf("key.Set(kid) error = %v", err)
	}
	if err := key.Set(jwk.AlgorithmKey, alg); err != nil {
		t.Fatalf("key.Set(alg) error = %v", err)
	}
	if err := key.Set(jwk.KeyUsageKey, jwk.ForSignature); err != nil {
		t.Fatalf("key.Set(use) error = %v", err)
	}
	return key
}

// writeAndLoadJWKS round-trips keys through a file and parses it the same way
// `buildkite-agent start --verification-jwks-file` does.
func writeAndLoadJWKS(t *testing.T, keys ...jwk.Key) jwk.Set {
	t.Helper()

	set := jwk.NewSet()
	for _, key := range keys {
		if err := set.AddKey(key); err != nil {
			t.Fatalf("set.AddKey() error = %v", err)
		}
	}
	data, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("json.Marshal(set) error = %v", err)
	}

	path := filepath.Join(t.TempDir(), "verification-jwks.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("os.WriteFile(%q) error = %v", path, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%q) error = %v", path, err)
	}
	loaded, err := jwk.Parse(raw)
	if err != nil {
		t.Fatalf("jwk.Parse(%s) error = %v", raw, err)
	}
	return loaded
}
