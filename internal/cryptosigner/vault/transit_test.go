package vaultsigner_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	vaultsigner "github.com/buildkite/agent/v4/internal/cryptosigner/vault"
	"github.com/buildkite/go-pipeline"
	"github.com/buildkite/go-pipeline/signature"
	vaultapi "github.com/hashicorp/vault/api"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

type fakeKeyVersion struct {
	priv          crypto.Signer
	rawEd25519Pub bool // true mimics Vault Transit raw 32-byte base64 for ed25519
}

type fakeSignReq struct {
	Input               string `json:"input"`
	KeyVersion          int    `json:"key_version"`
	HashAlgorithm       string `json:"hash_algorithm"`
	Prehashed           bool   `json:"prehashed"`
	MarshalingAlgorithm string `json:"marshaling_algorithm"`
	SignatureAlgorithm  string `json:"signature_algorithm"`
	SaltLength          string `json:"salt_length"`
}

type fakeVaultServer struct {
	server        *httptest.Server
	keyType       string
	mount         string
	keyName       string
	pathPrefix    string
	wantToken     string
	wantNamespace string
	versions      map[int]fakeKeyVersion
	latestVersion int
	// Optional overrides for testing TOCTOU / failure cases:
	forceResponsePrefix  string
	forceResponseVersion int

	getKeyCalls atomic.Int32
	signCalls   atomic.Int32
	lastSignReq fakeSignReq
}

func newTestVaultClient(t *testing.T, addr, token, namespace string) *vaultapi.Client {
	t.Helper()
	cfg := vaultapi.DefaultConfig()
	cfg.Address = addr
	cfg.MaxRetries = 0
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		t.Fatalf("vaultapi.NewClient() error = %v", err)
	}
	client.SetToken(token)
	client.SetNamespace(namespace)
	return client
}

func newFakeVaultServer(t *testing.T, srv *fakeVaultServer) *fakeVaultServer {
	t.Helper()
	if srv.mount == "" {
		srv.mount = "transit"
	}
	if srv.keyName == "" {
		srv.keyName = "buildkite-signing"
	}
	if srv.latestVersion == 0 {
		for v := range srv.versions {
			if v > srv.latestVersion {
				srv.latestVersion = v
			}
		}
	}

	keysPath := fmt.Sprintf("%s/v1/%s/keys/%s", srv.pathPrefix, srv.mount, srv.keyName)
	signPath := fmt.Sprintf("%s/v1/%s/sign/%s", srv.pathPrefix, srv.mount, srv.keyName)

	srv.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if srv.wantToken != "" {
			if got := r.Header.Get("X-Vault-Token"); got != srv.wantToken {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
				return
			}
		} else if got := r.Header.Get("X-Vault-Token"); got != "" {
			t.Errorf("unexpected X-Vault-Token header: %q", got)
		}

		if srv.wantNamespace != "" {
			if got := r.Header.Get("X-Vault-Namespace"); got != srv.wantNamespace {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"namespace mismatch"}})
				return
			}
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == keysPath:
			srv.getKeyCalls.Add(1)
			keysMap := make(map[string]any, len(srv.versions))
			for ver, kv := range srv.versions {
				pubStr, err := encodeVaultPublicKey(kv.priv.Public(), kv.rawEd25519Pub)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				keysMap[fmt.Sprintf("%d", ver)] = map[string]any{
					"public_key": pubStr,
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":             srv.keyName,
					"type":             srv.keyType,
					"supports_signing": true,
					"latest_version":   srv.latestVersion,
					"keys":             keysMap,
				},
			})

		case (r.Method == http.MethodPut || r.Method == http.MethodPost) && r.URL.Path == signPath:
			srv.signCalls.Add(1)
			var req fakeSignReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			srv.lastSignReq = req

			ver := req.KeyVersion
			if ver == 0 {
				ver = srv.latestVersion
			}
			kv, ok := srv.versions[ver]
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"invalid key version"}})
				return
			}

			inputBytes, err := base64.StdEncoding.DecodeString(req.Input)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			sigBytes, err := fakeVaultSign(kv.priv, inputBytes, req)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{err.Error()}})
				return
			}

			prefix := fmt.Sprintf("vault:v%d:", ver)
			if srv.forceResponsePrefix != "" {
				prefix = srv.forceResponsePrefix
			}
			respVer := ver
			if srv.forceResponseVersion != 0 {
				respVer = srv.forceResponseVersion
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"signature":   prefix + base64.StdEncoding.EncodeToString(sigBytes),
					"key_version": respVer,
				},
			})

		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{fmt.Sprintf("unexpected %s %s", r.Method, r.URL.Path)}})
		}
	}))
	t.Cleanup(srv.server.Close)
	return srv
}

func encodeVaultPublicKey(pub crypto.PublicKey, rawEd25519 bool) (string, error) {
	if edPub, ok := pub.(ed25519.PublicKey); ok && rawEd25519 {
		return base64.StdEncoding.EncodeToString(edPub), nil
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func fakeVaultSign(priv crypto.Signer, input []byte, req fakeSignReq) ([]byte, error) {
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		if !req.Prehashed {
			return nil, errors.New("expected prehashed=true for ECDSA")
		}
		if req.MarshalingAlgorithm != "asn1" {
			return nil, fmt.Errorf("expected marshaling_algorithm=asn1, got %q", req.MarshalingAlgorithm)
		}
		return ecdsa.SignASN1(rand.Reader, k, input)

	case ed25519.PrivateKey:
		if req.Prehashed {
			return nil, errors.New("expected prehashed=false for Ed25519")
		}
		if req.HashAlgorithm != "" || req.MarshalingAlgorithm != "" {
			return nil, fmt.Errorf("unexpected hash/marshaling params for Ed25519: %+v", req)
		}
		return ed25519.Sign(k, input), nil

	case *rsa.PrivateKey:
		if !req.Prehashed {
			return nil, errors.New("expected prehashed=true for RSA")
		}
		h, err := parseVaultHash(req.HashAlgorithm)
		if err != nil {
			return nil, err
		}
		switch req.SignatureAlgorithm {
		case "pkcs1v15":
			if req.SaltLength != "" {
				return nil, fmt.Errorf("unexpected salt_length %q for pkcs1v15", req.SaltLength)
			}
			return rsa.SignPKCS1v15(rand.Reader, k, h, input)
		case "pss":
			if req.SaltLength != "hash" {
				return nil, fmt.Errorf("expected salt_length=hash for JWS RSA-PSS, got %q", req.SaltLength)
			}
			return rsa.SignPSS(rand.Reader, k, h, input, &rsa.PSSOptions{
				Hash:       h,
				SaltLength: rsa.PSSSaltLengthEqualsHash,
			})
		default:
			return nil, fmt.Errorf("unexpected signature_algorithm %q", req.SignatureAlgorithm)
		}
	default:
		return nil, fmt.Errorf("unsupported test key %T", priv)
	}
}

func parseVaultHash(alg string) (crypto.Hash, error) {
	switch alg {
	case "sha2-256":
		return crypto.SHA256, nil
	case "sha2-384":
		return crypto.SHA384, nil
	case "sha2-512":
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("unknown hash_algorithm %q", alg)
	}
}

type jwkEntry struct {
	pub crypto.PublicKey
	alg jwa.KeyAlgorithm
}

func buildMultiKeyJWKS(t *testing.T, entries ...jwkEntry) jwk.Set {
	t.Helper()
	set := jwk.NewSet()
	// Add an unrelated decoy key first so verification must select via kid.
	decoy, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	all := append([]jwkEntry{{pub: &decoy.PublicKey, alg: jwa.ES256()}}, entries...)
	for _, entry := range all {
		k, err := jwk.Import(entry.pub)
		if err != nil {
			t.Fatalf("jwk.Import(%T): %v", entry.pub, err)
		}
		if err := k.Set(jwk.AlgorithmKey, entry.alg); err != nil {
			t.Fatalf("k.Set(alg): %v", err)
		}
		if err := jwk.AssignKeyID(k); err != nil {
			t.Fatalf("jwk.AssignKeyID: %v", err)
		}
		if err := set.AddKey(k); err != nil {
			t.Fatalf("set.AddKey: %v", err)
		}
	}
	return set
}

func expectedThumbprint(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	k, err := jwk.Import(pub)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sum)
}

func TestTransitSignAndOfflineVerifyKeyTypes(t *testing.T) {
	t.Parallel()

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name              string
		vaultKeyType      string
		priv              crypto.Signer
		rawEd25519Pub     bool
		algOverride       jwa.KeyAlgorithm
		wantAlg           jwa.KeyAlgorithm
		wantHashAlg       string
		wantPrehashed     bool
		wantMarshalingAlg string
		wantSigAlg        string
		wantSaltLength    string
	}{
		{
			name:              "ecdsa-p256",
			vaultKeyType:      "ecdsa-p256",
			priv:              p256Key,
			wantAlg:           jwa.ES256(),
			wantHashAlg:       "sha2-256",
			wantPrehashed:     true,
			wantMarshalingAlg: "asn1",
		},
		{
			name:              "ecdsa-p384",
			vaultKeyType:      "ecdsa-p384",
			priv:              p384Key,
			wantAlg:           jwa.ES384(),
			wantHashAlg:       "sha2-384",
			wantPrehashed:     true,
			wantMarshalingAlg: "asn1",
		},
		{
			name:              "ecdsa-p521",
			vaultKeyType:      "ecdsa-p521",
			priv:              p521Key,
			wantAlg:           jwa.ES512(),
			wantHashAlg:       "sha2-512",
			wantPrehashed:     true,
			wantMarshalingAlg: "asn1",
		},
		{
			name:          "ed25519 raw base64 pubkey",
			vaultKeyType:  "ed25519",
			priv:          edPriv,
			rawEd25519Pub: true,
			wantAlg:       jwa.EdDSA(),
			wantPrehashed: false,
		},
		{
			name:           "rsa default PS256",
			vaultKeyType:   "rsa-2048",
			priv:           rsaKey,
			wantAlg:        jwa.PS256(),
			wantHashAlg:    "sha2-256",
			wantPrehashed:  true,
			wantSigAlg:     "pss",
			wantSaltLength: "hash",
		},
		{
			name:           "rsa PSS PS384",
			vaultKeyType:   "rsa-2048",
			priv:           rsaKey,
			algOverride:    jwa.PS384(),
			wantAlg:        jwa.PS384(),
			wantHashAlg:    "sha2-384",
			wantPrehashed:  true,
			wantSigAlg:     "pss",
			wantSaltLength: "hash",
		},
		{
			name:          "rsa PKCS1v15 RS256",
			vaultKeyType:  "rsa-2048",
			priv:          rsaKey,
			algOverride:   jwa.RS256(),
			wantAlg:       jwa.RS256(),
			wantHashAlg:   "sha2-256",
			wantPrehashed: true,
			wantSigAlg:    "pkcs1v15",
		},
		{
			name:          "rsa PKCS1v15 RS512",
			vaultKeyType:  "rsa-2048",
			priv:          rsaKey,
			algOverride:   jwa.RS512(),
			wantAlg:       jwa.RS512(),
			wantHashAlg:   "sha2-512",
			wantPrehashed: true,
			wantSigAlg:    "pkcs1v15",
		},
		{
			name:              "enterprise HSM managed_key ECDSA P-384",
			vaultKeyType:      "managed_key",
			priv:              p384Key,
			wantAlg:           jwa.ES384(),
			wantHashAlg:       "sha2-384",
			wantPrehashed:     true,
			wantMarshalingAlg: "asn1",
		},
		{
			name:           "enterprise HSM managed_key RSA",
			vaultKeyType:   "managed_key",
			priv:           rsaKey,
			wantAlg:        jwa.PS256(),
			wantHashAlg:    "sha2-256",
			wantPrehashed:  true,
			wantSigAlg:     "pss",
			wantSaltLength: "hash",
		},
		{
			name:          "enterprise HSM managed_key PEM Ed25519",
			vaultKeyType:  "managed_key",
			priv:          edPriv,
			rawEd25519Pub: false,
			wantAlg:       jwa.EdDSA(),
			wantPrehashed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeVaultServer(t, &fakeVaultServer{
				keyType:   tc.vaultKeyType,
				wantToken: "test-vault-token",
				versions: map[int]fakeKeyVersion{
					1: {priv: tc.priv, rawEd25519Pub: tc.rawEd25519Pub},
				},
			})

			client := newTestVaultClient(t, fake.server.URL, "test-vault-token", "")
			signer, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
				KeyName:   "buildkite-signing",
				Algorithm: tc.algOverride,
			})
			if err != nil {
				t.Fatalf("NewTransit() error = %v", err)
			}

			gotAlg, ok := signer.Algorithm()
			if !ok || gotAlg != tc.wantAlg {
				t.Fatalf("Algorithm() = (%v, %t), want (%v, true)", gotAlg, ok, tc.wantAlg)
			}

			wantKID := expectedThumbprint(t, tc.priv.Public())
			if got := signer.KeyID(); got != wantKID {
				t.Errorf("KeyID() = %q, want RFC 7638 thumbprint %q", got, wantKID)
			}

			// Sign two steps to confirm Public() is cached (GET /keys called once).
			steps := pipeline.Steps{
				&pipeline.CommandStep{Command: "echo first"},
				&pipeline.CommandStep{Command: "echo second"},
			}
			const repoURL = "https://github.com/buildkite/example.git"
			if err := signature.SignSteps(t.Context(), steps, signer, repoURL); err != nil {
				t.Fatalf("SignSteps() error = %v", err)
			}

			// Confirm wire parameters sent to Vault.
			if fake.lastSignReq.KeyVersion != 1 {
				t.Errorf("sign key_version = %d, want 1", fake.lastSignReq.KeyVersion)
			}
			if fake.lastSignReq.Prehashed != tc.wantPrehashed {
				t.Errorf("sign prehashed = %t, want %t", fake.lastSignReq.Prehashed, tc.wantPrehashed)
			}
			if fake.lastSignReq.HashAlgorithm != tc.wantHashAlg {
				t.Errorf("sign hash_algorithm = %q, want %q", fake.lastSignReq.HashAlgorithm, tc.wantHashAlg)
			}
			if fake.lastSignReq.MarshalingAlgorithm != tc.wantMarshalingAlg {
				t.Errorf("sign marshaling_algorithm = %q, want %q", fake.lastSignReq.MarshalingAlgorithm, tc.wantMarshalingAlg)
			}
			if fake.lastSignReq.SignatureAlgorithm != tc.wantSigAlg {
				t.Errorf("sign signature_algorithm = %q, want %q", fake.lastSignReq.SignatureAlgorithm, tc.wantSigAlg)
			}
			if fake.lastSignReq.SaltLength != tc.wantSaltLength {
				t.Errorf("sign salt_length = %q, want %q", fake.lastSignReq.SaltLength, tc.wantSaltLength)
			}

			// Public() must be cached: GET /keys should have been called exactly once.
			_ = signer.Public()
			if got := fake.getKeyCalls.Load(); got != 1 {
				t.Errorf("GET /keys calls = %d, want 1 (public key must be cached)", got)
			}
			if got := fake.signCalls.Load(); got != 2 {
				t.Errorf("sign calls = %d, want 2", got)
			}

			// Verify offline against a multi-key JWKS without touching Vault again.
			fake.server.Close()
			jwks := buildMultiKeyJWKS(t, jwkEntry{pub: tc.priv.Public(), alg: tc.wantAlg})
			for i, s := range steps {
				cmdStep := s.(*pipeline.CommandStep)
				if cmdStep.Signature == nil {
					t.Fatalf("step %d has nil signature", i)
				}
				msg, err := jws.ParseString(cmdStep.Signature.Value)
				if err != nil {
					t.Fatalf("jws.ParseString(step %d): %v", i, err)
				}
				if gotKID, _ := msg.Signatures()[0].ProtectedHeaders().KeyID(); gotKID != wantKID {
					t.Errorf("step %d protected kid = %q, want %q", i, gotKID, wantKID)
				}
				if err := signature.VerifyStep(t.Context(), cmdStep, jwks, repoURL); err != nil {
					t.Errorf("offline VerifyStep(step %d) error = %v", i, err)
				}
			}
		})
	}
}

func TestTransitMountsNamespaceAndReverseProxyPrefix(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		mountInput string
		wantMount  string
		pathPrefix string
		namespace  string
	}{
		{
			name:       "custom flat mount",
			mountInput: "transit-ci",
			wantMount:  "transit-ci",
		},
		{
			name:       "nested mount with leading and trailing slashes",
			mountInput: "/org/team/transit/",
			wantMount:  "org/team/transit",
		},
		{
			name:       "enterprise namespace and reverse proxy prefix",
			mountInput: "transit-prod",
			wantMount:  "transit-prod",
			pathPrefix: "/vault-proxy",
			namespace:  "admin/ci-team",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeVaultServer(t, &fakeVaultServer{
				keyType:       "ecdsa-p256",
				mount:         tc.wantMount,
				keyName:       "ci.signing-key_1",
				pathPrefix:    tc.pathPrefix,
				wantToken:     "ns-token",
				wantNamespace: tc.namespace,
				versions:      map[int]fakeKeyVersion{1: {priv: priv}},
			})

			client := newTestVaultClient(t, fake.server.URL+tc.pathPrefix, "ns-token", tc.namespace)
			signer, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
				KeyName: "ci.signing-key_1",
				Mount:   tc.mountInput,
			})
			if err != nil {
				t.Fatalf("NewTransit() error = %v", err)
			}
			if signer.Mount() != tc.wantMount {
				t.Errorf("Mount() = %q, want %q", signer.Mount(), tc.wantMount)
			}

			step := &pipeline.CommandStep{Command: "echo hello"}
			if err := signature.SignSteps(t.Context(), pipeline.Steps{step}, signer, "repo"); err != nil {
				t.Fatalf("SignSteps() error = %v", err)
			}
			jwks := buildMultiKeyJWKS(t, jwkEntry{pub: &priv.PublicKey, alg: jwa.ES256()})
			if err := signature.VerifyStep(t.Context(), step, jwks, "repo"); err != nil {
				t.Fatalf("VerifyStep() error = %v", err)
			}
		})
	}
}

func TestTransitPinnedVersionVsLatestVersion(t *testing.T) {
	t.Parallel()

	v1Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v2Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	fake := newFakeVaultServer(t, &fakeVaultServer{
		keyType:       "ecdsa-p256",
		wantToken:     "tok",
		latestVersion: 2,
		versions: map[int]fakeKeyVersion{
			1: {priv: v1Key},
			2: {priv: v2Key},
		},
	})

	// Combined JWKS containing both v1 and v2 public keys.
	jwks := buildMultiKeyJWKS(t,
		jwkEntry{pub: &v1Key.PublicKey, alg: jwa.ES256()},
		jwkEntry{pub: &v2Key.PublicKey, alg: jwa.ES256()},
	)

	client := newTestVaultClient(t, fake.server.URL, "tok", "")

	// Case 1: KeyVersion == 0 resolves and pins latest_version (2).
	latestSigner, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
		KeyName: "buildkite-signing",
	})
	if err != nil {
		t.Fatalf("NewTransit(latest) error = %v", err)
	}
	if latestSigner.KeyVersion() != 2 {
		t.Fatalf("KeyVersion() = %d, want 2", latestSigner.KeyVersion())
	}
	if latestSigner.KeyID() != expectedThumbprint(t, &v2Key.PublicKey) {
		t.Errorf("latestSigner.KeyID() = %q, want v2 thumbprint", latestSigner.KeyID())
	}

	stepV2 := &pipeline.CommandStep{Command: "echo v2"}
	if err := signature.SignSteps(t.Context(), pipeline.Steps{stepV2}, latestSigner, "repo"); err != nil {
		t.Fatalf("SignSteps(v2) error = %v", err)
	}
	if err := signature.VerifyStep(t.Context(), stepV2, jwks, "repo"); err != nil {
		t.Fatalf("VerifyStep(v2) error = %v", err)
	}

	// Case 2: Explicit KeyVersion == 1 pins v1 even though latest_version is 2.
	v1Signer, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
		KeyName:    "buildkite-signing",
		KeyVersion: 1,
	})
	if err != nil {
		t.Fatalf("NewTransit(v1) error = %v", err)
	}
	if v1Signer.KeyVersion() != 1 {
		t.Fatalf("KeyVersion() = %d, want 1", v1Signer.KeyVersion())
	}
	if v1Signer.KeyID() != expectedThumbprint(t, &v1Key.PublicKey) {
		t.Errorf("v1Signer.KeyID() = %q, want v1 thumbprint", v1Signer.KeyID())
	}
	if v1Signer.KeyID() == latestSigner.KeyID() {
		t.Fatal("v1 and v2 keys unexpectedly produced identical KeyID")
	}

	stepV1 := &pipeline.CommandStep{Command: "echo v1"}
	if err := signature.SignSteps(t.Context(), pipeline.Steps{stepV1}, v1Signer, "repo"); err != nil {
		t.Fatalf("SignSteps(v1) error = %v", err)
	}
	if err := signature.VerifyStep(t.Context(), stepV1, jwks, "repo"); err != nil {
		t.Fatalf("VerifyStep(v1) error = %v", err)
	}
}

func TestTransitTOCTOUVersionMismatchFailsClosed(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name                 string
		forceResponsePrefix  string
		forceResponseVersion int
	}{
		{
			name:                "response signature has wrong version prefix",
			forceResponsePrefix: "vault:v2:",
		},
		{
			name:                "response signature missing vault prefix",
			forceResponsePrefix: "unexpected:",
		},
		{
			name:                 "response key_version field mismatches pinned version",
			forceResponseVersion: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeVaultServer(t, &fakeVaultServer{
				keyType:              "ecdsa-p256",
				wantToken:            "tok",
				versions:             map[int]fakeKeyVersion{1: {priv: priv}},
				forceResponsePrefix:  tc.forceResponsePrefix,
				forceResponseVersion: tc.forceResponseVersion,
			})

			client := newTestVaultClient(t, fake.server.URL, "tok", "")
			signer, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
				KeyName: "buildkite-signing",
			})
			if err != nil {
				t.Fatalf("NewTransit() error = %v", err)
			}

			step := &pipeline.CommandStep{Command: "echo hello"}
			err = signature.SignSteps(t.Context(), pipeline.Steps{step}, signer, "repo")
			if err == nil {
				t.Fatalf("SignSteps() succeeded with signature %+v, want error", step.Signature)
			}
			if !errors.Is(err, vaultsigner.ErrKeyVersionMismatch) {
				t.Errorf("SignSteps() error = %v, want %v", err, vaultsigner.ErrKeyVersionMismatch)
			}
			if step.Signature != nil {
				t.Errorf("step.Signature = %+v, want nil on mismatch error", step.Signature)
			}
		})
	}
}

func TestNewTransitFromEnvTokenSourcesAndNamespace(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	clearVaultEnv := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"VAULT_ADDR", "VAULT_AGENT_ADDR", "VAULT_TOKEN", "VAULT_TOKEN_FILE", "VAULT_NAMESPACE",
			"VAULT_CACERT", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY",
			"VAULT_TLS_SERVER_NAME", "VAULT_SKIP_VERIFY", "VAULT_MAX_RETRIES",
		} {
			t.Setenv(k, "")
		}
		t.Setenv("VAULT_MAX_RETRIES", "0")
		t.Setenv("HOME", t.TempDir())
	}

	t.Run("VAULT_TOKEN_FILE", func(t *testing.T) {
		clearVaultEnv(t)
		fake := newFakeVaultServer(t, &fakeVaultServer{
			keyType:       "ecdsa-p256",
			wantToken:     "file-token-123",
			wantNamespace: "eng/ci",
			versions:      map[int]fakeKeyVersion{1: {priv: priv}},
		})

		tokenFile := filepath.Join(t.TempDir(), "vault-token")
		if err := os.WriteFile(tokenFile, []byte("  file-token-123\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("VAULT_ADDR", fake.server.URL)
		t.Setenv("VAULT_TOKEN_FILE", tokenFile)
		t.Setenv("VAULT_NAMESPACE", "eng/ci")

		signer, err := vaultsigner.NewTransitFromEnv(t.Context(), "buildkite-signing", "", 0)
		if err != nil {
			t.Fatalf("NewTransitFromEnv() error = %v", err)
		}
		step := &pipeline.CommandStep{Command: "echo ok"}
		if err := signature.SignSteps(t.Context(), pipeline.Steps{step}, signer, "repo"); err != nil {
			t.Fatalf("SignSteps() error = %v", err)
		}
	})

	t.Run("home dot vault-token fallback", func(t *testing.T) {
		clearVaultEnv(t)
		fake := newFakeVaultServer(t, &fakeVaultServer{
			keyType:   "ecdsa-p256",
			wantToken: "home-token-456",
			versions:  map[int]fakeKeyVersion{1: {priv: priv}},
		})

		homeDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(homeDir, ".vault-token"), []byte("home-token-456\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", homeDir)
		t.Setenv("VAULT_ADDR", fake.server.URL)

		signer, err := vaultsigner.NewTransitFromEnv(t.Context(), "buildkite-signing", "", 0)
		if err != nil {
			t.Fatalf("NewTransitFromEnv() error = %v", err)
		}
		step := &pipeline.CommandStep{Command: "echo ok"}
		if err := signature.SignSteps(t.Context(), pipeline.Steps{step}, signer, "repo"); err != nil {
			t.Fatalf("SignSteps() error = %v", err)
		}
	})

	t.Run("empty token allowed for Vault Agent proxy via VAULT_AGENT_ADDR", func(t *testing.T) {
		clearVaultEnv(t)
		fake := newFakeVaultServer(t, &fakeVaultServer{
			keyType:   "ecdsa-p256",
			wantToken: "",
			versions:  map[int]fakeKeyVersion{1: {priv: priv}},
		})

		t.Setenv("VAULT_AGENT_ADDR", fake.server.URL)

		signer, err := vaultsigner.NewTransitFromEnv(t.Context(), "buildkite-signing", "", 0)
		if err != nil {
			t.Fatalf("NewTransitFromEnv() error = %v", err)
		}
		step := &pipeline.CommandStep{Command: "echo ok"}
		if err := signature.SignSteps(t.Context(), pipeline.Steps{step}, signer, "repo"); err != nil {
			t.Fatalf("SignSteps() error = %v", err)
		}
	})

	t.Run("missing VAULT_ADDR and VAULT_AGENT_ADDR", func(t *testing.T) {
		clearVaultEnv(t)
		_, err := vaultsigner.NewTransitFromEnv(t.Context(), "buildkite-signing", "", 0)
		if !errors.Is(err, vaultsigner.ErrInvalidAddress) {
			t.Errorf("error = %v, want %v", err, vaultsigner.ErrInvalidAddress)
		}
	})

	t.Run("unreadable VAULT_TOKEN_FILE returns error", func(t *testing.T) {
		clearVaultEnv(t)
		t.Setenv("VAULT_ADDR", "http://127.0.0.1:8200")
		t.Setenv("VAULT_TOKEN_FILE", filepath.Join(t.TempDir(), "does-not-exist"))
		_, err := vaultsigner.NewTransitFromEnv(t.Context(), "buildkite-signing", "", 0)
		if err == nil {
			t.Fatal("expected error for missing VAULT_TOKEN_FILE")
		}
	})
}

func TestNewTransitFromEnvTLS(t *testing.T) {
	// Generate a test CA, server cert (with SAN "vault.internal" + 127.0.0.1),
	// and client cert for mTLS testing.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Vault CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "vault.internal"},
		DNSNames:     []string{"vault.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	cliKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "buildkite-uploader"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliKeyDER, err := x509.MarshalECPrivateKey(cliKey)
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	caCertPath := filepath.Join(tmpDir, "ca.pem")
	caDir := filepath.Join(tmpDir, "cadir")
	if err := os.Mkdir(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientCertPath := filepath.Join(tmpDir, "client.crt")
	clientKeyPath := filepath.Join(tmpDir, "client.key")

	for path, data := range map[string][]byte{
		caCertPath:                       caPEM,
		filepath.Join(caDir, "root.pem"): caPEM,
		clientCertPath:                   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}),
		clientKeyPath:                    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := encodeVaultPublicKey(&signingKey.PublicKey, false)
	if err != nil {
		t.Fatal(err)
	}

	clientCAs := x509.NewCertPool()
	clientCAs.AppendCertsFromPEM(caPEM)

	newTLSServer := func(requireClientCert bool) *httptest.Server {
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/transit/keys/tls-key" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]any{
						"name":             "tls-key",
						"type":             "ecdsa-p256",
						"supports_signing": true,
						"latest_version":   1,
						"keys":             map[string]any{"1": map[string]any{"public_key": pubPEM}},
					},
				})
				return
			}
			http.NotFound(w, r)
		}))
		clientAuth := tls.NoClientCert
		if requireClientCert {
			clientAuth = tls.RequireAndVerifyClientCert
		}
		ts.TLS = &tls.Config{
			Certificates: []tls.Certificate{srvTLSCert},
			ClientCAs:    clientCAs,
			ClientAuth:   clientAuth,
			MinVersion:   tls.VersionTLS12,
		}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}

	resetEnv := func(t *testing.T, addr string) {
		t.Helper()
		for _, k := range []string{
			"VAULT_AGENT_ADDR", "VAULT_TOKEN", "VAULT_TOKEN_FILE", "VAULT_NAMESPACE",
			"VAULT_CACERT", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY",
			"VAULT_TLS_SERVER_NAME", "VAULT_SKIP_VERIFY", "VAULT_MAX_RETRIES",
		} {
			t.Setenv(k, "")
		}
		t.Setenv("VAULT_MAX_RETRIES", "0")
		t.Setenv("HOME", t.TempDir())
		t.Setenv("VAULT_ADDR", addr)
	}

	t.Run("VAULT_CACERT + VAULT_TLS_SERVER_NAME + mTLS", func(t *testing.T) {
		ts := newTLSServer(true)
		resetEnv(t, ts.URL)
		t.Setenv("VAULT_CACERT", caCertPath)
		t.Setenv("VAULT_TLS_SERVER_NAME", "vault.internal")
		t.Setenv("VAULT_CLIENT_CERT", clientCertPath)
		t.Setenv("VAULT_CLIENT_KEY", clientKeyPath)

		signer, err := vaultsigner.NewTransitFromEnv(t.Context(), "tls-key", "", 0)
		if err != nil {
			t.Fatalf("NewTransitFromEnv() error = %v", err)
		}
		if signer.KeyVersion() != 1 {
			t.Errorf("KeyVersion() = %d, want 1", signer.KeyVersion())
		}
	})

	t.Run("VAULT_CAPATH", func(t *testing.T) {
		ts := newTLSServer(false)
		resetEnv(t, ts.URL)
		t.Setenv("VAULT_CAPATH", caDir)

		if _, err := vaultsigner.NewTransitFromEnv(t.Context(), "tls-key", "", 0); err != nil {
			t.Fatalf("NewTransitFromEnv() with VAULT_CAPATH error = %v", err)
		}
	})

	t.Run("VAULT_SKIP_VERIFY", func(t *testing.T) {
		ts := newTLSServer(false)
		resetEnv(t, ts.URL)
		t.Setenv("VAULT_SKIP_VERIFY", "true")

		if _, err := vaultsigner.NewTransitFromEnv(t.Context(), "tls-key", "", 0); err != nil {
			t.Fatalf("NewTransitFromEnv() with VAULT_SKIP_VERIFY error = %v", err)
		}
	})

	t.Run("mismatched client cert/key env fails", func(t *testing.T) {
		resetEnv(t, "https://127.0.0.1:8200")
		t.Setenv("VAULT_CLIENT_CERT", clientCertPath)
		if _, err := vaultsigner.NewTransitFromEnv(t.Context(), "tls-key", "", 0); err == nil {
			t.Fatal("expected error when VAULT_CLIENT_CERT is set without VAULT_CLIENT_KEY")
		}
	})

	t.Run("invalid VAULT_SKIP_VERIFY fails", func(t *testing.T) {
		resetEnv(t, "https://127.0.0.1:8200")
		t.Setenv("VAULT_SKIP_VERIFY", "not-a-bool")
		if _, err := vaultsigner.NewTransitFromEnv(t.Context(), "tls-key", "", 0); err == nil {
			t.Fatal("expected error for invalid VAULT_SKIP_VERIFY")
		}
	})
}

func TestValidateKeyConfigAndErrorHandling(t *testing.T) {
	t.Parallel()

	invalidKeys := []struct {
		name      string
		keyName   string
		wantSub   string
		wantError error
	}{
		{"empty", "", "", vaultsigner.ErrInvalidKeyName},
		{"mount slash", "transit/my-key", "--signing-vault-transit-mount", vaultsigner.ErrInvalidKeyName},
		{"version colon", "my-key:v2", "--signing-vault-transit-key-version", vaultsigner.ErrInvalidKeyName},
		{"hashivault scheme", "hashivault://my-key", "--signing-vault-transit-mount", vaultsigner.ErrInvalidKeyName},
		{"leading hyphen", "-bad-key", "alphanumeric", vaultsigner.ErrInvalidKeyName},
		{"trailing period", "bad-key.", "alphanumeric", vaultsigner.ErrInvalidKeyName},
	}
	for _, tc := range invalidKeys {
		t.Run("key/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := vaultsigner.ValidateKeyConfig(tc.keyName, "transit", 0)
			if !errors.Is(err, tc.wantError) {
				t.Fatalf("ValidateKeyConfig(%q) error = %v, want %v", tc.keyName, err, tc.wantError)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}

	t.Run("invalid mounts", func(t *testing.T) {
		t.Parallel()
		for _, m := range []string{"/", "a//b", "../transit", "transit/../secret", "transit?x=1"} {
			if _, err := vaultsigner.ValidateKeyConfig("my-key", m, 0); !errors.Is(err, vaultsigner.ErrInvalidMount) {
				t.Errorf("ValidateKeyConfig(mount=%q) error = %v, want %v", m, err, vaultsigner.ErrInvalidMount)
			}
		}
	})

	t.Run("negative key version", func(t *testing.T) {
		t.Parallel()
		if _, err := vaultsigner.ValidateKeyConfig("my-key", "transit", -1); !errors.Is(err, vaultsigner.ErrInvalidKeyVersion) {
			t.Errorf("ValidateKeyConfig(version=-1) error = %v, want %v", err, vaultsigner.ErrInvalidKeyVersion)
		}
	})

	t.Run("symmetric key supports_signing false", func(t *testing.T) {
		t.Parallel()
		// Vault returns integer creation timestamps (not objects) in `keys` for
		// symmetric keys like aes256-gcm96. Verify we return ErrUnsupportedKey cleanly.
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":             "sym-key",
					"type":             "aes256-gcm96",
					"supports_signing": false,
					"latest_version":   1,
					"keys":             map[string]any{"1": 1700000000},
				},
			})
		}))
		defer ts.Close()

		client := newTestVaultClient(t, ts.URL, "", "")
		_, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
			KeyName: "sym-key",
		})
		if !errors.Is(err, vaultsigner.ErrUnsupportedKey) {
			t.Errorf("NewTransit(symmetric) error = %v, want %v", err, vaultsigner.ErrUnsupportedKey)
		}
	})

	t.Run("key not found 404", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{}})
		}))
		defer ts.Close()

		client := newTestVaultClient(t, ts.URL, "", "")
		_, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
			KeyName: "missing-key",
		})
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("NewTransit(404) error = %v, want not found error", err)
		}
	})

	t.Run("HTTP 403 vault error propagation", func(t *testing.T) {
		t.Parallel()
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"permission denied"}})
		}))
		defer ts.Close()

		client := newTestVaultClient(t, ts.URL, "bad-token", "")
		_, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
			KeyName: "secret-key",
		})
		if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("NewTransit(403) error = %v, want 403 permission denied", err)
		}
		if strings.Contains(err.Error(), "bad-token") {
			t.Errorf("error leaked Vault token: %v", err)
		}
	})

	t.Run("retries transient 503 via vault/api retryablehttp", func(t *testing.T) {
		t.Parallel()
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubPEM, err := encodeVaultPublicKey(&priv.PublicKey, false)
		if err != nil {
			t.Fatal(err)
		}
		var attempts atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"vault is sealed"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"name":             "retry-key",
					"type":             "ecdsa-p256",
					"supports_signing": true,
					"latest_version":   1,
					"keys":             map[string]any{"1": map[string]any{"public_key": pubPEM}},
				},
			})
		}))
		defer ts.Close()

		cfg := vaultapi.DefaultConfig()
		cfg.Address = ts.URL
		cfg.MaxRetries = 2
		cfg.MinRetryWait = 10 * time.Millisecond
		cfg.MaxRetryWait = 20 * time.Millisecond
		client, err := vaultapi.NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}

		signer, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
			KeyName: "retry-key",
		})
		if err != nil {
			t.Fatalf("NewTransit() error = %v, want retry to succeed", err)
		}
		if signer.KeyVersion() != 1 {
			t.Errorf("KeyVersion() = %d, want 1", signer.KeyVersion())
		}
		if got := attempts.Load(); got != 2 {
			t.Errorf("attempts = %d, want 2", got)
		}
	})
}

func TestTransitVaultDevIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping Vault dev integration test in short mode")
	}
	vaultBin, err := exec.LookPath("vault")
	if err != nil {
		t.Skip("vault binary not found on PATH; skipping real Vault integration test")
	}

	// Pick a free loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	const rootToken = "dev-integration-token"
	vaultURL := "http://" + addr

	cmd := exec.CommandContext(t.Context(), vaultBin, "server", "-dev",
		"-dev-root-token-id="+rootToken,
		"-dev-listen-address="+addr,
		"-dev-no-store-token",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting vault server -dev: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	// Wait for Vault health endpoint.
	httpClient := &http.Client{Timeout: 2 * time.Second}
	ready := false
	for range 50 {
		resp, err := httpClient.Get(vaultURL + "/v1/sys/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("vault server -dev did not become ready in time")
	}

	vaultCLI := func(args ...string) {
		t.Helper()
		c := exec.CommandContext(t.Context(), vaultBin, args...)
		c.Env = append(os.Environ(), "VAULT_ADDR="+vaultURL, "VAULT_TOKEN="+rootToken)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("vault %v failed: %v\n%s", args, err, out)
		}
	}

	const customMount = "ci/transit-bk"
	vaultCLI("secrets", "enable", "-path="+customMount, "transit")

	client := newTestVaultClient(t, vaultURL, rootToken, "")

	keyCases := []struct {
		name      string
		vaultType string
		alg       jwa.KeyAlgorithm
		wantAlg   jwa.KeyAlgorithm
	}{
		{"ecdsa-p256", "ecdsa-p256", nil, jwa.ES256()},
		{"ecdsa-p384", "ecdsa-p384", nil, jwa.ES384()},
		{"ecdsa-p521", "ecdsa-p521", nil, jwa.ES512()},
		{"ed25519", "ed25519", nil, jwa.EdDSA()},
		{"rsa-2048-pss", "rsa-2048", nil, jwa.PS256()},
		{"rsa-2048-pkcs1v15", "rsa-2048", jwa.RS256(), jwa.RS256()},
	}

	for _, tc := range keyCases {
		t.Run(tc.name, func(t *testing.T) {
			keyName := "bk-" + tc.name
			vaultCLI("write", "-f", customMount+"/keys/"+keyName, "type="+tc.vaultType)

			// Sign with v1 (resolved via latest_version).
			s1, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
				KeyName:   keyName,
				Mount:     customMount,
				Algorithm: tc.alg,
			})
			if err != nil {
				t.Fatalf("NewTransit(v1) error = %v", err)
			}
			if s1.KeyVersion() != 1 {
				t.Fatalf("s1.KeyVersion() = %d, want 1", s1.KeyVersion())
			}

			stepV1 := &pipeline.CommandStep{Command: "echo v1"}
			if err := signature.SignSteps(t.Context(), pipeline.Steps{stepV1}, s1, "repo"); err != nil {
				t.Fatalf("SignSteps(v1) error = %v", err)
			}

			// Rotate key in Vault (v1 -> v2).
			vaultCLI("write", "-f", customMount+"/keys/"+keyName+"/rotate")

			// Existing v1 signer stays pinned to v1 and continues signing with v1.
			stepV1AfterRotate := &pipeline.CommandStep{Command: "echo still-v1"}
			if err := signature.SignSteps(t.Context(), pipeline.Steps{stepV1AfterRotate}, s1, "repo"); err != nil {
				t.Fatalf("SignSteps(v1 after rotate) error = %v", err)
			}

			// New signer resolves latest_version == 2.
			s2, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
				KeyName:   keyName,
				Mount:     customMount,
				Algorithm: tc.alg,
			})
			if err != nil {
				t.Fatalf("NewTransit(v2) error = %v", err)
			}
			if s2.KeyVersion() != 2 {
				t.Fatalf("s2.KeyVersion() = %d, want 2", s2.KeyVersion())
			}
			if s1.KeyID() == s2.KeyID() {
				t.Fatalf("v1 and v2 produced same KeyID %q", s1.KeyID())
			}

			stepV2 := &pipeline.CommandStep{Command: "echo v2"}
			if err := signature.SignSteps(t.Context(), pipeline.Steps{stepV2}, s2, "repo"); err != nil {
				t.Fatalf("SignSteps(v2) error = %v", err)
			}

			// Explicit version pinning back to v1 also works.
			s1Pinned, err := vaultsigner.NewTransit(t.Context(), client, vaultsigner.Config{
				KeyName:    keyName,
				Mount:      customMount,
				KeyVersion: 1,
				Algorithm:  tc.alg,
			})
			if err != nil {
				t.Fatalf("NewTransit(pinned v1) error = %v", err)
			}
			if s1Pinned.KeyID() != s1.KeyID() {
				t.Errorf("pinned v1 KeyID = %q, want %q", s1Pinned.KeyID(), s1.KeyID())
			}

			// Build combined offline JWKS with both v1 and v2 public keys and verify all steps.
			jwks := buildMultiKeyJWKS(t,
				jwkEntry{pub: s1.Public(), alg: tc.wantAlg},
				jwkEntry{pub: s2.Public(), alg: tc.wantAlg},
			)
			for label, step := range map[string]*pipeline.CommandStep{
				"v1":              stepV1,
				"v1-after-rotate": stepV1AfterRotate,
				"v2":              stepV2,
			} {
				if err := signature.VerifyStep(t.Context(), step, jwks, "repo"); err != nil {
					t.Errorf("offline VerifyStep(%s) error = %v", label, err)
				}
			}
		})
	}
}
