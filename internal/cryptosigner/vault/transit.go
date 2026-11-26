package vaultsigner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/buildkite/go-pipeline/signature"
	vaultapi "github.com/hashicorp/vault/api"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

// DefaultMount is the default HashiCorp Vault Transit secrets engine mount path.
const DefaultMount = "transit"

var (
	ErrInvalidAddress     = errors.New("invalid Vault address")
	ErrInvalidKeyName     = errors.New("invalid Vault Transit key name")
	ErrInvalidMount       = errors.New("invalid Vault Transit mount path")
	ErrInvalidKeyVersion  = errors.New("invalid Vault Transit key version")
	ErrUnsupportedKey     = errors.New("unsupported Vault Transit key")
	ErrKeyVersionMismatch = errors.New("vault transit key version mismatch")

	// Matches HashiCorp Vault / OpenBao Transit GenericNameRegex:
	// must start and end with [0-9A-Za-z_] and contain only [0-9A-Za-z_.-].
	validKeyNameRe = regexp.MustCompile(`^\w(([\w-.]+)?\w)?$`)
)

// Compile-time interface assertions.
var (
	_ crypto.Signer = (*Transit)(nil)
	_ signature.Key = (*Transit)(nil)
)

// Config holds Transit key configuration for creating a Vault Transit signer.
type Config struct {
	// KeyName is the Transit key name (required). Must be a bare key name
	// without a mount path, scheme, or version suffix.
	KeyName string

	// Mount is the Transit secrets engine mount path. Defaults to "transit".
	// Supports flat ("transit-ci") and nested ("team/subteam/transit") mounts.
	Mount string

	// KeyVersion optionally pins a specific Transit key version (>= 1).
	// When 0, NewTransit resolves and pins the key's latest_version at init time.
	KeyVersion int

	// Algorithm optionally overrides the JWA algorithm for RSA keys (e.g. RS256,
	// RS384, RS512, PS256, PS384, PS512). Defaults to PS256 for RSA keys.
	// For ECDSA and Ed25519 keys, the algorithm is derived from the public key.
	Algorithm jwa.KeyAlgorithm
}

// ValidateKeyConfig validates the Vault Transit key name, mount path, and key
// version without making any network requests. It returns the normalized mount path.
func ValidateKeyConfig(keyName, mount string, keyVersion int) (string, error) {
	if keyName == "" {
		return "", ErrInvalidKeyName
	}
	if strings.Contains(keyName, "://") || strings.Contains(keyName, "/") || strings.Contains(keyName, ":") {
		return "", fmt.Errorf("%w %q: must be a bare Vault Transit key name without a scheme, mount path, or version; use --signing-vault-transit-mount for custom mounts and --signing-vault-transit-key-version for version pinning", ErrInvalidKeyName, keyName)
	}
	if !validKeyNameRe.MatchString(keyName) {
		return "", fmt.Errorf("%w %q: must start and end with an alphanumeric character or underscore and contain only letters, digits, underscores, hyphens, and periods", ErrInvalidKeyName, keyName)
	}

	normalizedMount, err := normalizeMount(mount)
	if err != nil {
		return "", err
	}

	if keyVersion < 0 {
		return "", fmt.Errorf("%w %d: must be >= 0", ErrInvalidKeyVersion, keyVersion)
	}

	return normalizedMount, nil
}

func normalizeMount(mount string) (string, error) {
	if mount == "" {
		return DefaultMount, nil
	}
	trimmed := strings.Trim(mount, "/")
	if trimmed == "" {
		return "", fmt.Errorf("%w %q: mount path cannot be empty", ErrInvalidMount, mount)
	}
	if strings.ContainsAny(trimmed, "?#") {
		return "", fmt.Errorf("%w %q: mount path must not contain query or fragment characters", ErrInvalidMount, mount)
	}
	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w %q: invalid path segment %q", ErrInvalidMount, mount, seg)
		}
	}
	return trimmed, nil
}

// NewClientFromEnv constructs a HashiCorp Vault API client configured from
// standard VAULT_* environment variables (via api.DefaultConfig / ReadEnvironment),
// adding support for VAULT_TOKEN_FILE and ~/.vault-token when VAULT_TOKEN is unset.
// An empty token is permitted for local Vault Agent auto-auth proxies.
func NewClientFromEnv() (*vaultapi.Client, error) {
	if strings.TrimSpace(os.Getenv(vaultapi.EnvVaultAddress)) == "" &&
		strings.TrimSpace(os.Getenv(vaultapi.EnvVaultAgentAddr)) == "" {
		return nil, fmt.Errorf("%w: VAULT_ADDR or VAULT_AGENT_ADDR environment variable is not set", ErrInvalidAddress)
	}

	cfg := vaultapi.DefaultConfig()
	if cfg.Error != nil {
		return nil, fmt.Errorf("failed to configure Vault client from environment: %w", cfg.Error)
	}

	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create Vault client: %w", err)
	}

	if client.Token() == "" {
		token, err := loadFallbackToken()
		if err != nil {
			return nil, err
		}
		if token != "" {
			client.SetToken(token)
		}
	}

	return client, nil
}

// NewTransitFromEnv creates a Vault Transit signer using standard VAULT_*
// environment variables (plus VAULT_TOKEN_FILE and ~/.vault-token fallback).
func NewTransitFromEnv(ctx context.Context, keyName, mount string, keyVersion int) (*Transit, error) {
	if _, err := ValidateKeyConfig(keyName, mount, keyVersion); err != nil {
		return nil, err
	}

	client, err := NewClientFromEnv()
	if err != nil {
		return nil, err
	}

	return NewTransit(ctx, client, Config{
		KeyName:    keyName,
		Mount:      mount,
		KeyVersion: keyVersion,
	})
}

func loadFallbackToken() (string, error) {
	if tokenFile := strings.TrimSpace(os.Getenv("VAULT_TOKEN_FILE")); tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", fmt.Errorf("failed to read VAULT_TOKEN_FILE %q: %w", tokenFile, err)
		}
		return strings.TrimSpace(string(data)), nil
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", nil
	}
	tokenPath := filepath.Join(home, ".vault-token")
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("failed to read %q: %w", tokenPath, err)
	}
	return strings.TrimSpace(string(data)), nil
}

// Transit is a crypto.Signer and signature.Key backed by HashiCorp Vault's
// Transit secrets engine.
type Transit struct {
	ctx    context.Context
	client *vaultapi.Client

	mount      string
	keyName    string
	keyVersion int

	pubKey  crypto.PublicKey
	kid     string
	jwaAlg  jwa.KeyAlgorithm
	hashAlg crypto.Hash
}

// NewTransit initializes a Vault Transit signer by fetching key metadata from
// GET /v1/<mount>/keys/<key>, validating that the key supports signing, pinning
// the key version, parsing and caching the public key, and computing its
// RFC 7638 JWK SHA-256 thumbprint as the key ID.
func NewTransit(ctx context.Context, client *vaultapi.Client, cfg Config) (*Transit, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		return nil, errors.New("vault client is required")
	}

	mount, err := ValidateKeyConfig(cfg.KeyName, cfg.Mount, cfg.KeyVersion)
	if err != nil {
		return nil, err
	}

	t := &Transit{
		ctx:     ctx,
		client:  client,
		mount:   mount,
		keyName: cfg.KeyName,
	}

	secret, err := client.Logical().ReadWithContext(ctx, t.transitPath("keys"))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch Vault Transit key %q metadata: %w", cfg.KeyName, err)
	}
	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("vault transit key %q not found at mount %q", cfg.KeyName, mount)
	}

	supportsSigning, _ := secret.Data["supports_signing"].(bool)
	keyType, _ := secret.Data["type"].(string)
	if !supportsSigning {
		return nil, fmt.Errorf("%w: Vault Transit key %q (type %q) does not support signing", ErrUnsupportedKey, cfg.KeyName, keyType)
	}

	version := cfg.KeyVersion
	if version == 0 {
		latest, ok := parseJSONInt(secret.Data["latest_version"])
		if !ok || latest < 1 {
			return nil, fmt.Errorf("%w: Vault Transit key %q returned invalid latest_version %v", ErrInvalidKeyVersion, cfg.KeyName, secret.Data["latest_version"])
		}
		version = latest
	}

	keysMap, ok := secret.Data["keys"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("vault transit key %q metadata missing keys map", cfg.KeyName)
	}
	rawVersion, ok := keysMap[strconv.Itoa(version)]
	if !ok {
		return nil, fmt.Errorf("%w: Vault Transit key %q version %d not found", ErrInvalidKeyVersion, cfg.KeyName, version)
	}
	versionMap, ok := rawVersion.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("failed to parse Vault Transit key %q version %d metadata", cfg.KeyName, version)
	}
	rawPubKey, _ := versionMap["public_key"].(string)

	pubKey, err := parsePublicKey(rawPubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse Vault Transit key %q version %d public key: %w", cfg.KeyName, version, err)
	}

	jwaAlg, hashAlg, err := resolveKeyAlgorithm(pubKey, cfg.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("resolving algorithm for Vault Transit key %q version %d: %w", cfg.KeyName, version, err)
	}

	kid, err := computeJWKThumbprint(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to compute JWK thumbprint for Vault Transit key %q version %d: %w", cfg.KeyName, version, err)
	}

	t.keyVersion = version
	t.pubKey = pubKey
	t.kid = kid
	t.jwaAlg = jwaAlg
	t.hashAlg = hashAlg

	return t, nil
}

// Public returns the cached public key for the pinned Transit key version.
func (t *Transit) Public() crypto.PublicKey {
	return t.pubKey
}

// KeyID returns the RFC 7638 JWK SHA-256 thumbprint for the pinned key version.
func (t *Transit) KeyID() string {
	return t.kid
}

// Algorithm returns the JWA key algorithm for the pinned key.
func (t *Transit) Algorithm() (jwa.KeyAlgorithm, bool) {
	return t.jwaAlg, true
}

// Mount returns the normalized Vault Transit mount path.
func (t *Transit) Mount() string {
	return t.mount
}

// KeyName returns the Vault Transit key name.
func (t *Transit) KeyName() string {
	return t.keyName
}

// KeyVersion returns the pinned Vault Transit key version.
func (t *Transit) KeyVersion() int {
	return t.keyVersion
}

// Sign signs digest (or raw message for Ed25519) via /v1/<mount>/sign/<key>
// using the pinned key version.
func (t *Transit) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	reqPayload, err := t.buildSignRequest(digest, opts)
	if err != nil {
		return nil, err
	}

	secret, err := t.client.Logical().WriteWithContext(t.ctx, t.transitPath("sign"), reqPayload)
	if err != nil {
		return nil, fmt.Errorf("failed to sign via Vault Transit: %w", err)
	}
	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("vault transit returned empty response signing with key %q", t.keyName)
	}

	sigStr, _ := secret.Data["signature"].(string)
	wantPrefix := fmt.Sprintf("vault:v%d:", t.keyVersion)
	sigB64, ok := strings.CutPrefix(sigStr, wantPrefix)
	if !ok {
		return nil, fmt.Errorf("%w: Vault Transit returned signature without expected prefix %q for key %q", ErrKeyVersionMismatch, wantPrefix, t.keyName)
	}
	if respVer, hasVer := parseJSONInt(secret.Data["key_version"]); hasVer && respVer != 0 && respVer != t.keyVersion {
		return nil, fmt.Errorf("%w: Vault Transit signed with key_version %d, expected %d for key %q", ErrKeyVersionMismatch, respVer, t.keyVersion, t.keyName)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Vault Transit signature base64: %w", err)
	}

	return sigBytes, nil
}

func (t *Transit) buildSignRequest(digest []byte, opts crypto.SignerOpts) (map[string]any, error) {
	req := map[string]any{
		"input":       base64.StdEncoding.EncodeToString(digest),
		"key_version": t.keyVersion,
	}

	switch t.pubKey.(type) {
	case *ecdsa.PublicKey:
		hashFunc := t.hashAlg
		if opts != nil && opts.HashFunc() != 0 {
			hashFunc = opts.HashFunc()
		}
		vaultHash, err := vaultHashAlgorithm(hashFunc)
		if err != nil {
			return nil, err
		}
		if len(digest) != hashFunc.Size() {
			return nil, fmt.Errorf("unexpected digest length %d for %v (want %d)", len(digest), hashFunc, hashFunc.Size())
		}
		req["hash_algorithm"] = vaultHash
		req["prehashed"] = true
		// lestrrat-go/dsig expects ASN.1 DER from crypto.Signer for ECDSA and
		// converts to RFC 7515 r||s itself.
		req["marshaling_algorithm"] = "asn1"
		return req, nil

	case ed25519.PublicKey:
		if opts != nil && opts.HashFunc() != crypto.Hash(0) {
			return nil, fmt.Errorf("Ed25519 signing requires unhashed input (got hash %v)", opts.HashFunc())
		}
		req["prehashed"] = false
		return req, nil

	case *rsa.PublicKey:
		if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
			hashFunc := t.hashAlg
			if pssOpts.HashFunc() != 0 {
				hashFunc = pssOpts.HashFunc()
			}
			vaultHash, err := vaultHashAlgorithm(hashFunc)
			if err != nil {
				return nil, err
			}
			if len(digest) != hashFunc.Size() {
				return nil, fmt.Errorf("unexpected digest length %d for %v (want %d)", len(digest), hashFunc, hashFunc.Size())
			}
			var saltLen string
			switch pssOpts.SaltLength {
			case rsa.PSSSaltLengthEqualsHash:
				saltLen = "hash"
			case rsa.PSSSaltLengthAuto:
				saltLen = "auto"
			default:
				return nil, fmt.Errorf("unsupported RSA-PSS salt length %d; Vault Transit supports auto or hash", pssOpts.SaltLength)
			}
			req["hash_algorithm"] = vaultHash
			req["prehashed"] = true
			req["signature_algorithm"] = "pss"
			req["salt_length"] = saltLen
			return req, nil
		}

		hashFunc := t.hashAlg
		if opts != nil && opts.HashFunc() != 0 {
			hashFunc = opts.HashFunc()
		}
		vaultHash, err := vaultHashAlgorithm(hashFunc)
		if err != nil {
			return nil, err
		}
		if len(digest) != hashFunc.Size() {
			return nil, fmt.Errorf("unexpected digest length %d for %v (want %d)", len(digest), hashFunc, hashFunc.Size())
		}
		req["hash_algorithm"] = vaultHash
		req["prehashed"] = true
		req["signature_algorithm"] = "pkcs1v15"
		return req, nil

	default:
		return nil, fmt.Errorf("%w: unsupported public key type %T", ErrUnsupportedKey, t.pubKey)
	}
}

func (t *Transit) transitPath(action string) string {
	mountSegs := strings.Split(t.mount, "/")
	escapedMount := make([]string, len(mountSegs))
	for i, seg := range mountSegs {
		escapedMount[i] = url.PathEscape(seg)
	}
	return fmt.Sprintf("%s/%s/%s", strings.Join(escapedMount, "/"), action, url.PathEscape(t.keyName))
}

func parseJSONInt(v any) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return int(i), true
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	default:
		return 0, false
	}
}

func parsePublicKey(raw string) (crypto.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty public key")
	}

	// PEM-encoded PKIX SubjectPublicKeyInfo (ECDSA, RSA, HSM managed_key, or PKIX Ed25519).
	if block, _ := pem.Decode([]byte(trimmed)); block != nil {
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKIX public key: %w", err)
		}
		return pub, nil
	}

	// Vault Transit returns Ed25519 public keys as raw 32-byte standard base64.
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key as PEM or base64: %w", err)
	}
	if len(decoded) == ed25519.PublicKeySize {
		return ed25519.PublicKey(decoded), nil
	}
	if pub, err := x509.ParsePKIXPublicKey(decoded); err == nil {
		return pub, nil
	}
	return nil, fmt.Errorf("unsupported raw public key length %d", len(decoded))
}

func resolveKeyAlgorithm(pubKey crypto.PublicKey, override jwa.KeyAlgorithm) (jwa.KeyAlgorithm, crypto.Hash, error) {
	switch k := pubKey.(type) {
	case *ecdsa.PublicKey:
		var alg jwa.KeyAlgorithm
		var h crypto.Hash
		switch k.Curve {
		case elliptic.P256():
			alg, h = jwa.ES256(), crypto.SHA256
		case elliptic.P384():
			alg, h = jwa.ES384(), crypto.SHA384
		case elliptic.P521():
			alg, h = jwa.ES512(), crypto.SHA512
		default:
			return nil, 0, fmt.Errorf("%w: unsupported ECDSA curve %v", ErrUnsupportedKey, k.Curve.Params().Name)
		}
		if override != nil && override != alg {
			return nil, 0, fmt.Errorf("%w: algorithm %s is incompatible with ECDSA curve %s", ErrUnsupportedKey, override.String(), k.Curve.Params().Name)
		}
		return alg, h, nil

	case ed25519.PublicKey:
		if override != nil && override != jwa.EdDSA() {
			return nil, 0, fmt.Errorf("%w: algorithm %s is incompatible with Ed25519 key", ErrUnsupportedKey, override.String())
		}
		return jwa.EdDSA(), crypto.Hash(0), nil

	case *rsa.PublicKey:
		if override == nil {
			return jwa.PS256(), crypto.SHA256, nil
		}
		switch override {
		case jwa.RS256(), jwa.PS256():
			return override, crypto.SHA256, nil
		case jwa.RS384(), jwa.PS384():
			return override, crypto.SHA384, nil
		case jwa.RS512(), jwa.PS512():
			return override, crypto.SHA512, nil
		default:
			return nil, 0, fmt.Errorf("%w: unsupported RSA JWA algorithm %s", ErrUnsupportedKey, override.String())
		}

	default:
		return nil, 0, fmt.Errorf("%w: unsupported public key type %T", ErrUnsupportedKey, pubKey)
	}
}

func vaultHashAlgorithm(h crypto.Hash) (string, error) {
	switch h {
	case crypto.SHA256:
		return "sha2-256", nil
	case crypto.SHA384:
		return "sha2-384", nil
	case crypto.SHA512:
		return "sha2-512", nil
	default:
		return "", fmt.Errorf("unsupported hash algorithm: %v", h)
	}
}

func computeJWKThumbprint(pubKey crypto.PublicKey) (string, error) {
	jwkKey, err := jwk.Import(pubKey)
	if err != nil {
		return "", fmt.Errorf("failed to import public key as JWK: %w", err)
	}
	if err := jwk.AssignKeyID(jwkKey); err != nil {
		return "", fmt.Errorf("failed to assign JWK key ID: %w", err)
	}
	kid, ok := jwkKey.KeyID()
	if !ok || kid == "" {
		return "", errors.New("computed empty JWK key ID")
	}
	return kid, nil
}
