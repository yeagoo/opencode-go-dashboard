// Package security provides AEAD secret encryption for upstream API keys,
// keyed HMAC digests for downstream gateway tokens, and session key hashing.
package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

const cipherPrefixV1 = "v1:"

var (
	ErrNotInitialized = errors.New("security manager is not initialized")
	ErrInvalidSecret  = errors.New("invalid encrypted secret payload")
)

// Manager encapsulates encryption and HMAC keys for credential protection.
type Manager struct {
	aead            cipher.AEAD
	keyHashPepper   []byte
	tokenPepper     []byte
	sessionPepper   []byte
	derivedFromJWT  bool
}

var (
	defaultMu  sync.RWMutex
	defaultMgr *Manager
)

// Init initializes the package-level default security manager from configuration.
// If dataEncKey or tokenPepper is omitted, keys are domain-separated from jwtSecret
// and result.DerivedFromJWT is true so callers can emit a startup notice.
type InitResult struct {
	DerivedEncKeyFromJWT bool
	DerivedPepperFromJWT bool
}

func Init(dataEncKey, tokenPepper, jwtSecret string) (InitResult, error) {
	mgr, res, err := NewManager(dataEncKey, tokenPepper, jwtSecret)
	if err != nil {
		return InitResult{}, err
	}
	defaultMu.Lock()
	defaultMgr = mgr
	defaultMu.Unlock()
	return res, nil
}

// NewManager builds a Manager from explicit key materials or JWT secret derivation.
func NewManager(dataEncKey, tokenPepper, jwtSecret string) (*Manager, InitResult, error) {
	var res InitResult

	encKey, err := resolveAES256Key(dataEncKey)
	if err != nil && strings.TrimSpace(dataEncKey) != "" {
		return nil, res, fmt.Errorf("DATA_ENCRYPTION_KEY: %w", err)
	}
	if len(encKey) == 0 {
		if len(strings.TrimSpace(jwtSecret)) < 16 {
			return nil, res, errors.New("cannot derive encryption key: JWT_SECRET must be at least 16 characters")
		}
		encKey = deriveSubkey(jwtSecret, "opencode-go-dashboard:aes-gcm-v1")
		res.DerivedEncKeyFromJWT = true
	}

	tokPepperBytes, err := resolvePepper(tokenPepper)
	if err != nil && strings.TrimSpace(tokenPepper) != "" {
		return nil, res, fmt.Errorf("TOKEN_PEPPER: %w", err)
	}
	if len(tokPepperBytes) == 0 {
		if len(strings.TrimSpace(jwtSecret)) < 16 {
			return nil, res, errors.New("cannot derive token pepper: JWT_SECRET must be at least 16 characters")
		}
		tokPepperBytes = deriveSubkey(jwtSecret, "opencode-go-dashboard:token-hmac-v1")
		res.DerivedPepperFromJWT = true
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, res, fmt.Errorf("create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, res, fmt.Errorf("create gcm: %w", err)
	}

	keyHashPepper := hmacSHA256Raw(encKey, "opencode-go-dashboard:key-hash-v1")
	sessPepper := hmacSHA256Raw(tokPepperBytes, "opencode-go-dashboard:session-hmac-v1")

	return &Manager{
		aead:           aead,
		keyHashPepper:  keyHashPepper,
		tokenPepper:    tokPepperBytes,
		sessionPepper:  sessPepper,
		derivedFromJWT: res.DerivedEncKeyFromJWT || res.DerivedPepperFromJWT,
	}, res, nil
}

func resolveAES256Key(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if len(s) < 16 {
		return nil, errors.New("must be a 64-char hex key, 32-byte base64 key, or passphrase >= 16 characters")
	}
	sum := sha256.Sum256([]byte("opencode-go-dashboard:passphrase-v1:" + s))
	return sum[:], nil
}

func resolvePepper(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if len(s) < 16 {
		return nil, errors.New("must be at least 16 characters")
	}
	sum := sha256.Sum256([]byte("opencode-go-dashboard:pepper-v1:" + s))
	return sum[:], nil
}

func deriveSubkey(secret, domain string) []byte {
	return hmacSHA256Raw([]byte(secret), domain)
}

func hmacSHA256Raw(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func getDefault() (*Manager, error) {
	defaultMu.RLock()
	m := defaultMgr
	defaultMu.RUnlock()
	if m == nil {
		return nil, ErrNotInitialized
	}
	return m, nil
}

// IsInitialized returns true if the default security manager has been initialized.
func IsInitialized() bool {
	defaultMu.RLock()
	ok := defaultMgr != nil
	defaultMu.RUnlock()
	return ok
}

// EncryptSecret encrypts a plaintext upstream secret using the default manager.
func EncryptSecret(plaintext string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.EncryptSecret(plaintext)
}

// DecryptSecret decrypts an encrypted upstream secret using the default manager.
func DecryptSecret(ciphertext string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.DecryptSecret(ciphertext)
}

// HashKey computes a keyed HMAC-SHA256 hex digest of an upstream credential value.
func HashKey(plaintext string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.HashKey(plaintext), nil
}

// HashToken computes an irreversible HMAC-SHA256 hex digest of a downstream gateway token.
func HashToken(plaintext string) (string, error) {
	m, err := getDefault()
	if err != nil {
		return "", err
	}
	return m.HashToken(plaintext), nil
}

// HashSession computes a truncated HMAC-SHA256 digest for session affinity keys.
func HashSession(tokenID uint, sessionID, routeID, quotaScope string) string {
	m, err := getDefault()
	if err != nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d\n%s\n%s\n%s", tokenID, sessionID, routeID, quotaScope)))
		return hex.EncodeToString(sum[:16])
	}
	return m.HashSession(tokenID, sessionID, routeID, quotaScope)
}

// HashPrefixAffinity computes a domain-separated, length-prefixed HMAC-SHA256 digest
// for implicit prefix-fingerprint affinity. It returns ("", false) when the default
// security manager is not initialized, refusing any keyless hash fallback.
func HashPrefixAffinity(tokenID uint, routeID, quotaScope, prefixDigest string) (string, bool) {
	m, err := getDefault()
	if err != nil {
		return "", false
	}
	d := strings.TrimSpace(prefixDigest)
	if d == "" {
		return "", false
	}
	return m.HashPrefixAffinity(tokenID, routeID, quotaScope, d), true
}

// EncryptSecret encrypts plaintext using AES-256-GCM with a random 12-byte nonce.
func (m *Manager) EncryptSecret(plaintext string) (string, error) {
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("read nonce: %w", err)
	}
	sealed := m.aead.Seal(nonce, nonce, []byte(plaintext), []byte("opencode-go-credential-v1"))
	return cipherPrefixV1 + base64.RawStdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts a v1 AES-256-GCM payload produced by EncryptSecret.
func (m *Manager) DecryptSecret(encoded string) (string, error) {
	if !strings.HasPrefix(encoded, cipherPrefixV1) {
		return "", ErrInvalidSecret
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(encoded, cipherPrefixV1))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSecret, err)
	}
	nonceSize := m.aead.NonceSize()
	if len(raw) <= nonceSize {
		return "", ErrInvalidSecret
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := m.aead.Open(nil, nonce, ciphertext, []byte("opencode-go-credential-v1"))
	if err != nil {
		return "", fmt.Errorf("%w: authentication failed", ErrInvalidSecret)
	}
	return string(plain), nil
}

// HashKey returns a deterministic HMAC-SHA256 hex digest for credential deduplication.
func (m *Manager) HashKey(plaintext string) string {
	return hex.EncodeToString(hmacSHA256Raw(m.keyHashPepper, strings.TrimSpace(plaintext)))
}

// HashToken returns a deterministic HMAC-SHA256 hex digest for token authentication.
func (m *Manager) HashToken(plaintext string) string {
	return hex.EncodeToString(hmacSHA256Raw(m.tokenPepper, strings.TrimSpace(plaintext)))
}

// HashSession derives a fixed-width session affinity hash without leaking client session IDs.
func (m *Manager) HashSession(tokenID uint, sessionID, routeID, quotaScope string) string {
	payload := fmt.Sprintf("t=%d\ns=%s\nr=%s\nq=%s",
		tokenID,
		strings.TrimSpace(sessionID),
		strings.TrimSpace(routeID),
		strings.TrimSpace(quotaScope),
	)
	mac := hmacSHA256Raw(m.sessionPepper, payload)
	return hex.EncodeToString(mac[:16])
}

// HashPrefixAffinity derives a versioned, length-prefixed HMAC-SHA256 affinity key
// for implicit conversation prefixes under an isolated domain namespace.
func (m *Manager) HashPrefixAffinity(tokenID uint, routeID, quotaScope, prefixDigest string) string {
	r := strings.TrimSpace(routeID)
	q := strings.TrimSpace(quotaScope)
	d := strings.TrimSpace(prefixDigest)
	payload := fmt.Sprintf("pfp:v1|t=%d|r=%d:%s|q=%d:%s|d=%d:%s",
		tokenID,
		len(r), r,
		len(q), q,
		len(d), d,
	)
	mac := hmacSHA256Raw(m.sessionPepper, payload)
	return hex.EncodeToString(mac[:16])
}

// MaskSecret returns a safe preview string that never reveals the full secret.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	n := len(s)
	if n == 0 {
		return ""
	}
	if n <= 8 {
		return "****"
	}
	if n <= 12 {
		return s[:2] + "..." + s[n-2:]
	}
	return s[:6] + "..." + s[n-4:]
}

// GenerateRandomHex returns n cryptographically random bytes encoded as hex.
func GenerateRandomHex(nBytes int) (string, error) {
	if nBytes <= 0 {
		return "", errors.New("nBytes must be positive")
	}
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}
