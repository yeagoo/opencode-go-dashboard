package security

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestEncryptDecryptRoundTripAndTamper(t *testing.T) {
	hexKey := strings.Repeat("ab", 32) // 64 hex chars = 32 bytes
	mgr, res, err := NewManager(hexKey, "test-pepper-material-123456", "jwt-secret-should-be-32-chars-minimum")
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if res.DerivedEncKeyFromJWT || res.DerivedPepperFromJWT {
		t.Fatalf("expected explicit keys, got %+v", res)
	}

	plain := "sk-opencode-test-secret-key-987654321"
	enc1, err := mgr.EncryptSecret(plain)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}
	enc2, err := mgr.EncryptSecret(plain)
	if err != nil {
		t.Fatalf("EncryptSecret second failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatalf("expected random nonce per encryption, got identical ciphertexts")
	}
	if strings.Contains(enc1, plain) {
		t.Fatalf("ciphertext contains plaintext")
	}

	dec, err := mgr.DecryptSecret(enc1)
	if err != nil {
		t.Fatalf("DecryptSecret failed: %v", err)
	}
	if dec != plain {
		t.Fatalf("got %q, want %q", dec, plain)
	}

	// Tampered ciphertext must fail authentication.
	tampered := enc1[:len(enc1)-2] + "ZZ"
	if _, err := mgr.DecryptSecret(tampered); err == nil {
		t.Fatalf("expected tamper error, got nil")
	}
}

func TestDerivedFallbackAndHashing(t *testing.T) {
	mgr, res, err := NewManager("", "", "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewManager fallback failed: %v", err)
	}
	if !res.DerivedEncKeyFromJWT || !res.DerivedPepperFromJWT {
		t.Fatalf("expected derived flags true, got %+v", res)
	}

	h1 := mgr.HashToken("sk-abc")
	h2 := mgr.HashToken("  sk-abc ")
	if h1 != h2 {
		t.Fatalf("expected whitespace-trimmed deterministic HMAC, got %s vs %s", h1, h2)
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64-char hex HMAC, got len %d", len(h1))
	}
	if _, err := hex.DecodeString(h1); err != nil {
		t.Fatalf("expected valid hex hash: %v", err)
	}

	if mgr.HashKey("k1") == mgr.HashToken("k1") {
		t.Fatalf("domain separation failed: key hash equals token hash")
	}

	s1 := mgr.HashSession(1, "sess-1", "glm-5.3", "ws-1")
	s2 := mgr.HashSession(1, "sess-2", "glm-5.3", "ws-1")
	if s1 == s2 || len(s1) != 32 {
		t.Fatalf("unexpected session hashes: %s vs %s", s1, s2)
	}
}

func TestMaskSecret(t *testing.T) {
	if got := MaskSecret("short"); got != "****" {
		t.Fatalf("short mask = %q", got)
	}
	if got := MaskSecret("sk-1234567890abcdef"); got != "sk-123...cdef" {
		t.Fatalf("long mask = %q", got)
	}
}

func TestHashPrefixAffinityDomainSeparationAndNoKeylessFallback(t *testing.T) {
	defaultMu.Lock()
	prev := defaultMgr
	defaultMgr = nil
	defaultMu.Unlock()
	defer func() {
		defaultMu.Lock()
		defaultMgr = prev
		defaultMu.Unlock()
	}()

	if h, ok := HashPrefixAffinity(1, "deepseek-v4.1-flash", "go", "abc123"); ok || h != "" {
		t.Fatalf("expected HashPrefixAffinity disabled without initialized manager, got (%q, %v)", h, ok)
	}

	if _, err := Init("", "", "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("Init: %v", err)
	}

	p1, ok1 := HashPrefixAffinity(1, "deepseek-v4.1-flash", "go", "digest-a")
	p2, ok2 := HashPrefixAffinity(1, "deepseek-v4.1-flash", "go", "digest-a")
	if !ok1 || !ok2 || p1 != p2 || len(p1) != 32 {
		t.Fatalf("unexpected deterministic prefix affinity hash: (%q,%v) vs (%q,%v)", p1, ok1, p2, ok2)
	}

	// Length-prefixed framing prevents field-boundary ambiguity when values contain delimiters/newlines.
	a, _ := HashPrefixAffinity(1, "a|b", "c", "d")
	b, _ := HashPrefixAffinity(1, "a", "b|c", "d")
	if a == b {
		t.Fatalf("expected length-prefixed framing to prevent delimiter collision: %s", a)
	}

	// Domain-separated from explicit session hash.
	s := HashSession(1, "digest-a", "deepseek-v4.1-flash", "go")
	if p1 == s {
		t.Fatalf("expected prefix affinity hash domain-separated from explicit session hash")
	}
}
