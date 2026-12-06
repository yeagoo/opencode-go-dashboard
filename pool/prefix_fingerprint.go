package pool

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/yeagoo/opencode-go-dashboard/config"
)

const (
	// MaxPrefixFingerprintBodyBytes bounds raw request bodies eligible for implicit
	// prefix hashing so large multimodal/attachment payloads incur zero extra parsing cost.
	MaxPrefixFingerprintBodyBytes = 2 << 20 // 2 MiB

	// minPrefixUserRunes prevents trivial greetings ("hi", "hello", "你好", "ping")
	// from colliding unrelated stateless calls onto one upstream account.
	minPrefixUserRunes = 8
)

// ExtractPrefixFingerprint derives an unambiguous streaming SHA-256 digest of the
// stable conversation prefix (leading system/developer instructions + first user
// text turn) for chat, messages, and stateless responses requests.
//
// It returns ("", skipReason) whenever the payload exceeds the size budget, uses an
// unsupported protocol or content block, contains a previous_response_id continuation,
// or has an empty/too-short first user turn.
func ExtractPrefixFingerprint(inbound config.Protocol, rawBody []byte) (string, string) {
	if len(rawBody) == 0 {
		return "", "empty_body"
	}
	if len(rawBody) > MaxPrefixFingerprintBodyBytes {
		return "", "body_too_large"
	}

	h := sha256.New()
	writeFramed(h, "proto", string(inbound))

	switch inbound {
	case config.ProtocolChat:
		return extractChatPrefixFingerprint(h, rawBody)
	case config.ProtocolMessages:
		return extractMessagesPrefixFingerprint(h, rawBody)
	case config.ProtocolResponses:
		return extractResponsesPrefixFingerprint(h, rawBody)
	default:
		return "", "unsupported_protocol"
	}
}

func extractChatPrefixFingerprint(h hash.Hash, rawBody []byte) (string, string) {
	var doc struct {
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(rawBody, &doc); err != nil {
		return "", "invalid_json"
	}
	if len(doc.Messages) == 0 {
		return "", "no_messages"
	}

	var (
		seenNonSystem bool
		foundUser     bool
		userRunes     int
	)
	for _, rawMsg := range doc.Messages {
		var msg struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(rawMsg, &msg); err != nil {
			return "", "invalid_message"
		}
		role := strings.ToLower(strings.TrimSpace(msg.Role))
		switch role {
		case "system", "developer":
			if seenNonSystem {
				continue
			}
			if _, ok := hashTextContent(h, role, msg.Content, false); !ok {
				return "", "unsupported_system_block"
			}
		case "user":
			seenNonSystem = true
			runes, ok := hashTextContent(h, "user", msg.Content, false)
			if !ok {
				return "", "unsupported_user_block"
			}
			userRunes = runes
			foundUser = true
		default:
			seenNonSystem = true
		}
		if foundUser {
			break
		}
	}

	if !foundUser || userRunes < minPrefixUserRunes {
		return "", "short_or_missing_user"
	}
	return hex.EncodeToString(h.Sum(nil)), ""
}

func extractMessagesPrefixFingerprint(h hash.Hash, rawBody []byte) (string, string) {
	var doc struct {
		System   json.RawMessage   `json:"system"`
		Messages []json.RawMessage `json:"messages"`
	}
	if err := json.Unmarshal(rawBody, &doc); err != nil {
		return "", "invalid_json"
	}
	if len(doc.Messages) == 0 {
		return "", "no_messages"
	}

	if len(bytesTrimSpace(doc.System)) > 0 && string(bytesTrimSpace(doc.System)) != "null" {
		if _, ok := hashTextContent(h, "system", doc.System, false); !ok {
			return "", "unsupported_system_block"
		}
	}

	for _, rawMsg := range doc.Messages {
		var msg struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(rawMsg, &msg); err != nil {
			return "", "invalid_message"
		}
		if strings.ToLower(strings.TrimSpace(msg.Role)) != "user" {
			continue
		}
		runes, ok := hashTextContent(h, "user", msg.Content, false)
		if !ok {
			return "", "unsupported_user_block"
		}
		if runes < minPrefixUserRunes {
			return "", "short_or_missing_user"
		}
		return hex.EncodeToString(h.Sum(nil)), ""
	}
	return "", "short_or_missing_user"
}

func extractResponsesPrefixFingerprint(h hash.Hash, rawBody []byte) (string, string) {
	var doc struct {
		PreviousResponseID string          `json:"previous_response_id"`
		Instructions       string          `json:"instructions"`
		Input              json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(rawBody, &doc); err != nil {
		return "", "invalid_json"
	}
	if strings.TrimSpace(doc.PreviousResponseID) != "" {
		return "", "has_previous_response_id"
	}
	if inst := strings.TrimSpace(doc.Instructions); inst != "" {
		writeFramed(h, "instructions:text", inst)
	}

	trimmedInput := bytesTrimSpace(doc.Input)
	if len(trimmedInput) == 0 || string(trimmedInput) == "null" {
		return "", "no_input"
	}

	// Responses input can be a plain string prompt. Normalize to the same
	// canonical single-text-block framing used for structured input arrays.
	if trimmedInput[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmedInput, &s); err != nil {
			return "", "invalid_input"
		}
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) < minPrefixUserRunes {
			return "", "short_or_missing_user"
		}
		writeFramed(h, "user:blocks", "1")
		writeFramed(h, "user:text", s)
		return hex.EncodeToString(h.Sum(nil)), ""
	}

	// Or an array of structured input items.
	if trimmedInput[0] != '[' {
		return "", "unsupported_input"
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmedInput, &items); err != nil {
		return "", "invalid_input"
	}

	var (
		seenNonSystem bool
		foundUser     bool
		userRunes     int
	)
	for _, rawItem := range items {
		var item struct {
			Type    string          `json:"type"`
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal(rawItem, &item); err != nil {
			return "", "invalid_input_item"
		}
		typ := strings.ToLower(strings.TrimSpace(item.Type))
		if typ != "" && typ != "message" {
			seenNonSystem = true
			continue
		}
		role := strings.ToLower(strings.TrimSpace(item.Role))
		switch role {
		case "system", "developer":
			if seenNonSystem {
				continue
			}
			if _, ok := hashTextContent(h, role, item.Content, true); !ok {
				return "", "unsupported_system_block"
			}
		case "user":
			seenNonSystem = true
			runes, ok := hashTextContent(h, "user", item.Content, true)
			if !ok {
				return "", "unsupported_user_block"
			}
			userRunes = runes
			foundUser = true
		default:
			seenNonSystem = true
		}
		if foundUser {
			break
		}
	}

	if !foundUser || userRunes < minPrefixUserRunes {
		return "", "short_or_missing_user"
	}
	return hex.EncodeToString(h.Sum(nil)), ""
}

// hashTextContent streams a JSON string or text-only content block array into h with
// canonical role, block-count, and byte-length framing so equivalent string and
// single-text-block encodings hash identically. Empty strings and empty arrays
// contribute no frames (ok=true, runes=0) so empty system arrays do not abort
// fingerprinting. Any non-text/unknown block returns ok=false.
func hashTextContent(h hash.Hash, role string, raw json.RawMessage, allowInputText bool) (int, bool) {
	trimmed := bytesTrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return 0, false
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return 0, false
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return 0, true
		}
		writeFramed(h, role+":blocks", "1")
		writeFramed(h, role+":text", s)
		return utf8.RuneCountInString(s), true
	}
	if trimmed[0] != '[' {
		return 0, false
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(trimmed, &blocks); err != nil {
		return 0, false
	}
	if len(blocks) == 0 {
		return 0, true
	}
	texts := make([]string, 0, len(blocks))
	totalRunes := 0
	for _, b := range blocks {
		bt := strings.ToLower(strings.TrimSpace(b.Type))
		allowed := bt == "text" || (allowInputText && bt == "input_text")
		if !allowed {
			return 0, false
		}
		txt := strings.TrimSpace(b.Text)
		texts = append(texts, txt)
		totalRunes += utf8.RuneCountInString(txt)
	}
	writeFramed(h, role+":blocks", strconv.Itoa(len(texts)))
	for _, txt := range texts {
		writeFramed(h, role+":text", txt)
	}
	return totalRunes, true
}

func writeFramed(h hash.Hash, tag, value string) {
	_, _ = h.Write([]byte(tag))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(strconv.Itoa(len(value))))
	_, _ = h.Write([]byte(":"))
	_, _ = h.Write([]byte(value))
	_, _ = h.Write([]byte("\n"))
}

func bytesTrimSpace(b []byte) []byte {
	return bytes.TrimSpace(b)
}
