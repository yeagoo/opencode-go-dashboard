package stream

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestSSEReaderHandlesLargeLinesAndMultilineData(t *testing.T) {
	largePayload := strings.Repeat("x", 256*1024) // > 4x bufio.Scanner 64KiB limit
	raw := ": keepalive\r\n\r\n" +
		"event: content_block_delta\r\n" +
		"data: {\"part\":\"" + largePayload + "\"}\r\n\r\n" +
		"data: line1\n" +
		"data: line2\n\n" +
		"data: [DONE]" // trailing EOF without newline

	r := NewSSEReader(strings.NewReader(raw), 0)

	ev1, err := r.Next()
	if err != nil || !ev1.IsComment || ev1.Comment != "keepalive" {
		t.Fatalf("ev1 = %+v err=%v", ev1, err)
	}

	ev2, err := r.Next()
	if err != nil || ev2.Event != "content_block_delta" || !strings.Contains(string(ev2.Data), largePayload) {
		t.Fatalf("ev2 failed (err=%v, len=%d)", err, len(ev2.Data))
	}

	ev3, err := r.Next()
	if err != nil || string(ev3.Data) != "line1\nline2" {
		t.Fatalf("ev3 = %q err=%v", string(ev3.Data), err)
	}

	ev4, err := r.Next()
	if err != nil || string(ev4.Data) != "[DONE]" {
		t.Fatalf("ev4 = %q err=%v", string(ev4.Data), err)
	}

	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

func TestSSEReaderRejectsOversizedEvent(t *testing.T) {
	raw := "data: " + strings.Repeat("a", 2048) + "\n\n"
	r := NewSSEReader(strings.NewReader(raw), 1024)
	if _, err := r.Next(); !errors.Is(err, ErrSSEEventTooLarge) {
		t.Fatalf("expected ErrSSEEventTooLarge, got %v", err)
	}
}
