package stream

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
)

// DefaultMaxSSEEventBytes limits one logical SSE event (typically base64 media or
// long reasoning/tool JSON) to 16 MiB instead of bufio.Scanner's 64 KiB cliff.
const DefaultMaxSSEEventBytes = 16 << 20

var ErrSSEEventTooLarge = errors.New("SSE event exceeds maximum allowed size")

// SSEEvent represents one parsed Server-Sent Events frame or comment keepalive.
type SSEEvent struct {
	Event     string
	Data      []byte
	ID        string
	Comment   string
	IsComment bool
}

// SSEReader reads complete SSE frames across arbitrary TCP chunk boundaries
// without bufio.Scanner's 64 KiB token limit.
type SSEReader struct {
	r        *bufio.Reader
	maxBytes int
}

// NewSSEReader creates an SSEReader wrapping src with maxEventBytes limit
// (defaults to DefaultMaxSSEEventBytes when <= 0).
func NewSSEReader(src io.Reader, maxEventBytes int) *SSEReader {
	if maxEventBytes <= 0 {
		maxEventBytes = DefaultMaxSSEEventBytes
	}
	return &SSEReader{
		r:        bufio.NewReaderSize(src, 32*1024),
		maxBytes: maxEventBytes,
	}
}

// Next reads the next non-empty SSE event (or comment keepalive frame).
// At EOF with no pending fields, returns (SSEEvent{}, io.EOF).
// If EOF happens mid-frame with non-empty data, flushes that final event first.
func (s *SSEReader) Next() (SSEEvent, error) {
	var (
		ev        SSEEvent
		hasFields bool
		dataBuf   bytes.Buffer
		dataLines int
		totalRead int
	)

	for {
		lineBytes, err := s.readBoundedLine(s.maxBytes - totalRead)
		if err != nil && !errors.Is(err, io.EOF) {
			return SSEEvent{}, err
		}
		totalRead += len(lineBytes)

		line := trimTrailingCRLF(lineBytes)
		eof := errors.Is(err, io.EOF)

		if len(line) == 0 {
			if hasFields {
				ev.Data = dataBuf.Bytes()
				return ev, nil
			}
			if eof {
				return SSEEvent{}, io.EOF
			}
			continue
		}

		if line[0] == ':' {
			// Comment keepalive lines can stand alone even outside a named event.
			if !hasFields {
				return SSEEvent{
					Comment:   strings.TrimSpace(string(line[1:])),
					IsComment: true,
				}, nil
			}
			if eof {
				ev.Data = dataBuf.Bytes()
				return ev, nil
			}
			continue
		}

		field, value := splitSSEField(line)
		hasFields = true
		switch field {
		case "event":
			ev.Event = string(value)
		case "data":
			if dataLines > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.Write(value)
			dataLines++
		case "id":
			ev.ID = string(value)
		}

		if eof {
			ev.Data = dataBuf.Bytes()
			return ev, nil
		}
	}
}

func (s *SSEReader) readBoundedLine(remaining int) ([]byte, error) {
	if remaining <= 0 {
		return nil, ErrSSEEventTooLarge
	}
	var out bytes.Buffer
	for {
		frag, err := s.r.ReadSlice('\n')
		if len(frag) > 0 {
			if out.Len()+len(frag) > remaining {
				return nil, ErrSSEEventTooLarge
			}
			out.Write(frag)
		}
		if err == nil || errors.Is(err, io.EOF) {
			return out.Bytes(), err
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func trimTrailingCRLF(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}

func splitSSEField(line []byte) (string, []byte) {
	idx := bytes.IndexByte(line, ':')
	if idx < 0 {
		return string(line), nil
	}
	field := string(line[:idx])
	val := line[idx+1:]
	if len(val) > 0 && val[0] == ' ' {
		val = val[1:]
	}
	return field, val
}
