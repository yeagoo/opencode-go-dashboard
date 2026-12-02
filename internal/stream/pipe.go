package stream

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"
)

// Result holds the outcome of a Pipe relay.
type Result struct {
	Bytes       []byte
	Err         error
	FirstByteMs int64
	Lines       int
}

// LineHook is an optional callback invoked for each relaid line without trailing newline.
type LineHook func(rawLine []byte) error

// Pipe relays a byte stream from src to dst, line by line, with SSE flushing.
// Uses bufio.Reader instead of bufio.Scanner so single lines can safely exceed
// Scanner's 64 KiB cliff up to DefaultMaxSSEEventBytes.
func Pipe(dst io.Writer, src io.Reader, start time.Time, hook LineHook) Result {
	flusher, _ := dst.(http.Flusher)
	reader := bufio.NewReaderSize(src, 32*1024)

	var result Result
	for {
		lineBytes, readErr := readSingleLineBounded(reader, DefaultMaxSSEEventBytes)
		if len(lineBytes) > 0 {
			hasNewline := lineBytes[len(lineBytes)-1] == '\n'
			rawLine := bytes.TrimSuffix(lineBytes, []byte{'\n'})
			outLine := lineBytes
			if !hasNewline {
				outLine = append(append([]byte(nil), lineBytes...), '\n')
			}

			result.Bytes = append(result.Bytes, outLine...)
			result.Lines++

			if result.FirstByteMs == 0 && len(bytes.TrimSpace(rawLine)) > 0 {
				result.FirstByteMs = max(1, time.Since(start).Milliseconds())
			}

			if _, err := dst.Write(outLine); err != nil {
				result.Err = err
				return result
			}
			if flusher != nil {
				flusher.Flush()
			}
			if hook != nil {
				if err := hook(rawLine); err != nil {
					result.Err = err
					return result
				}
			}
		}

		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				result.Err = readErr
			}
			return result
		}
	}
}

func readSingleLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSSEEventBytes
	}
	var buf bytes.Buffer
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			if buf.Len()+len(frag) > maxBytes {
				return nil, ErrSSEEventTooLarge
			}
			buf.Write(frag)
		}
		if err == nil || errors.Is(err, io.EOF) {
			return buf.Bytes(), err
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// PipeBytes is like Pipe but returns only the relayed bytes and error.
func PipeBytes(dst io.Writer, src io.Reader) ([]byte, error) {
	r := Pipe(dst, src, time.Now(), nil)
	return r.Bytes, r.Err
}
