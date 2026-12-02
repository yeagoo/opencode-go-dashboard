package api

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/klauspost/compress/zstd"
)

const (
	maxCompressedInputBytes    = 32 << 20 // 32 MiB
	maxDecompressedOutputBytes = 64 << 20 // 64 MiB
)

var (
	ErrUnsupportedContentEncoding = errors.New("unsupported Content-Encoding")
	ErrDecompressedBodyTooLarge   = errors.New("decompressed body exceeds safety limit")
)

// DecodeCompressedBody safely decodes "", "identity", "gzip", or "zstd" payloads
// within strict compressed and decompressed byte ceilings. Stacked or unknown
// encodings fail explicitly with ErrUnsupportedContentEncoding.
func DecodeCompressedBody(encoding string, src io.Reader) ([]byte, bool, error) {
	enc := normalizeEncoding(encoding)
	if enc == "" || enc == "identity" {
		raw, err := readBounded(src, maxDecompressedOutputBytes)
		return raw, false, err
	}
	if strings.Contains(enc, ",") {
		return nil, false, fmt.Errorf("%w: stacked encodings not supported (%q)", ErrUnsupportedContentEncoding, encoding)
	}

	compressed, err := readBounded(src, maxCompressedInputBytes)
	if err != nil {
		return nil, false, err
	}

	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(compressed))
		if err != nil {
			return nil, false, fmt.Errorf("gzip decode failed: %w", err)
		}
		defer gr.Close()
		plain, err := readBounded(gr, maxDecompressedOutputBytes)
		if err != nil {
			return nil, false, err
		}
		return plain, true, nil
	case "zstd":
		zr, err := zstd.NewReader(bytes.NewReader(compressed),
			zstd.WithDecoderMaxMemory(maxDecompressedOutputBytes),
		)
		if err != nil {
			return nil, false, fmt.Errorf("zstd init failed: %w", err)
		}
		defer zr.Close()
		plain, err := readBounded(zr, maxDecompressedOutputBytes)
		if err != nil {
			return nil, false, err
		}
		return plain, true, nil
	default:
		return nil, false, fmt.Errorf("%w: %q", ErrUnsupportedContentEncoding, encoding)
	}
}

// DecodeCompressedBytes wraps DecodeCompressedBody for in-memory payloads.
func DecodeCompressedBytes(encoding string, raw []byte) ([]byte, bool, error) {
	return DecodeCompressedBody(encoding, bytes.NewReader(raw))
}

// ReadClientRequestBody reads the client HTTP request body cleanly, handling 413
// size limits and safe Content-Encoding decompression (415 on unsupported/stacked).
func ReadClientRequestBody(c *gin.Context, maxBytes int64) ([]byte, bool) {
	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxBytes+1))
	_ = c.Request.Body.Close()
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			releaseReservedRequest(c)
			writeOpenAIError(c, http.StatusRequestEntityTooLarge,
				"request_too_large", "request body exceeds the maximum allowed size")
			return nil, false
		}
		releaseReservedRequest(c)
		writeOpenAIError(c, http.StatusBadRequest, "invalid_request_error", "failed to read request body")
		return nil, false
	}
	if int64(len(raw)) > maxBytes {
		releaseReservedRequest(c)
		writeOpenAIError(c, http.StatusRequestEntityTooLarge,
			"request_too_large", "request body exceeds the maximum allowed size")
		return nil, false
	}

	enc := strings.TrimSpace(c.GetHeader("Content-Encoding"))
	if enc != "" && !strings.EqualFold(enc, "identity") {
		decoded, _, decErr := DecodeCompressedBytes(enc, raw)
		if decErr != nil {
			releaseReservedRequest(c)
			switch {
			case errors.Is(decErr, ErrUnsupportedContentEncoding):
				writeOpenAIError(c, http.StatusUnsupportedMediaType, "unsupported_encoding", decErr.Error())
			case errors.Is(decErr, ErrDecompressedBodyTooLarge):
				writeOpenAIError(c, http.StatusRequestEntityTooLarge, "request_too_large", decErr.Error())
			default:
				writeOpenAIError(c, http.StatusBadRequest, "invalid_compressed_body", decErr.Error())
			}
			return nil, false
		}
		c.Request.Header.Del("Content-Encoding")
		c.Request.Header.Del("Content-Length")
		return decoded, true
	}
	return raw, true
}

// WrapUpstreamBody wraps resp.Body in a safe streaming decompressor when upstream
// returns Content-Encoding: gzip or zstd, rejecting unsupported/stacked encodings.
func WrapUpstreamBody(resp *http.Response) (io.ReadCloser, bool, error) {
	if resp == nil || resp.Body == nil {
		return nil, false, nil
	}
	enc := normalizeEncoding(resp.Header.Get("Content-Encoding"))
	if enc == "" || enc == "identity" {
		return resp.Body, false, nil
	}
	if strings.Contains(enc, ",") {
		return nil, false, fmt.Errorf("%w: stacked upstream encodings %q", ErrUnsupportedContentEncoding, resp.Header.Get("Content-Encoding"))
	}
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(io.LimitReader(resp.Body, maxCompressedInputBytes))
		if err != nil {
			return nil, false, fmt.Errorf("upstream gzip reader: %w", err)
		}
		return &compositeReadCloser{r: gr, closers: []io.Closer{gr, resp.Body}}, true, nil
	case "zstd":
		zr, err := zstd.NewReader(io.LimitReader(resp.Body, maxCompressedInputBytes),
			zstd.WithDecoderMaxMemory(maxDecompressedOutputBytes),
		)
		if err != nil {
			return nil, false, fmt.Errorf("upstream zstd reader: %w", err)
		}
		return &compositeReadCloser{r: zr, closers: []io.Closer{closeFunc(func() error { zr.Close(); return nil }), resp.Body}}, true, nil
	default:
		return nil, false, fmt.Errorf("%w: upstream returned %q", ErrUnsupportedContentEncoding, enc)
	}
}

// ReadUpstreamBody reads and decompresses (if gzip/zstd) an upstream response body within limit.
func ReadUpstreamBody(resp *http.Response, limit int64) ([]byte, error) {
	rc, decompressed, err := WrapUpstreamBody(resp)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	if rc == nil {
		return nil, nil
	}
	defer rc.Close()

	if limit <= 0 || limit > maxDecompressedOutputBytes {
		limit = maxDecompressedOutputBytes
	}
	data, readErr := readBounded(rc, limit)
	if decompressed {
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
	}
	return data, readErr
}

type compositeReadCloser struct {
	r       io.Reader
	closers []io.Closer
}

func (c *compositeReadCloser) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *compositeReadCloser) Close() error {
	var firstErr error
	for _, cl := range c.closers {
		if err := cl.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

func normalizeEncoding(enc string) string {
	return strings.ToLower(strings.TrimSpace(enc))
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrDecompressedBodyTooLarge
	}
	return b, nil
}
