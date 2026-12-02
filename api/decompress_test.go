package api

import (
	"bytes"
	"compress/gzip"
	"errors"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestDecodeCompressedBytesGzipZstdAndErrors(t *testing.T) {
	plain := []byte(`{"id":"ok","text":"hello zstd and gzip"}`)

	// 1. gzip roundtrip
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(plain)
	_ = gw.Close()
	got, changed, err := DecodeCompressedBytes("gzip", gzBuf.Bytes())
	if err != nil || !changed || !bytes.Equal(got, plain) {
		t.Fatalf("gzip decode = (%q, %v, %v)", got, changed, err)
	}

	// 2. zstd roundtrip
	var zsBuf bytes.Buffer
	zw, _ := zstd.NewWriter(&zsBuf)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	got, changed, err = DecodeCompressedBytes("zstd", zsBuf.Bytes())
	if err != nil || !changed || !bytes.Equal(got, plain) {
		t.Fatalf("zstd decode = (%q, %v, %v)", got, changed, err)
	}

	// 3. unsupported / stacked encodings rejected
	if _, _, err := DecodeCompressedBytes("br", plain); !errors.Is(err, ErrUnsupportedContentEncoding) {
		t.Fatalf("expected ErrUnsupportedContentEncoding for br, got %v", err)
	}
	if _, _, err := DecodeCompressedBytes("gzip, zstd", plain); !errors.Is(err, ErrUnsupportedContentEncoding) {
		t.Fatalf("expected ErrUnsupportedContentEncoding for stacked encodings, got %v", err)
	}
}
