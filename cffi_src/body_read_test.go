package tls_client_cffi_src

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"runtime"
	"testing"
	"testing/iotest"

	http "github.com/bogdanfinn/fhttp"
)

func TestReadAllWithSizeHint(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefghij"), 10_000) // 100 KB

	cases := []struct {
		name string
		hint int64
	}{
		{"no hint", 0},
		{"unknown length", -1},
		{"exact", int64(len(body))},
		{"too small", 10},
		{"too large", int64(len(body)) * 3},
		{"above cap", maxBodySizeHint + 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// OneByteReader forces many short reads across buffer boundaries.
			got, err := readAllWithSizeHint(iotest.OneByteReader(bytes.NewReader(body)), tc.hint)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, body) {
				t.Fatalf("body mismatch: got %d bytes, want %d", len(got), len(body))
			}
		})
	}
}

func TestReadAllWithSizeHintExactDoesNotRegrow(t *testing.T) {
	body := bytes.Repeat([]byte{'x'}, 1<<20)
	got, err := readAllWithSizeHint(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if cap(got) != len(body)+1 {
		t.Fatalf("buffer regrew: cap %d, want %d", cap(got), len(body)+1)
	}
}

func TestReadAllWithSizeHintPropagatesError(t *testing.T) {
	boom := errors.New("boom")
	r := io.MultiReader(bytes.NewReader([]byte("partial")), iotest.ErrReader(boom))
	_, err := readAllWithSizeHint(r, 100)
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want %v", err, boom)
	}
}

func TestEncodeDataURIMatchesOldFormat(t *testing.T) {
	for _, body := range [][]byte{nil, []byte("hello"), {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 1, 2}} {
		want := "data:" + http.DetectContentType(body) + ";base64," + base64.StdEncoding.EncodeToString(body)
		if got := encodeDataURI(body); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// A HEAD response announces a length but has no body, so nothing may be
// allocated for it.
func TestBuildResponseHeadDoesNotAllocateContentLength(t *testing.T) {
	build := func() {
		resp := &http.Response{
			Header:        http.Header{},
			ContentLength: 100 << 20,
			Body:          http.NoBody,
			Request:       &http.Request{Method: http.MethodHead},
		}
		if _, cErr := BuildResponse("", false, resp, nil, RequestInput{IsByteResponse: true}); cErr != nil {
			t.Fatal(cErr)
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	build()
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 1<<20 {
		t.Fatalf("a HEAD response allocated %d bytes", got)
	}
}
