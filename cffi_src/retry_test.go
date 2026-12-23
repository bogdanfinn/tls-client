package tls_client_cffi_src

import (
	"encoding/json"
	"io"
	"sync/atomic"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/httptest"
)

func TestRetryFromJSON(t *testing.T) {
	for _, tc := range []struct {
		name, retry string
		attempts    int32
		status      int
	}{
		{"off by default", ``, 1, 503},
		{"on", `,"retry":{"maxRetries":2,"minBackoffMilliseconds":1,"maxBackoffMilliseconds":5}`, 3, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if body, _ := io.ReadAll(r.Body); string(body) != "payload" {
					t.Errorf("body = %q", body)
				}
				if attempts.Add(1) < 3 {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			defer srv.Close()

			var input RequestInput
			payload := `{"tlsClientIdentifier":"chrome_152","requestMethod":"POST","requestBody":"payload","timeoutSeconds":10` + tc.retry + `}`
			if err := json.Unmarshal([]byte(payload), &input); err != nil {
				t.Fatal(err)
			}
			input.RequestUrl = srv.URL

			client, _, _, cErr := CreateClient(input)
			if cErr != nil {
				t.Fatal(cErr)
			}
			req, cErr := BuildRequest(input)
			if cErr != nil {
				t.Fatal(cErr)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status || attempts.Load() != tc.attempts {
				t.Fatalf("status %d after %d attempts, want %d after %d", resp.StatusCode, attempts.Load(), tc.status, tc.attempts)
			}
		})
	}
}
