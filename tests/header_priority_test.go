package tests

import (
	"encoding/json"
	"io"
	"slices"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// TestSafariHeadersFrameHasNoPriority checks that the Safari 26 and later
// profiles send their HEADERS frame without the priority flag, as Safari does.
// The Akamai fingerprint doesn't contain this flag, so compareResponse can't
// see it.
func TestSafariHeadersFrameHasNoPriority(t *testing.T) {
	for name, profile := range map[string]profiles.ClientProfile{
		"safari_ios_26_0": profiles.Safari_IOS_26_0,
		"safari_27_2":     profiles.Safari_27_2,
		"safari_27_3":     profiles.Safari_27_3,
	} {
		t.Run(name, func(t *testing.T) {
			client, err := tls_client.NewHttpClient(nil, skipPeetCertVerify, tls_client.WithClientProfile(profile))
			if err != nil {
				t.Fatal(err)
			}

			req, err := http.NewRequest(http.MethodGet, peetApiEndpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header = defaultHeader

			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			var apiResp TlsApiResponse
			if err := json.Unmarshal(body, &apiResp); err != nil {
				t.Fatal(err)
			}

			for _, frame := range apiResp.HTTP2.SentFrames {
				if frame.FrameType != "HEADERS" {
					continue
				}
				if !slices.Contains(frame.Flags, "EndHeaders (0x4)") {
					t.Fatalf("HEADERS frame flags %v lack EndHeaders; the API format may have changed", frame.Flags)
				}
				if slices.Contains(frame.Flags, "Priority (0x20)") {
					t.Errorf("HEADERS frame has the priority flag: flags %v, priority %+v", frame.Flags, frame.Priority)
				}
				return
			}
			t.Fatal("no HEADERS frame in the API response")
		})
	}
}
