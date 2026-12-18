package tls_client

import (
	"strings"
	"sync"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
)

func TestOperaBrandsOldChromium(t *testing.T) {
	want := `".Not/A)Brand";v="99", "Opera";v="89", "Chromium";v="103"`
	if got := chromiumBrandsWithVersion(103, "Opera", 89); got != want {
		t.Errorf("Opera 89 = %s\nwant %s", got, want)
	}
}

func TestChromiumHeadersBelow103Unsupported(t *testing.T) {
	if h, ok := chromiumHeaders(102, "Google Chrome", 0); ok || h != nil {
		t.Errorf("chromiumHeaders(102) = %v, %v; want nil, false", h, ok)
	}
}

func TestChromiumBrandsKnownVersions(t *testing.T) {
	cases := map[int]string{
		// From issue #213, captured from Chrome 133.
		133: `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`,
		131: `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		// Chrome 103 and 104 predate the current GREASE format: 103 sent
		// the earlier "updated GREASE" text, 104 the legacy " Not A;Brand".
		103: `".Not/A)Brand";v="99", "Google Chrome";v="103", "Chromium";v="103"`,
		104: `"Chromium";v="104", " Not A;Brand";v="99", "Google Chrome";v="104"`,
		105: `"Google Chrome";v="105", "Not)A;Brand";v="8", "Chromium";v="105"`,
	}
	for major, want := range cases {
		if got := chromiumBrands(major, "Google Chrome"); got != want {
			t.Errorf("chromiumBrands(%d) = %s\nwant %s", major, got, want)
		}
	}
}

// hv reads a header by its exact (lowercase) key: the templates use the
// lowercase names browsers put on the wire, which Header.Get does not find.
func hv(h http.Header, key string) string {
	if v := h[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func checkOrderCoversHeaders(t *testing.T, h http.Header) {
	t.Helper()
	order := h[http.HeaderOrderKey]
	if len(order) == 0 {
		t.Fatal("no header order")
	}
	seen := map[string]int{}
	for _, k := range order {
		seen[k]++
	}
	for k := range h {
		if k == http.HeaderOrderKey || k == http.PHeaderOrderKey {
			continue
		}
		if seen[k] != 1 {
			t.Errorf("header %q appears %d times in the order", k, seen[k])
		}
	}
}

func TestBrowserHeadersChrome(t *testing.T) {
	for _, p := range []profiles.ClientProfile{profiles.Chrome_152, profiles.Chrome_152_PSK} {
		h, ok := BrowserHeaders(p)
		if !ok {
			t.Fatalf("%s: no headers", p.GetClientHelloStr())
		}
		if got, want := hv(h, "user-agent"), "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"; got != want {
			t.Errorf("user-agent = %q", got)
		}
		if got := hv(h, "sec-ch-ua"); got != chromiumBrands(152, "Google Chrome") {
			t.Errorf("sec-ch-ua = %q", got)
		}
		if hv(h, "sec-ch-ua-platform") != `"Windows"` || hv(h, "sec-ch-ua-mobile") != "?0" {
			t.Errorf("platform/mobile = %q / %q", hv(h, "sec-ch-ua-platform"), hv(h, "sec-ch-ua-mobile"))
		}
		if hv(h, "accept-encoding") == "" {
			t.Error("no accept-encoding")
		}
		checkOrderCoversHeaders(t, h)
	}
}

func TestBrowserHeadersBrave(t *testing.T) {
	brave, _ := BrowserHeaders(profiles.Brave_146)
	chrome, _ := BrowserHeaders(profiles.Chrome_146)
	if hv(brave, "user-agent") != hv(chrome, "user-agent") {
		t.Errorf("Brave UA %q differs from Chrome's %q", hv(brave, "user-agent"), hv(chrome, "user-agent"))
	}
	if got := hv(brave, "sec-ch-ua"); got != chromiumBrands(146, "Brave") {
		t.Errorf("sec-ch-ua = %q", got)
	}
}

func TestBrowserHeadersOpera(t *testing.T) {
	h, ok := BrowserHeaders(profiles.Opera_91)
	if !ok {
		t.Fatal("no headers")
	}
	ua := hv(h, "user-agent")
	if !strings.Contains(ua, "Chrome/105.0.0.0") || !strings.HasSuffix(ua, "OPR/91.0.0.0") {
		t.Errorf("user-agent = %q", ua)
	}
	if !strings.Contains(hv(h, "sec-ch-ua"), `"Opera";v="91"`) || !strings.Contains(hv(h, "sec-ch-ua"), `"Chromium";v="105"`) {
		t.Errorf("sec-ch-ua = %q", hv(h, "sec-ch-ua"))
	}
	checkOrderCoversHeaders(t, h)
}

func TestBrowserHeadersFirefox(t *testing.T) {
	h, ok := BrowserHeaders(profiles.Firefox_147)
	if !ok {
		t.Fatal("no headers")
	}
	if got, want := hv(h, "user-agent"), "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:147.0) Gecko/20100101 Firefox/147.0"; got != want {
		t.Errorf("user-agent = %q", got)
	}
	if hv(h, "sec-ch-ua") != "" {
		t.Error("Firefox must not send sec-ch-ua")
	}
	checkOrderCoversHeaders(t, h)
}

func TestBrowserHeadersSafari(t *testing.T) {
	desktop, ok := BrowserHeaders(profiles.Safari_27_2)
	if !ok || !strings.Contains(hv(desktop, "user-agent"), "Macintosh") || !strings.Contains(hv(desktop, "user-agent"), "Version/27.2") {
		t.Errorf("desktop user-agent = %q", hv(desktop, "user-agent"))
	}
	ios, ok := BrowserHeaders(profiles.Safari_IOS_18_5)
	ua := hv(ios, "user-agent")
	if !ok || !strings.Contains(ua, "iPhone") || !strings.Contains(ua, "Version/18.5") || !strings.Contains(ua, "Mobile/15E148") {
		t.Errorf("iOS user-agent = %q", ua)
	}
	ios26, _ := BrowserHeaders(profiles.Safari_IOS_26_0)
	if ua := hv(ios26, "user-agent"); !strings.Contains(ua, "OS 18_6 like") || !strings.Contains(ua, "Version/26.0") {
		t.Errorf("iOS 26 user-agent = %q", ua)
	}
	ipad, _ := BrowserHeaders(profiles.Safari_Ipad_15_6)
	if ua := hv(ipad, "user-agent"); !strings.Contains(ua, "iPad") || !strings.Contains(ua, "Version/15.6") {
		t.Errorf("iPad user-agent = %q", ua)
	}
	for _, h := range []http.Header{desktop, ios, ios26, ipad} {
		if hv(h, "sec-ch-ua") != "" {
			t.Error("Safari must not send sec-ch-ua")
		}
		checkOrderCoversHeaders(t, h)
	}
}

func TestBrowserHeadersAppProfilesGetNothing(t *testing.T) {
	for _, p := range []profiles.ClientProfile{profiles.Okhttp4Android13, profiles.NikeIosMobile} {
		if h, ok := BrowserHeaders(p); ok || h != nil {
			t.Errorf("%s: got headers %v", p.GetClientHelloStr(), h)
		}
	}
}

func TestBrowserHeadersReturnsCopy(t *testing.T) {
	h, _ := BrowserHeaders(profiles.Chrome_152)
	want := hv(h, "user-agent")
	h["user-agent"] = []string{"changed"}
	h[http.HeaderOrderKey][0] = "changed"

	again, _ := BrowserHeaders(profiles.Chrome_152)
	if hv(again, "user-agent") != want || again[http.HeaderOrderKey][0] == "changed" {
		t.Fatal("mutating one result changed the next")
	}

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, _ := BrowserHeaders(profiles.Chrome_152)
			h["user-agent"] = []string{"mine"}
		}()
	}
	wg.Wait()
}

// Over HTTP/1.1 browsers send Host first; without it in the order fhttp
// writes it after every ordered header.
func TestBrowserHeadersOrderStartsWithHost(t *testing.T) {
	for _, p := range []profiles.ClientProfile{profiles.Chrome_152, profiles.Firefox_147, profiles.Safari_27_2, profiles.Safari_IOS_18_5, profiles.Opera_91} {
		h, _ := BrowserHeaders(p)
		if order := h[http.HeaderOrderKey]; len(order) == 0 || order[0] != "host" {
			t.Errorf("%s: order starts with %v", p.GetClientHelloStr(), order)
		}
	}
}
