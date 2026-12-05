package tls_client

import (
	"fmt"
	"strconv"
	"strings"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
)

// BrowserHeaders returns the headers the browser behind profile sends on a
// top-level navigation, with http.HeaderOrderKey set to the browser's order.
// Every call returns a new map, so the result can be changed freely.
//
// ok is false, and the map nil, for profiles that do not belong to a browser
// (app and library profiles such as OkHttp, Nike or Zalando) and for unknown
// clients: their headers depend on the app, not on a browser template.
//
// The templates are those of a fresh English (en-US) desktop browser on
// Windows for Chrome, Brave, Opera and Firefox, macOS for desktop Safari, and
// iPhone/iPad Safari for the iOS and iPad profiles.
func BrowserHeaders(profile profiles.ClientProfile) (http.Header, bool) {
	id := profile.GetClientHelloId()
	version := strings.SplitN(id.Version, "_", 2)[0]

	switch id.Client {
	case "Chrome":
		return chromiumHeaders(majorOf(version), "Google Chrome", 0)
	case "Brave":
		// Brave sends Chrome's user agent and only differs in sec-ch-ua.
		return chromiumHeaders(majorOf(version), "Brave", 0)
	case "Opera":
		return operaHeaders(majorOf(version))
	case "Firefox":
		return firefoxHeaders(majorOf(version))
	case "Safari":
		return safariHeaders(version, "")
	case "iOS":
		return safariHeaders(version, "iPhone")
	case "iPad":
		return safariHeaders(version, "iPad")
	default:
		return nil, false
	}
}

func majorOf(version string) int {
	major, _ := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	return major
}

// chromiumBrands returns the sec-ch-ua value of a Chromium browser whose
// brand and Chromium major version are both major.
func chromiumBrands(major int, brand string) string {
	return chromiumBrandsWithVersion(major, brand, major)
}

// chromiumBrandsWithVersion builds sec-ch-ua the way Chromium does in
// GenerateBrandVersionList (components/embedder_support/user_agent_utils.cc):
// a GREASE brand whose characters, version and position are picked from the
// Chromium major version, next to "Chromium" and the browser's own brand.
func chromiumBrandsWithVersion(chromiumMajor int, brand string, brandMajor int) string {
	seed := chromiumMajor
	chars := []string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	greaseVersions := []string{"8", "99", "24"}
	orders := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}

	// Chromium 105 and later: "Not" + char + "A" + char + "Brand". Chromium
	// 103 sent the earlier "updated GREASE" form with a leading char too,
	// and 104 the legacy " Not A;Brand" at version 99; both used the same
	// position shuffle.
	grease := fmt.Sprintf(`"Not%sA%sBrand";v="%s"`, chars[seed%len(chars)], chars[(seed+1)%len(chars)], greaseVersions[seed%len(greaseVersions)])
	switch chromiumMajor {
	case 103:
		grease = fmt.Sprintf(`"%sNot%sA%sBrand";v="%s"`, chars[seed%len(chars)], chars[(seed+1)%len(chars)], chars[(seed+2)%len(chars)], greaseVersions[seed%len(greaseVersions)])
	case 104:
		grease = `" Not A;Brand";v="99"`
	}

	entries := [3]string{
		grease,
		fmt.Sprintf(`"Chromium";v="%d"`, chromiumMajor),
		fmt.Sprintf(`"%s";v="%d"`, brand, brandMajor),
	}

	var list [3]string
	order := orders[seed%len(orders)]
	for i, pos := range order {
		list[pos] = entries[i]
	}

	return strings.Join(list[:], ", ")
}

// headerSet keeps header names in the order they are added.
type headerSet struct {
	h     http.Header
	order []string
}

// newHeaderSet starts the order with "host": browsers send Host first over
// HTTP/1.1, and fhttp places a header missing from the order after all the
// ordered ones. Over HTTP/2 and HTTP/3 the entry is ignored (":authority").
func newHeaderSet() *headerSet {
	return &headerSet{h: http.Header{}, order: []string{"host"}}
}

func (s *headerSet) add(name, value string) {
	s.h[name] = []string{value}
	s.order = append(s.order, name)
}

func (s *headerSet) done() (http.Header, bool) {
	s.h[http.HeaderOrderKey] = s.order
	return s.h, true
}

// Chromium navigation headers (Chromium 103 and later). Order and values as Chrome sends them on a
// typed-in navigation (DevTools "Copy as cURL" / tls.peet.ws captures). zstd
// joined accept-encoding in Chrome 123 and the priority header in Chrome 124.
func chromiumHeaders(major int, brand string, operaMajor int) (http.Header, bool) {
	// Below 103 the sec-ch-ua GREASE format is not modelled here.
	if major < 103 {
		return nil, false
	}

	ua := fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36", major)
	brands := chromiumBrands(major, brand)
	if operaMajor > 0 {
		ua += fmt.Sprintf(" OPR/%d.0.0.0", operaMajor)
		brands = chromiumBrandsWithVersion(major, brand, operaMajor)
	}

	encoding := "gzip, deflate, br"
	if major >= 123 {
		encoding += ", zstd"
	}

	s := newHeaderSet()
	s.add("sec-ch-ua", brands)
	s.add("sec-ch-ua-mobile", "?0")
	s.add("sec-ch-ua-platform", `"Windows"`)
	s.add("upgrade-insecure-requests", "1")
	s.add("user-agent", ua)
	s.add("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	s.add("sec-fetch-site", "none")
	s.add("sec-fetch-mode", "navigate")
	s.add("sec-fetch-user", "?1")
	s.add("sec-fetch-dest", "document")
	s.add("accept-encoding", encoding)
	s.add("accept-language", "en-US,en;q=0.9")
	if major >= 124 {
		s.add("priority", "u=0, i")
	}

	return s.done()
}

// operaChromium maps the Opera versions tls-client has profiles for to the
// Chromium version they are built on.
var operaChromium = map[int]int{89: 103, 90: 104, 91: 105}

func operaHeaders(operaMajor int) (http.Header, bool) {
	chromium, ok := operaChromium[operaMajor]
	if !ok {
		return nil, false
	}
	return chromiumHeaders(chromium, "Opera", operaMajor)
}

// Firefox navigation headers. Firefox 128 dropped image/avif and image/webp
// from the navigation accept header and added the priority header; zstd
// joined accept-encoding in Firefox 126.
func firefoxHeaders(major int) (http.Header, bool) {
	if major <= 0 {
		return nil, false
	}

	accept := "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
	if major >= 128 {
		accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	}
	encoding := "gzip, deflate, br"
	if major >= 126 {
		encoding += ", zstd"
	}

	s := newHeaderSet()
	s.add("user-agent", fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:%d.0) Gecko/20100101 Firefox/%d.0", major, major))
	s.add("accept", accept)
	s.add("accept-language", "en-US,en;q=0.5")
	s.add("accept-encoding", encoding)
	s.add("upgrade-insecure-requests", "1")
	s.add("sec-fetch-dest", "document")
	s.add("sec-fetch-mode", "navigate")
	s.add("sec-fetch-site", "none")
	s.add("sec-fetch-user", "?1")
	if major >= 128 {
		s.add("priority", "u=0, i")
	}

	return s.done()
}

// Safari navigation headers. device is "" for macOS, "iPhone" or "iPad".
// Safari sends Sec-Fetch-* since 16.4 (here: 17 and later) and the priority
// header since 18. iOS 26 keeps the OS token in the user agent at 18_6.
func safariHeaders(version, device string) (http.Header, bool) {
	major := majorOf(version)
	if major <= 0 {
		return nil, false
	}

	var ua string
	switch device {
	case "":
		ua = fmt.Sprintf("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Safari/605.1.15", version)
	case "iPhone", "iPad":
		osToken := strings.ReplaceAll(version, ".", "_")
		if major >= 26 {
			osToken = "18_6"
		}
		cpu := "CPU iPhone OS"
		if device == "iPad" {
			cpu = "CPU OS"
		}
		ua = fmt.Sprintf("Mozilla/5.0 (%s; %s %s like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/%s Mobile/15E148 Safari/604.1", device, cpu, osToken, version)
	}

	s := newHeaderSet()
	if major >= 17 {
		s.add("sec-fetch-dest", "document")
	}
	s.add("user-agent", ua)
	s.add("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if major >= 17 {
		s.add("sec-fetch-site", "none")
		s.add("sec-fetch-mode", "navigate")
	}
	s.add("accept-language", "en-US,en;q=0.9")
	if major >= 18 {
		s.add("priority", "u=0, i")
	}
	s.add("accept-encoding", "gzip, deflate, br")

	return s.done()
}

// hasRealHeaders reports whether h holds any header other than the header
// order keys, which tls-client and the shared library set on their own.
func hasRealHeaders(h http.Header) bool {
	for k := range h {
		if k != http.HeaderOrderKey && k != http.PHeaderOrderKey {
			return true
		}
	}
	return false
}
