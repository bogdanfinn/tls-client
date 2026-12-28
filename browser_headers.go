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
// Only the Chromium family is covered: Chrome, Brave and Opera, as a fresh
// English (en-US) desktop browser on Windows. ok is false, and the map nil, for
// every other profile. Firefox and Safari have no template until one is backed
// by a capture, and the headers of app profiles depend on the app.
//
// Names have the spelling Chromium uses over HTTP/1.1, where they go out as
// written. HTTP/2 and HTTP/3 lower-case them and drop Connection. Chromium sends
// no priority header over HTTP/1.1, so delete it if you know that the request
// goes out over HTTP/1.1.
func BrowserHeaders(profile profiles.ClientProfile) (http.Header, bool) {
	id := profile.GetClientHelloId()
	version := strings.SplitN(id.Version, "_", 2)[0]

	switch id.Client {
	case "Chrome":
		return chromiumHeaders(majorOf(version), "Google Chrome", 0)
	case "Brave":
		// Brave sends Chrome's user agent.
		return chromiumHeaders(majorOf(version), "Brave", 0)
	case "Opera":
		return operaHeaders(majorOf(version))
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
	s.order = append(s.order, strings.ToLower(name))
}

func (s *headerSet) done() (http.Header, bool) {
	s.h[http.HeaderOrderKey] = s.order
	return s.h, true
}

// Chromium navigation headers (Chromium 103 and later). The order and values are
// those of Chrome 152 and Brave 152 captures. zstd joined accept-encoding in
// Chrome 123 and the priority header came in Chrome 124.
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

	accept := "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"
	if brand != "Brave" {
		accept += ",application/signed-exchange;v=b3;q=0.7"
	}

	s := newHeaderSet()
	s.add("Connection", "keep-alive")
	s.add("sec-ch-ua", brands)
	s.add("sec-ch-ua-mobile", "?0")
	s.add("sec-ch-ua-platform", `"Windows"`)
	s.add("Upgrade-Insecure-Requests", "1")
	s.add("User-Agent", ua)
	s.add("Accept", accept)
	if brand == "Brave" {
		s.add("Sec-GPC", "1")
	}
	s.add("Sec-Fetch-Site", "none")
	s.add("Sec-Fetch-Mode", "navigate")
	s.add("Sec-Fetch-User", "?1")
	s.add("Sec-Fetch-Dest", "document")
	s.add("Accept-Encoding", encoding)
	// Brave varies the q value per session.
	s.add("Accept-Language", "en-US,en;q=0.9")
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
