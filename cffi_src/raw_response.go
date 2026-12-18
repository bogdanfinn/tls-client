package tls_client_cffi_src

import (
	"sort"
	"strings"

	http "github.com/bogdanfinn/fhttp"
)

// buildRawResponseHead returns the response's status line and headers in
// HTTP/1.1 message form: "<proto> <status>\r\n", one "<Name>: <value>\r\n"
// line per header value, then an empty line. Names are canonical and sorted
// A to Z, the values of one name stay in the order they were received. For
// HTTP/2 and HTTP/3 responses this is rebuilt text, not the bytes on the wire.
func buildRawResponseHead(resp *http.Response) string {
	names := make([]string, 0, len(resp.Header))
	size := len(resp.Proto) + len(resp.Status) + 5
	for name, values := range resp.Header {
		if name == http.HeaderOrderKey || name == http.PHeaderOrderKey {
			continue
		}
		names = append(names, name)
		for _, v := range values {
			size += len(name) + len(v) + 4
		}
	}
	sort.Strings(names)

	var b strings.Builder
	b.Grow(size)
	b.WriteString(resp.Proto)
	b.WriteByte(' ')
	b.WriteString(resp.Status)
	b.WriteString("\r\n")
	for _, name := range names {
		for _, v := range resp.Header[name] {
			b.WriteString(name)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\r\n")

	return b.String()
}
