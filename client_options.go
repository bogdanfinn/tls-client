package tls_client

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
	"golang.org/x/net/proxy"
)

type HttpClientOption func(config *httpClientConfig)

type TransportOptions struct {
	// LenientResponseHeaders skips malformed header lines in HTTP/1.x
	// responses (for example a name with characters not allowed in a
	// header name) instead of failing the request with "malformed MIME
	// header line". HTTP/2 and HTTP/3 responses are not affected.
	LenientResponseHeaders bool

	// KeyLogWriter is an io.Writer that the TLS client will use to write the
	// TLS master secrets to. This can be used to decrypt TLS connections in
	// Wireshark and other applications.
	KeyLogWriter io.Writer
	// IdleConnTimeout is the maximum amount of time an idle (keep-alive)
	// connection will remain idle before closing itself. Zero means no limit.
	IdleConnTimeout *time.Duration
	// ReadIdleTimeout is the HTTP/2 health-check interval: a PING frame is sent
	// when no frame has been received for this long, so an idle connection
	// pings every ReadIdleTimeout. This keeps idle connections open on servers
	// that close them after an idle period. Zero disables the health check.
	ReadIdleTimeout time.Duration
	// PingTimeout closes an HTTP/2 connection whose health-check PING is not
	// acknowledged in time. Zero means 15 seconds.
	PingTimeout time.Duration
	// ResponseHeaderTimeout is the time to wait for a server's response
	// headers after the request, including its body, has been written, over
	// HTTP/1.1 and HTTP/2. Zero means no timeout.
	ResponseHeaderTimeout time.Duration
	// RootCAs is the set of root certificate authorities used to verify
	// the remote server's certificate.
	RootCAs                *x509.CertPool
	Certificates           []tls.Certificate
	MaxIdleConns           int
	MaxIdleConnsPerHost    int
	MaxConnsPerHost        int
	MaxResponseHeaderBytes int64 // Zero means to use a default limit.
	WriteBufferSize        int   // If zero, a default (currently 4KB) is used.
	ReadBufferSize         int   // If zero, a default (currently 4KB) is used.
	DisableKeepAlives      bool
	DisableCompression     bool
	// CaptureRawResponseHeaders fills http.Response.RawHeaders with the
	// response header fields as received: original case and wire order
	// over HTTP/1.x, lowercase and arrival order over HTTP/2. Not filled
	// for HTTP/3. Response.Header is filled as usual either way.
	CaptureRawResponseHeaders bool
}

type (
	BadPinHandlerFunc  func(req *http.Request)
	ProxyDialerFactory func(proxyUrlStr string, timeout time.Duration, localAddr *net.TCPAddr, connectHeaders http.Header, logger Logger) (proxy.ContextDialer, error)
)

// ErrContinueHooks can be returned (or wrapped) by a PreRequestHookFunc to signal that
// the error should be logged but hook execution should continue to the next hook.
// By default any error returned from a hook aborts subsequent hooks and the request.
var ErrContinueHooks = errors.New("continue hooks")

// PreRequestHookFunc is called before each request is sent.
// Return an error to abort the request, or wrap ErrContinueHooks to log and continue.
type PreRequestHookFunc func(req *http.Request) error

// PostResponseContext contains response metadata for PostHook handlers.
type PostResponseContext struct {
	Request  *http.Request
	Response *http.Response
	Error    error // Non-nil if request failed
}

// PostResponseHookFunc is called after each request completes.
// Return an error to abort subsequent hooks, or wrap ErrContinueHooks to log and continue.
type PostResponseHookFunc func(ctx *PostResponseContext) error

type httpClientConfig struct {
	cookieJar          http.CookieJar
	customRedirectFunc func(req *http.Request, via []*http.Request) error
	certificatePins    map[string][]string
	certificatePinner  CertificatePinner
	defaultHeaders     http.Header
	browserHeaders     bool
	connectHeaders     http.Header
	badPinHandler      BadPinHandlerFunc
	transportOptions   *TransportOptions
	localAddr          *net.TCPAddr

	dialer             net.Dialer
	dialContext        func(ctx context.Context, network, addr string) (net.Conn, error)
	proxyDialerFactory ProxyDialerFactory

	proxyUrl                    string
	serverNameOverwrite         string
	clientProfile               profiles.ClientProfile
	timeout                     time.Duration
	catchPanics                 bool
	debug                       bool
	followRedirects             bool
	insecureSkipVerify          bool
	withRandomTlsExtensionOrder bool
	forceHttp1                  bool
	disableHttp3                bool
	disableSessionTickets       bool
	enableProtocolRacing        bool

	// Establish a connection to origin server via ipv4 only
	disableIPV6 bool
	// Establish a connection to origin server via ipv6 only
	disableIPV4 bool

	enabledBandwidthTracker bool

	retryPolicy *RetryPolicy

	preHooks  []PreRequestHookFunc
	postHooks []PostResponseHookFunc
}

// WithProxyUrl configures an HTTP client to use the specified proxy URL.
//
// proxyUrl should be formatted as:
//
//	"http://user:pass@host:port"
func WithProxyUrl(proxyUrl string) HttpClientOption {
	return func(config *httpClientConfig) {
		config.proxyUrl = proxyUrl
	}
}

// WithCharlesProxy configures the HTTP client to use a local running charles as proxy.
//
// host and port can be empty, then default 127.0.0.1 and port 8888 will be used
func WithCharlesProxy(host string, port string) HttpClientOption {
	h := "127.0.0.1"
	p := "8888"

	if host != "" {
		h = host
	}

	if port != "" {
		p = port
	}

	proxyUrl := fmt.Sprintf("http://%s:%s", h, p)

	return WithProxyUrl(proxyUrl)
}

// WithCookieJar configures a HTTP client to use the specified cookie jar.
func WithCookieJar(jar http.CookieJar) HttpClientOption {
	return func(config *httpClientConfig) {
		config.cookieJar = jar
	}
}

// WithTimeoutMilliseconds configures a hard deadline for the entire request lifecycle.
//
// This includes connection time, redirects, and reading the response body.
// WARNING: If the timer expires, the connection is forcibly closed, even if you are
// actively downloading data.
//
// - Use 0 to disable the deadline (Unlimited) for large downloads or long-polling.
// - Default is 30000 milliseconds (30 seconds).
func WithTimeoutMilliseconds(timeout int) HttpClientOption {
	return func(config *httpClientConfig) {
		config.timeout = time.Millisecond * time.Duration(timeout)
	}
}

// WithDialer configures an HTTP client to use the specified dialer. This allows the use of a custom DNS resolver
func WithDialer(dialer net.Dialer) HttpClientOption {
	return func(config *httpClientConfig) {
		config.dialer = dialer
	}
}

// WithProxyDialerFactory configures an HTTP client to use a custom proxyDialerFactory instead of newConnectDialer(). This allows to implement custom proxy dialer use cases
func WithProxyDialerFactory(proxyDialerFactory ProxyDialerFactory) HttpClientOption {
	return func(config *httpClientConfig) {
		config.proxyDialerFactory = proxyDialerFactory
	}
}

// WithTimeoutSeconds configures a hard deadline for the entire request lifecycle.
//
// This includes connection time, redirects, and reading the response body.
// WARNING: If the timer expires, the connection is forcibly closed, even if you are
// actively downloading data.
//
// - Use 0 to disable the deadline (Unlimited) for large downloads or long-polling.
// - Default is 30 seconds.
func WithTimeoutSeconds(timeout int) HttpClientOption {
	return func(config *httpClientConfig) {
		config.timeout = time.Second * time.Duration(timeout)
	}
}

// WithTimeout configures an HTTP client to use the specified request timeout.
//
// timeout is the request timeout in seconds.
// Deprecated: use either WithTimeoutSeconds or WithTimeoutMilliseconds
func WithTimeout(timeout int) HttpClientOption {
	return func(config *httpClientConfig) {
		config.timeout = time.Second * time.Duration(timeout)
	}
}

// WithNotFollowRedirects configures an HTTP client to not follow HTTP redirects.
func WithNotFollowRedirects() HttpClientOption {
	return func(config *httpClientConfig) {
		config.followRedirects = false
	}
}

// WithLocalAddr configures an HTTP client to use the specified local address.
func WithLocalAddr(localAddr net.TCPAddr) HttpClientOption {
	return func(config *httpClientConfig) {
		config.localAddr = &localAddr
	}
}

// WithCustomRedirectFunc configures an HTTP client to use a custom redirect func.
// The redirect func have to look like that: func(req *http.Request, via []*http.Request) error
// Please only provide a custom redirect function if you know what you are doing.
// Check docs on net/http.Client CheckRedirect
func WithCustomRedirectFunc(redirectFunc func(req *http.Request, via []*http.Request) error) HttpClientOption {
	return func(config *httpClientConfig) {
		config.customRedirectFunc = redirectFunc
	}
}

// WithRandomTLSExtensionOrder configures a TLS client to randomize the order of TLS extensions being sent in the ClientHello.
//
// Placement of GREASE and padding is fixed and will not be affected by this.
func WithRandomTLSExtensionOrder() HttpClientOption {
	return func(config *httpClientConfig) {
		config.withRandomTlsExtensionOrder = true
	}
}

// WithCertificatePinning enables SSL Pinning for the client and will throw an error if the SSL Pin is not matched.
// Please refer to https://github.com/tam7t/hpkp/#examples in order to see how to generate pins. The certificatePins are a map with the host as key.
// You can provide a BadPinHandlerFunc or nil as second argument. This function will be executed once a bad ssl pin is detected.
// BadPinHandlerFunc has to be defined like this: func(req *http.Request){}
func WithCertificatePinning(certificatePins map[string][]string, handlerFunc BadPinHandlerFunc) HttpClientOption {
	return func(config *httpClientConfig) {
		config.certificatePins = certificatePins
		config.badPinHandler = handlerFunc
	}
}

// WithCertificatePinner supplies a custom CertificatePinner, used wherever the
// built-in one is: on the TLS handshake of every HTTP/1.1 and HTTP/2 connection.
//
// It is the escape hatch for validation the built-in SPKI pinner cannot express:
// checking the peer's subject or SAN entries, refusing issuers that belong to
// interception tooling, or any other rule that needs to look at the certificate
// rather than compare a hash. The pinner receives the same *tls.UConn the
// built-in one does, so conn.ConnectionState() is available to it.
//
// HTTP/3 is not covered. Those transports are built from http3Config and carry
// their own QUIC TLS stack, which never reaches Pin — this is true of
// WithCertificatePinning today and is unchanged here. A client that enables
// protocol racing can therefore complete an h3 connection without either pinner
// running; covering it would need an interface that is not tied to *tls.UConn.
// Callers that require the check on every connection should keep HTTP/3 off
// (WithDisableHttp3).
//
// Takes precedence over WithCertificatePinning; the two are not combined.
func WithCertificatePinner(pinner CertificatePinner) HttpClientOption {
	return func(config *httpClientConfig) {
		config.certificatePinner = pinner
	}
}

// WithDebug configures a client to log debugging information.
func WithDebug() HttpClientOption {
	return func(config *httpClientConfig) {
		config.debug = true
	}
}

// WithCatchPanics configures a client to catch all go panics happening during a request and not print the stacktrace.
func WithCatchPanics() HttpClientOption {
	return func(config *httpClientConfig) {
		config.catchPanics = true
	}
}

// WithTransportOptions configures a client to use the specified transport options.
func WithTransportOptions(transportOptions *TransportOptions) HttpClientOption {
	return func(config *httpClientConfig) {
		config.transportOptions = transportOptions
	}
}

// WithInsecureSkipVerify configures a client to skip SSL certificate verification.
func WithInsecureSkipVerify() HttpClientOption {
	return func(config *httpClientConfig) {
		config.insecureSkipVerify = true
	}
}

// WithForceHttp1 configures a client to force HTTP/1.1 as the used protocol.
func WithForceHttp1() HttpClientOption {
	return func(config *httpClientConfig) {
		config.forceHttp1 = true
	}
}

// WithDisableHttp3 configures a client to disable HTTP 3 as the used protocol. Will most likely fall back to HTTP 2
func WithDisableHttp3() HttpClientOption {
	return func(config *httpClientConfig) {
		config.disableHttp3 = true
	}
}

// WithDisableSessionTickets configures a client to disable TLS session ticket caching and resumption.
func WithDisableSessionTickets() HttpClientOption {
	return func(config *httpClientConfig) {
		config.disableSessionTickets = true
	}
}

// WithProtocolRacing configures a client to race HTTP/3 (QUIC) and HTTP/2 (TCP) connections in parallel.
// Similar to Chrome's "Happy Eyeballs" approach, this starts both connection types simultaneously
// and uses whichever connects first.
// The client will remember which protocol worked for each host and use it directly on subsequent requests.
// This option is ignored if WithForceHttp1 or WithDisableHttp3 is set.
func WithProtocolRacing() HttpClientOption {
	return func(config *httpClientConfig) {
		config.enableProtocolRacing = true
	}
}

// WithClientProfile configures a TLS client to use the specified client profile.
func WithClientProfile(clientProfile profiles.ClientProfile) HttpClientOption {
	return func(config *httpClientConfig) {
		config.clientProfile = clientProfile
	}
}

// WithDefaultHeaders configures a TLS client to use a set of default headers if none are specified on the request.
func WithDefaultHeaders(defaultHeaders http.Header) HttpClientOption {
	return func(config *httpClientConfig) {
		config.defaultHeaders = defaultHeaders
	}
}

// WithBrowserHeaders adds the navigation headers of the client profile's
// browser (see BrowserHeaders), with the browser's header order, to every
// request that carries no headers of its own. A request with any header set,
// other than the header order keys, is left as it is, and WithDefaultHeaders
// takes precedence. Profiles without a template get nothing, see BrowserHeaders.
//
// Chromium sends no priority header over HTTP/1.1. It is left out for http://
// URLs and with WithForceHttp1, but not when a server picks HTTP/1.1 itself.
func WithBrowserHeaders() HttpClientOption {
	return func(config *httpClientConfig) {
		config.browserHeaders = true
	}
}

// WithServerNameOverwrite configures a TLS client to overwrite the server name being used for certificate verification and in the client hello.
// This option does only work properly if WithInsecureSkipVerify is set to true in addition
func WithServerNameOverwrite(serverName string) HttpClientOption {
	return func(config *httpClientConfig) {
		config.serverNameOverwrite = serverName
	}
}

// WithDisableIPV6 configures a dialer to use tcp4 network argument
func WithDisableIPV6() HttpClientOption {
	return func(config *httpClientConfig) {
		config.disableIPV6 = true
	}
}

// WithDisableIPV4 configures a dialer to use tcp6 network argument
func WithDisableIPV4() HttpClientOption {
	return func(config *httpClientConfig) {
		config.disableIPV4 = true
	}
}

// WithBandwidthTracker configures a client to track the bandwidth used by the client.
func WithBandwidthTracker() HttpClientOption {
	return func(config *httpClientConfig) {
		config.enabledBandwidthTracker = true
	}
}

// WithConnectHeaders configures a client to use the specified headers for the CONNECT request.
//
// The client writes Host itself and, when no User-Agent is given, Go's own. The
// headers go out in the order named under http.HeaderOrderKey, spelled either
// way, and alphabetically when no order is given. Chrome sends three on a
// CONNECT: Host, Proxy-Connection: keep-alive and User-Agent, in that order.
func WithConnectHeaders(headers http.Header) HttpClientOption {
	return func(config *httpClientConfig) {
		config.connectHeaders = headers
	}
}

// WithPreHook adds a pre-request hook that is called before each request is sent.
// Multiple hooks can be added and they will be executed in the order they were added.
// If any hook returns an error, the request is aborted and subsequent hooks are not called.
func WithPreHook(hook PreRequestHookFunc) HttpClientOption {
	return func(config *httpClientConfig) {
		config.preHooks = append(config.preHooks, hook)
	}
}

// WithPostHook adds a post-response hook that is called after each request completes.
// Multiple hooks can be added and they will be executed in the order they were added.
// All hooks are always executed, even if the request failed or a previous hook panicked.
func WithPostHook(hook PostResponseHookFunc) HttpClientOption {
	return func(config *httpClientConfig) {
		config.postHooks = append(config.postHooks, hook)
	}
}

// WithDialContext sets a custom dialer for TCP connections, allowing advanced networking
// (Zero-DNS, socket tagging, DPI bypass).
//
// WARNING: This overrides built-in proxy settings. If you need a proxy, you must handle the CONNECT handshake manually.
// CHECK: https://github.com/bogdanfinn/tls-client/pull/218#issuecomment-3858171801
func WithDialContext(dialContext func(ctx context.Context, network, addr string) (net.Conn, error)) HttpClientOption {
	return func(config *httpClientConfig) {
		config.dialContext = dialContext
	}
}
