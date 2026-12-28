package tls_client_cffi_src

import (
	"encoding/json"
	"fmt"
	"time"

	tls_client "github.com/bogdanfinn/tls-client"
)

type TLSClientError struct {
	err error
}

func NewTLSClientError(err error) *TLSClientError {
	return &TLSClientError{
		err: err,
	}
}

func (e *TLSClientError) Error() string {
	return e.err.Error()
}

type DestroySessionInput struct {
	SessionId string `json:"sessionId"`
}

type DestroyOutput struct {
	Id      string `json:"id"`
	Success bool   `json:"success"`
}

type AddCookiesToSessionInput struct {
	SessionId string   `json:"sessionId"`
	Url       string   `json:"url"`
	Cookies   []Cookie `json:"cookies"`
}

type GetCookiesFromSessionInput struct {
	SessionId string `json:"sessionId"`
	Url       string `json:"url"`
}

type CookiesFromSessionOutput struct {
	Id      string   `json:"id"`
	Cookies []Cookie `json:"cookies"`
}

type GetAllCookiesFromSessionInput struct {
	SessionId string `json:"sessionId"`
}

type SetCookiesToSessionInput struct {
	SessionId string              `json:"sessionId"`
	Cookies   map[string][]Cookie `json:"cookies"`
}

type AllCookiesFromSessionOutput struct {
	Id      string              `json:"id"`
	Cookies map[string][]Cookie `json:"cookies"`
}

// RequestInput is the data a Python client can construct a client and request from.
type RequestInput struct {
	// WithBrowserHeaders sends the navigation headers of the tlsClientIdentifier's
	// browser, with the browser's header order, when "headers" is empty. Only
	// Chrome, Brave and Opera profiles have a template. Not used with a
	// customTlsClient.
	WithBrowserHeaders bool `json:"withBrowserHeaders"`

	CertificatePinningHosts     map[string][]string `json:"certificatePinningHosts"`
	CustomTlsClient             *CustomTlsClient    `json:"customTlsClient"`
	TransportOptions            *TransportOptions   `json:"transportOptions"`
	Headers                     map[string]string   `json:"headers"`
	DefaultHeaders              map[string][]string `json:"defaultHeaders"`
	Retry                       *RetryOptions       `json:"retry"`
	ConnectHeaders              map[string][]string `json:"connectHeaders"`
	LocalAddress                *string             `json:"localAddress"`
	ServerNameOverwrite         *string             `json:"serverNameOverwrite"`
	ProxyUrl                    *string             `json:"proxyUrl"`
	RequestBody                 *string             `json:"requestBody"`
	RequestHostOverride         *string             `json:"requestHostOverride"`
	SessionId                   *string             `json:"sessionId"`
	StreamOutputBlockSize       *int                `json:"streamOutputBlockSize"`
	StreamOutputEOFSymbol       *string             `json:"streamOutputEOFSymbol"`
	StreamOutputPath            *string             `json:"streamOutputPath"`
	RequestMethod               string              `json:"requestMethod"`
	RequestUrl                  string              `json:"requestUrl"`
	TLSClientIdentifier         string              `json:"tlsClientIdentifier"`
	HeaderOrder                 []string            `json:"headerOrder"`
	RequestCookies              []Cookie            `json:"requestCookies"`
	TimeoutMilliseconds         int                 `json:"timeoutMilliseconds"`
	TimeoutSeconds              int                 `json:"timeoutSeconds"`
	CatchPanics                 bool                `json:"catchPanics"`
	FollowRedirects             bool                `json:"followRedirects"`
	ForceHttp1                  bool                `json:"forceHttp1"`
	DisableHttp3                bool                `json:"disableHttp3"`
	DisableSessionTickets       bool                `json:"disableSessionTickets"`
	WithProtocolRacing          bool                `json:"withProtocolRacing"`
	InsecureSkipVerify          bool                `json:"insecureSkipVerify"`
	IsByteRequest               bool                `json:"isByteRequest"`
	IsByteResponse              bool                `json:"isByteResponse"`
	IsRotatingProxy             bool                `json:"isRotatingProxy"`
	DisableIPV6                 bool                `json:"disableIPV6"`
	DisableIPV4                 bool                `json:"disableIPV4"`
	WithDebug                   bool                `json:"withDebug"`
	WithCustomCookieJar         bool                `json:"withCustomCookieJar"`
	WithoutCookieJar            bool                `json:"withoutCookieJar"`
	WithRandomTLSExtensionOrder bool                `json:"withRandomTLSExtensionOrder"`
	// WithBandwidthTracker adds "bandwidth" to the response. Must be set when the session is created.
	WithBandwidthTracker bool `json:"withBandwidthTracker"`
	// WithRawResponse adds "rawResponse" to the response: the status line and
	// headers as HTTP/1.1 text, in wire order and case over HTTP/1.x and in
	// arrival order over HTTP/2. HTTP/3 headers are canonical and sorted. The
	// body stays in "body".
	WithRawResponse bool `json:"withRawResponse"`
}

// CustomTlsClient contains custom TLS specifications to construct a client from.
type CustomTlsClient struct {
	H2Settings                              map[string]uint32     `json:"h2Settings"`
	H2SettingsOrder                         []string              `json:"h2SettingsOrder"`
	H3Settings                              map[string]uint64     `json:"h3Settings"`
	H3SettingsOrder                         []string              `json:"h3SettingsOrder"`
	H3PseudoHeaderOrder                     []string              `json:"h3PseudoHeaderOrder"`
	HeaderPriority                          *PriorityParam        `json:"headerPriority"`
	CertCompressionAlgos                    []string              `json:"certCompressionAlgos"`
	Ja3String                               string                `json:"ja3String"`
	TrustAnchorsPayload                     string                `json:"trustAnchorsPayload"`
	KeyShareCurves                          []string              `json:"keyShareCurves"`
	ALPNProtocols                           []string              `json:"alpnProtocols"`
	ALPSProtocols                           []string              `json:"alpsProtocols"`
	ECHCandidatePayloads                    []uint16              `json:"ECHCandidatePayloads"`
	ECHCandidateCipherSuites                CandidateCipherSuites `json:"ECHCandidateCipherSuites"`
	PriorityFrames                          []PriorityFrames      `json:"priorityFrames"`
	PseudoHeaderOrder                       []string              `json:"pseudoHeaderOrder"`
	SupportedDelegatedCredentialsAlgorithms []string              `json:"supportedDelegatedCredentialsAlgorithms"`
	SupportedSignatureAlgorithms            []string              `json:"supportedSignatureAlgorithms"`
	SupportedVersions                       []string              `json:"supportedVersions"`
	ConnectionFlow                          uint32                `json:"connectionFlow"`
	RecordSizeLimit                         uint16                `json:"recordSizeLimit"`
	StreamId                                uint32                `json:"streamId"`
	H3PriorityParam                         uint32                `json:"h3PriorityParam"`
	H3SendGreaseFrames                      bool                  `json:"h3SendGreaseFrames"`
	AllowHttp                               bool                  `json:"allowHttp"`
}

type CandidateCipherSuites []CandidateCipherSuite

func (c CandidateCipherSuites) Translate() []tls_client.CandidateCipherSuites {
	suites := make([]tls_client.CandidateCipherSuites, len(c))
	for i, suite := range c {
		suites[i] = tls_client.CandidateCipherSuites{
			KdfId:  suite.KdfId,
			AeadId: suite.AeadId,
		}
	}

	return suites
}

type CandidateCipherSuite struct {
	KdfId  string `json:"kdfId"`
	AeadId string `json:"aeadId"`
}

// TransportOptions contains settings for the underlying http transport of the tls client
type TransportOptions struct {
	// IdleConnTimeout is the maximum amount of time an idle (keep-alive)
	// connection will remain idle before closing itself. Zero means no limit.
	IdleConnTimeout        *time.Duration `json:"idleConnTimeout"`
	MaxIdleConns           int            `json:"maxIdleConns"`
	MaxIdleConnsPerHost    int            `json:"maxIdleConnsPerHost"`
	MaxConnsPerHost        int            `json:"maxConnsPerHost"`
	MaxResponseHeaderBytes int64          `json:"maxResponseHeaderBytes"` // Zero means to use a default limit.
	WriteBufferSize        int            `json:"writeBufferSize"`        // If zero, a default (currently 4KB) is used.
	ReadBufferSize         int            `json:"readBufferSize"`         // If zero, a default (currently 4KB) is used.
	DisableKeepAlives      bool           `json:"disableKeepAlives"`
	DisableCompression     bool           `json:"disableCompression"`
	// ReadIdleTimeout sends an HTTP/2 health-check PING when no frame has been
	// received for this long. Zero disables it.
	ReadIdleTimeout time.Duration `json:"readIdleTimeout"`
	// PingTimeout closes the connection when that PING is not acknowledged in
	// time. Zero means 15 seconds.
	PingTimeout time.Duration `json:"pingTimeout"`
	// ResponseHeaderTimeout is the time to wait for the response headers after
	// the request has been written, over HTTP/1.1 and HTTP/2. Zero means no
	// timeout.
	ResponseHeaderTimeout time.Duration `json:"responseHeaderTimeout"`
	// LenientResponseHeaders skips malformed header lines in HTTP/1.x
	// responses instead of failing the request. Like all transport
	// options it must be set when the session is created.
	LenientResponseHeaders bool `json:"lenientResponseHeaders"`
}

type PriorityFrames struct {
	PriorityParam PriorityParam `json:"priorityParam"`
	StreamID      uint32        `json:"streamID"`
}

type PriorityParam struct {
	StreamDep uint32 `json:"streamDep"`
	Exclusive bool   `json:"exclusive"`
	Weight    uint8  `json:"weight"`
}

type Cookie struct {
	Expires  Timestamp `json:"expires"`
	Domain   string    `json:"domain"`
	Name     string    `json:"name"`
	Path     string    `json:"path"`
	Value    string    `json:"value"`
	MaxAge   int       `json:"maxAge"`
	Secure   bool      `json:"secure"`
	HttpOnly bool      `json:"httpOnly"`
}

type Timestamp struct {
	time.Time
}

func (p *Timestamp) UnmarshalJSON(bytes []byte) error {
	var raw int64
	err := json.Unmarshal(bytes, &raw)
	if err != nil {
		return fmt.Errorf("error decoding timestamp: %w", err)
	}

	p.Time = time.Unix(raw, 0)

	return nil
}

func (p *Timestamp) MarshalJSON() ([]byte, error) {
	stamp := fmt.Sprintf("%d", p.Unix())
	return []byte(stamp), nil
}

// Response is the response that is sent back to the Python client.
type Response struct {
	Cookies      map[string]string   `json:"cookies"`
	Headers      map[string][]string `json:"headers"`
	Id           string              `json:"id"`
	Body         string              `json:"body"`
	SessionId    string              `json:"sessionId,omitempty"`
	Target       string              `json:"target"`
	UsedProtocol string              `json:"usedProtocol"`
	Bandwidth    *BandwidthUsage     `json:"bandwidth,omitempty"`
	// RawResponse is the status line and headers as HTTP/1.1 text, set when
	// the request had withRawResponse.
	RawResponse string `json:"rawResponse,omitempty"`
	Status      int    `json:"status"`
}

// RetryOptions retries transport errors, 429 and 5xx responses other than 501,
// whatever the request method, with exponential backoff between the attempts.
// It must be set when the session is created.
type RetryOptions struct {
	// MaxRetries is how many times a request is sent again after the first attempt.
	MaxRetries int `json:"maxRetries"`
	// MinBackoffMilliseconds is the wait before the first retry. Zero means 500.
	MinBackoffMilliseconds int `json:"minBackoffMilliseconds"`
	// MaxBackoffMilliseconds caps every wait, including Retry-After. Zero means 30000.
	MaxBackoffMilliseconds int `json:"maxBackoffMilliseconds"`
}

// BandwidthUsage is measured on the raw connection, so TLS and header overhead are included.
// Per-request numbers are only exact when requests on a session don't run concurrently.
type BandwidthUsage struct {
	DownloadedBytes        int64 `json:"downloadedBytes"`
	UploadedBytes          int64 `json:"uploadedBytes"`
	TotalBytes             int64 `json:"totalBytes"`
	SessionDownloadedBytes int64 `json:"sessionDownloadedBytes"`
	SessionUploadedBytes   int64 `json:"sessionUploadedBytes"`
	SessionTotalBytes      int64 `json:"sessionTotalBytes"`
}

// WsConnectInput contains the parameters for establishing a WebSocket connection.
// Either SessionId (to reuse an existing TLS session) or TLSClientIdentifier / CustomTlsClient
// (to create an inline client) must be provided.
type WsConnectInput struct {
	SessionId                    *string           `json:"sessionId"`
	CustomTlsClient              *CustomTlsClient  `json:"customTlsClient"`
	ProxyUrl                     *string           `json:"proxyUrl"`
	ServerNameOverwrite          *string           `json:"serverNameOverwrite"`
	Url                          string            `json:"url"`
	TLSClientIdentifier          string            `json:"tlsClientIdentifier"`
	Headers                      map[string]string `json:"headers"`
	HeaderOrder                  []string          `json:"headerOrder"`
	HandshakeTimeoutMilliseconds int               `json:"handshakeTimeoutMilliseconds"`
	ReadBufferSize               int               `json:"readBufferSize"`
	WriteBufferSize              int               `json:"writeBufferSize"`
	InsecureSkipVerify           bool              `json:"insecureSkipVerify"`
	WithRandomTLSExtensionOrder  bool              `json:"withRandomTLSExtensionOrder"`
	DisableIPV6                  bool              `json:"disableIPV6"`
	DisableIPV4                  bool              `json:"disableIPV4"`
}

// WsConnectOutput is returned after a successful WebSocket handshake.
type WsConnectOutput struct {
	Id           string `json:"id"`
	ConnectionId string `json:"connectionId"`
	SessionId    string `json:"sessionId,omitempty"`
	Status       int    `json:"status"`
}

// WsReadInput contains the parameters for reading a single message from a WebSocket connection.
type WsReadInput struct {
	ConnectionId        string `json:"connectionId"`
	TimeoutMilliseconds int    `json:"timeoutMilliseconds"`
}

// WsReadOutput contains a message received from a WebSocket connection.
// MessageType 1 = text, 2 = binary (Data is base64-encoded for binary messages).
type WsReadOutput struct {
	Id           string `json:"id"`
	ConnectionId string `json:"connectionId"`
	MessageType  int    `json:"messageType"`
	Data         string `json:"data"`
}

// WsWriteInput contains the parameters for sending a message over a WebSocket connection.
// For binary messages (MessageType 2), Data must be base64-encoded.
// TimeoutMilliseconds > 0 bounds how long the write may block (peer not reading, dead path); a write
// that times out closes the connection. 0 = no deadline.
type WsWriteInput struct {
	ConnectionId        string `json:"connectionId"`
	Data                string `json:"data"`
	MessageType         int    `json:"messageType"`
	TimeoutMilliseconds int    `json:"timeoutMilliseconds"`
}

// WsWriteOutput is returned after sending a WebSocket message.
type WsWriteOutput struct {
	Id           string `json:"id"`
	ConnectionId string `json:"connectionId"`
	Success      bool   `json:"success"`
}

// WsCloseInput contains the parameters for closing a WebSocket connection.
type WsCloseInput struct {
	ConnectionId string `json:"connectionId"`
}

// WsCloseOutput is returned after closing a WebSocket connection.
type WsCloseOutput struct {
	Id      string `json:"id"`
	Success bool   `json:"success"`
}

// WsStatsInput contains the parameters for reading a WebSocket connection's diagnostics.
type WsStatsInput struct {
	ConnectionId string `json:"connectionId"`
}

// WsStatsOutput is a diagnostic snapshot of a WebSocket connection. Counters are application
// messages (not control frames). MsSince* are -1 when nothing was read / written yet.
type WsStatsOutput struct {
	Tcp                 *WsTcpInfo `json:"tcp,omitempty"`
	Id                  string     `json:"id"`
	ConnectionId        string     `json:"connectionId"`
	LocalAddr           string     `json:"localAddr"`
	RemoteAddr          string     `json:"remoteAddr"`
	AgeMs               int64      `json:"ageMs"`
	MessagesRead        int64      `json:"messagesRead"`
	MessagesWritten     int64      `json:"messagesWritten"`
	BytesRead           int64      `json:"bytesRead"`
	BytesWritten        int64      `json:"bytesWritten"`
	MsSinceLastRead     int64      `json:"msSinceLastRead"`
	MsSinceLastWrite    int64      `json:"msSinceLastWrite"`
	LastWriteDurationMs int64      `json:"lastWriteDurationMs"`
	MaxWriteDurationMs  int64      `json:"maxWriteDurationMs"`
	UnreadPending       bool       `json:"unreadPending"`
}

// WsTcpInfo is the kernel's view of the TCP socket (linux TCP_INFO). With a proxy this is the
// connection to the proxy. Growing Unacked / Retransmits with a stale MsSinceLastAckRecv means
// our bytes are not being acknowledged: the path is dead even though writes still "succeed".
type WsTcpInfo struct {
	State               uint8  `json:"state"` // 1 = ESTABLISHED
	Retransmits         uint8  `json:"retransmits"`
	Backoff             uint8  `json:"backoff"`
	RtoMs               uint32 `json:"rtoMs"`
	RttMs               uint32 `json:"rttMs"`
	Unacked             uint32 `json:"unacked"`
	Lost                uint32 `json:"lost"`
	TotalRetrans        uint32 `json:"totalRetrans"`
	NotsentBytes        uint32 `json:"notsentBytes"`
	MsSinceLastDataSent uint32 `json:"msSinceLastDataSent"`
	MsSinceLastDataRecv uint32 `json:"msSinceLastDataRecv"`
	MsSinceLastAckRecv  uint32 `json:"msSinceLastAckRecv"`
}
