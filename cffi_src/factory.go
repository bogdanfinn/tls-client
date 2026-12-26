// tls_client_cffi_src provides and manages a CFFI (C Foreign Function Interface) which allows code in other languages to interact with the module.
package tls_client_cffi_src

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/bogdanfinn/tls-client/profiles"
	"golang.org/x/net/html/charset"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/cookiejar"
	"github.com/bogdanfinn/fhttp/http2"
	tls_client "github.com/bogdanfinn/tls-client"
	tls "github.com/bogdanfinn/utls"
	"github.com/google/uuid"
)

var clientsLock = sync.Mutex{}

// clients contains all registered clients, mapped by their individual IDs
var clients = make(map[string]tls_client.HttpClient)

// RemoveSession deletes the client with the given sessionId from the client session storage.
func RemoveSession(sessionId string) {
	clientsLock.Lock()
	defer clientsLock.Unlock()
	client, ok := clients[sessionId]
	if !ok {
		return
	}
	client.Close()

	delete(clients, sessionId)
}

// ClearSessionCache empties the client session storage.
func ClearSessionCache() {
	clientsLock.Lock()
	defer clientsLock.Unlock()

	for _, client := range clients {
		client.Close()
	}

	clients = make(map[string]tls_client.HttpClient)
}

// GetClient returns the client with the given sessionId from the client session storage.
// If there is no client with the given sessionId, it returns an error.
func GetClient(sessionId string) (tls_client.HttpClient, error) {
	clientsLock.Lock()
	defer clientsLock.Unlock()

	client, ok := clients[sessionId]

	if !ok {
		return nil, fmt.Errorf("no client found for sessionId: %s", sessionId)
	}

	return client, nil
}

// CreateClient creates a new client from a given RequestInput.
//
// The RequestInput should only contain a TLSClientIdentifier or a CustomTlsClient. If both are provided, an error will be returned.
func CreateClient(requestInput RequestInput) (client tls_client.HttpClient, sessionID string, withSession bool, clientErr *TLSClientError) {
	useSession := true
	sessionId := requestInput.SessionId

	newSessionId := uuid.New().String()
	if sessionId != nil && *sessionId != "" {
		newSessionId = *sessionId
	} else {
		useSession = false
	}

	if requestInput.TLSClientIdentifier != "" && requestInput.CustomTlsClient != nil {
		clientErr := NewTLSClientError(fmt.Errorf("cannot build client out of client identifier and custom tls client information. Please provide only one of them"))

		return nil, newSessionId, useSession, clientErr
	}

	if requestInput.TimeoutSeconds != 0 && requestInput.TimeoutMilliseconds != 0 {
		clientErr := NewTLSClientError(fmt.Errorf("cannot build client with both defined timeout in seconds and timeout in milliseconds. Please provide only one of them"))

		return nil, newSessionId, useSession, clientErr
	}

	tlsClient, err := getTlsClient(requestInput, newSessionId, useSession)
	if err != nil {
		clientErr := NewTLSClientError(fmt.Errorf("failed to build client out of request input: %w", err))

		return nil, newSessionId, useSession, clientErr
	}

	return tlsClient, newSessionId, useSession, nil
}

// BuildRequest constructs a HTTP request from a given RequestInput.
func BuildRequest(input RequestInput) (*http.Request, *TLSClientError) {
	var tlsReq *http.Request
	var err error

	if input.RequestMethod == "" || input.RequestUrl == "" {
		return nil, NewTLSClientError(fmt.Errorf("no request url or request method provided"))
	}

	if input.RequestBody != nil && *input.RequestBody != "" {
		requestBodyString := []byte(*input.RequestBody)
		if input.IsByteRequest {
			requestBodyString, err = base64.StdEncoding.DecodeString(*input.RequestBody)

			if err != nil {
				return nil, NewTLSClientError(fmt.Errorf("failed to base64 decode request body: %w", err))
			}
		}

		requestBody := bytes.NewBuffer(requestBodyString)
		tlsReq, err = http.NewRequest(input.RequestMethod, input.RequestUrl, requestBody)
	} else {
		tlsReq, err = http.NewRequest(input.RequestMethod, input.RequestUrl, nil)
	}

	if err != nil {
		return nil, NewTLSClientError(fmt.Errorf("failed to create request object: %w", err))
	}

	if input.RequestHostOverride != nil {
		tlsReq.Host = *input.RequestHostOverride
	}

	headers := http.Header{}

	for key, value := range input.Headers {
		headers[key] = []string{value}
	}

	// Only when there are headers to order. The order key counts as a header
	// too, and the client's default headers apply to an empty set only, so an
	// order on its own kept them from ever applying.
	if len(headers) > 0 && len(input.HeaderOrder) > 0 {
		headers[http.HeaderOrderKey] = input.HeaderOrder
	}

	tlsReq.Header = headers

	return tlsReq, nil
}

func readAllBodyWithStreamToFile(respBody io.Reader, input RequestInput) ([]byte, error) {
	blockSize := 1024 // 1 KB
	if input.StreamOutputBlockSize != nil {
		blockSize = *input.StreamOutputBlockSize
	}
	// make panics on a negative size, and reading into an empty buffer never reaches EOF.
	if blockSize < 1 {
		return nil, fmt.Errorf("streamOutputBlockSize must be at least 1, got %d", blockSize)
	}

	var respBodyBytes []byte
	var err error
	bodyLen := 0
	f, err := os.OpenFile(*input.StreamOutputPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			fmt.Printf("failed to close file: %v\n", closeErr)
		}
	}()

	buf := make([]byte, blockSize)
	// Read the response body
	for {
		n, readErr := respBody.Read(buf)
		bodyLen += n
		if input.WithDebug {
			fmt.Printf("Reading at: %d\n", bodyLen)
		}
		if _, err = f.Write(buf[:n]); err != nil {
			if input.WithDebug {
				fmt.Printf("Append stream output error: %+v\n", err)
			}

			return nil, err
		}

		if readErr == io.EOF {

			if input.StreamOutputEOFSymbol != nil {
				f.Write([]byte(*input.StreamOutputEOFSymbol))
			}

			break
		} else if readErr != nil {
			if input.WithDebug {
				fmt.Printf("Reading Response Body error: %+v\n", readErr)
			}
			return nil, readErr
		}
	}

	return respBodyBytes, nil
}

// BuildResponse constructs a client response from a given HTTP response. The client response can then be sent to the interface consumer.
func BuildResponse(sessionId string, withSession bool, resp *http.Response, cookies []*http.Cookie, input RequestInput) (Response, *TLSClientError) {
	defer resp.Body.Close()

	isByteResponse := input.IsByteResponse

	ce := resp.Header.Get("Content-Encoding")
	ct := resp.Header.Get("Content-Type")

	var respBodyBytes []byte
	var bodyReader io.Reader

	if !resp.Uncompressed {
		resp.Body = http.DecompressBodyByType(resp.Body, ce)
	}

	bodyReader = resp.Body

	// Content-Length describes the bytes on the wire. It is only a good size
	// estimate for the decoded body when nothing decompresses it.
	// A HEAD response announces the length of a body it does not carry.
	var sizeHint int64
	isHead := resp.Request != nil && resp.Request.Method == http.MethodHead
	if !isHead && (resp.Uncompressed || ce == "" || ce == "identity") {
		sizeHint = resp.ContentLength
	}

	if !isByteResponse {
		// Try to preview a single byte of the body reader to prevent EOF caused by empty bodies.
		// This is probably the best way of reliably detecting empty response bodies,
		// especially when the content-length response header is not present.
		firstByte := make([]byte, 1)
		n, err := io.ReadFull(resp.Body, firstByte)
		if err != nil && !errors.Is(err, io.EOF) {
			return Response{}, NewTLSClientError(err)
		}

		if n == 0 {
			respBodyBytes = nil
		} else {
			bodyReader = io.MultiReader(bytes.NewReader(firstByte[:n]), resp.Body)
			// Automatically detect the charset for non-byte responses
			bodyReader, err = charset.NewReader(bodyReader, ct)
			if err != nil {
				return Response{}, NewTLSClientError(err)
			}

			if input.StreamOutputPath != nil {
				respBodyBytes, err = readAllBodyWithStreamToFile(bodyReader, input)
			} else {
				respBodyBytes, err = readAllWithSizeHint(bodyReader, sizeHint)
			}
			if err != nil {
				return Response{}, NewTLSClientError(err)
			}
		}
	} else {
		var err error
		if input.StreamOutputPath != nil {
			respBodyBytes, err = readAllBodyWithStreamToFile(bodyReader, input)
		} else {
			respBodyBytes, err = readAllWithSizeHint(bodyReader, sizeHint)
		}

		if err != nil {
			return Response{}, NewTLSClientError(err)
		}
	}

	var finalResponse string
	if isByteResponse {
		finalResponse = encodeDataURI(respBodyBytes)
	} else {
		finalResponse = string(respBodyBytes)
	}

	response := Response{
		Id:           uuid.New().String(),
		Status:       resp.StatusCode,
		UsedProtocol: resp.Proto,
		Body:         finalResponse,
		Headers:      resp.Header,
		Target:       "",
		Cookies:      cookiesToMap(cookies),
	}

	if resp.Request != nil && resp.Request.URL != nil {
		response.Target = resp.Request.URL.String()
	}

	if input.WithRawResponse {
		response.RawResponse = buildRawResponseHead(resp)
	}

	if withSession {
		response.SessionId = sessionId
	}

	return response, nil
}

func getTlsClient(requestInput RequestInput, sessionId string, withSession bool) (tls_client.HttpClient, error) {
	clientsLock.Lock()
	defer clientsLock.Unlock()

	tlsClientIdentifier := requestInput.TLSClientIdentifier
	proxyUrl := requestInput.ProxyUrl

	client, ok := clients[sessionId]

	if ok && withSession {
		modifiedClient, changed, err := handleModification(client, proxyUrl, requestInput.FollowRedirects, requestInput.IsRotatingProxy)
		if err != nil {
			return nil, fmt.Errorf("failed to modify existing client: %w", err)
		}

		if changed {
			clients[sessionId] = modifiedClient
		}

		return modifiedClient, nil
	}

	clientProfile := profiles.DefaultClientProfile

	if requestInput.CustomTlsClient != nil {
		clientHelloId, h2Settings, h2SettingsOrder, pseudoHeaderOrder, connectionFlow, priorityFrames, headerPriority, streamId, allowHttp, h3Settings, h3SettingsOrder, h3PriorityParam, h3PseudoHeaderOrder, http3SendGreaseFrames, err := getCustomTlsClientProfile(requestInput.CustomTlsClient)
		if err != nil {
			return nil, fmt.Errorf("can not build http client out of custom tls client information: %w", err)
		}

		clientProfile = profiles.NewClientProfile(clientHelloId, h2Settings, h2SettingsOrder, pseudoHeaderOrder, connectionFlow, priorityFrames, headerPriority, streamId, allowHttp, h3Settings, h3SettingsOrder, h3PriorityParam, h3PseudoHeaderOrder, http3SendGreaseFrames)
	}

	if tlsClientIdentifier != "" {
		clientProfile = getTlsClientProfile(tlsClientIdentifier)
	}

	timeoutOption := tls_client.WithTimeoutSeconds(tls_client.DefaultTimeoutSeconds)

	if requestInput.TimeoutSeconds != 0 {
		timeoutOption = tls_client.WithTimeoutSeconds(requestInput.TimeoutSeconds)
	}

	if requestInput.TimeoutMilliseconds != 0 {
		timeoutOption = tls_client.WithTimeoutMilliseconds(requestInput.TimeoutMilliseconds)
	}

	options := []tls_client.HttpClientOption{
		timeoutOption,
		tls_client.WithClientProfile(clientProfile),
	}

	if requestInput.WithRandomTLSExtensionOrder {
		options = append(options, tls_client.WithRandomTLSExtensionOrder())
	}

	if requestInput.ForceHttp1 {
		options = append(options, tls_client.WithForceHttp1())
	}

	if requestInput.DisableHttp3 {
		options = append(options, tls_client.WithDisableHttp3())
	}

	if requestInput.DisableSessionTickets {
		options = append(options, tls_client.WithDisableSessionTickets())
	}

	if requestInput.WithProtocolRacing {
		options = append(options, tls_client.WithProtocolRacing())
	}

	if requestInput.DisableIPV6 {
		options = append(options, tls_client.WithDisableIPV6())
	}

	if requestInput.DisableIPV4 {
		options = append(options, tls_client.WithDisableIPV4())
	}

	// The transport is built once per session but withRawResponse is set per
	// request, so the headers are always captured. Otherwise the order and case
	// of rawResponse would depend on the request that created the session.
	transportOptions := &tls_client.TransportOptions{}

	if requestInput.TransportOptions != nil {
		transportOptions = &tls_client.TransportOptions{
			DisableKeepAlives:      requestInput.TransportOptions.DisableKeepAlives,
			DisableCompression:     requestInput.TransportOptions.DisableCompression,
			MaxIdleConns:           requestInput.TransportOptions.MaxIdleConns,
			MaxIdleConnsPerHost:    requestInput.TransportOptions.MaxIdleConnsPerHost,
			MaxConnsPerHost:        requestInput.TransportOptions.MaxConnsPerHost,
			MaxResponseHeaderBytes: requestInput.TransportOptions.MaxResponseHeaderBytes,
			WriteBufferSize:        requestInput.TransportOptions.WriteBufferSize,
			ReadBufferSize:         requestInput.TransportOptions.ReadBufferSize,
			IdleConnTimeout:        requestInput.TransportOptions.IdleConnTimeout,
			ReadIdleTimeout:        requestInput.TransportOptions.ReadIdleTimeout,
			PingTimeout:            requestInput.TransportOptions.PingTimeout,
			ResponseHeaderTimeout:  requestInput.TransportOptions.ResponseHeaderTimeout,
			LenientResponseHeaders: requestInput.TransportOptions.LenientResponseHeaders,
			// RootCAs:                requestInput.TransportOptions.RootCAs,
		}
	}

	transportOptions.CaptureRawResponseHeaders = true
	options = append(options, tls_client.WithTransportOptions(transportOptions))

	if requestInput.LocalAddress != nil {
		localAddr, err := net.ResolveTCPAddr("", *requestInput.LocalAddress)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve tcp address from local %s address: %w", *requestInput.LocalAddress, err)
		}

		options = append(options, tls_client.WithLocalAddr(*localAddr))
	}

	if requestInput.CatchPanics {
		options = append(options, tls_client.WithCatchPanics())
	}

	if requestInput.WithBandwidthTracker {
		options = append(options, tls_client.WithBandwidthTracker())
	}

	if len(requestInput.CertificatePinningHosts) > 0 {
		options = append(options, tls_client.WithCertificatePinning(requestInput.CertificatePinningHosts, nil))
	}

	if requestInput.WithDebug {
		options = append(options, tls_client.WithDebug())
	}

	if !requestInput.WithoutCookieJar {
		var jarOptions []tls_client.CookieJarOption
		if requestInput.WithDebug {
			jarOptions = append(jarOptions, tls_client.WithDebugLogger())
		}

		jar, _ := cookiejar.New(nil)
		if requestInput.WithCustomCookieJar {
			jar := tls_client.NewCookieJar(jarOptions...)
			options = append(options, tls_client.WithCookieJar(jar))
		} else {
			options = append(options, tls_client.WithCookieJar(jar))
		}
	}

	if !requestInput.FollowRedirects {
		options = append(options, tls_client.WithNotFollowRedirects())
	}

	if requestInput.InsecureSkipVerify {
		options = append(options, tls_client.WithInsecureSkipVerify())
	}

	if requestInput.DefaultHeaders != nil && len(requestInput.DefaultHeaders) != 0 {
		options = append(options, tls_client.WithDefaultHeaders(requestInput.DefaultHeaders))
	} else if len(requestInput.Headers) == 0 && requestInput.TLSClientIdentifier != "" {
		// A browser profile and no headers at all: the browser's own headers
		// go out instead of Go-http-client. Any header the caller sets turns
		// this off, and so does a defaultHeaders of their own.
		if headers, ok := getTlsClientProfile(requestInput.TLSClientIdentifier).DefaultHeaders(); ok {
			options = append(options, tls_client.WithDefaultHeaders(headers))
		}
	}

	if requestInput.ConnectHeaders != nil && len(requestInput.ConnectHeaders) != 0 {
		options = append(options, tls_client.WithConnectHeaders(requestInput.ConnectHeaders))
	}

	if requestInput.ServerNameOverwrite != nil && *requestInput.ServerNameOverwrite != "" {
		options = append(options, tls_client.WithServerNameOverwrite(*requestInput.ServerNameOverwrite))
	}

	proxy := proxyUrl

	if proxy != nil && *proxy != "" {
		options = append(options, tls_client.WithProxyUrl(*proxy))
	}

	tlsClient, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), options...)
	if err != nil {
		return nil, err
	}

	if withSession {
		clients[sessionId] = tlsClient
	}

	return tlsClient, nil
}

func getCustomTlsClientProfile(customClientDefinition *CustomTlsClient) (tls.ClientHelloID, map[http2.SettingID]uint32, []http2.SettingID, []string, uint32, []http2.Priority, *http2.PriorityParam, uint32, bool, map[uint64]uint64, []uint64, uint32, []string, bool, error) {
	specFactory, err := tls_client.GetSpecFactoryFromJa3String(customClientDefinition.Ja3String, customClientDefinition.SupportedSignatureAlgorithms, customClientDefinition.SupportedDelegatedCredentialsAlgorithms, customClientDefinition.SupportedVersions, customClientDefinition.KeyShareCurves, customClientDefinition.ALPNProtocols, customClientDefinition.ALPSProtocols, customClientDefinition.ECHCandidateCipherSuites.Translate(), customClientDefinition.ECHCandidatePayloads, customClientDefinition.CertCompressionAlgos, customClientDefinition.RecordSizeLimit, customClientDefinition.TrustAnchorsPayload)
	if err != nil {
		return tls.ClientHelloID{}, nil, nil, nil, 0, nil, nil, 0, false, nil, nil, 0, nil, false, err
	}

	resolvedH2Settings := make(map[http2.SettingID]uint32)
	for key, value := range customClientDefinition.H2Settings {
		resolvedKey, ok := tls_client.H2SettingsMap[key]
		if !ok {
			continue
		}

		resolvedH2Settings[resolvedKey] = value
	}

	var resolvedH2SettingsOrder []http2.SettingID
	for _, order := range customClientDefinition.H2SettingsOrder {
		resolvedKey, ok := tls_client.H2SettingsMap[order]
		if !ok {
			continue
		}

		resolvedH2SettingsOrder = append(resolvedH2SettingsOrder, resolvedKey)
	}

	pseudoHeaderOrder := customClientDefinition.PseudoHeaderOrder
	connectionFlow := customClientDefinition.ConnectionFlow

	var priorityFrames []http2.Priority
	for _, priority := range customClientDefinition.PriorityFrames {
		priorityFrames = append(priorityFrames, http2.Priority{
			StreamID: priority.StreamID,
			PriorityParam: http2.PriorityParam{
				StreamDep: priority.PriorityParam.StreamDep,
				Exclusive: priority.PriorityParam.Exclusive,
				Weight:    priority.PriorityParam.Weight,
			},
		})
	}

	var headerPriority *http2.PriorityParam

	if customClientDefinition.HeaderPriority != nil {
		headerPriority = &http2.PriorityParam{
			StreamDep: customClientDefinition.HeaderPriority.StreamDep,
			Exclusive: customClientDefinition.HeaderPriority.Exclusive,
			Weight:    customClientDefinition.HeaderPriority.Weight,
		}
	}

	clientHelloId := tls.ClientHelloID{
		Client:      "Custom",
		Version:     "1",
		Seed:        nil,
		SpecFactory: specFactory,
	}

	// Process HTTP/3 settings
	resolvedH3Settings := make(map[uint64]uint64)
	for key, value := range customClientDefinition.H3Settings {
		resolvedKey, ok := tls_client.H3SettingsMap[key]
		if !ok {
			continue
		}

		resolvedH3Settings[resolvedKey] = value
	}

	var resolvedH3SettingsOrder []uint64
	for _, order := range customClientDefinition.H3SettingsOrder {
		resolvedKey, ok := tls_client.H3SettingsMap[order]
		if !ok {
			continue
		}

		resolvedH3SettingsOrder = append(resolvedH3SettingsOrder, resolvedKey)
	}

	h3PseudoHeaderOrder := customClientDefinition.H3PseudoHeaderOrder
	h3PriorityParam := customClientDefinition.H3PriorityParam
	http3SendGreaseFrames := customClientDefinition.H3SendGreaseFrames

	return clientHelloId, resolvedH2Settings, resolvedH2SettingsOrder, pseudoHeaderOrder, connectionFlow, priorityFrames, headerPriority, customClientDefinition.StreamId, customClientDefinition.AllowHttp, resolvedH3Settings, resolvedH3SettingsOrder, h3PriorityParam, h3PseudoHeaderOrder, http3SendGreaseFrames, nil
}

func getTlsClientProfile(tlsClientIdentifier string) profiles.ClientProfile {
	tlsClientProfile, ok := profiles.MappedTLSClients[tlsClientIdentifier]

	if !ok {
		return profiles.DefaultClientProfile
	}

	return tlsClientProfile
}

func handleModification(client tls_client.HttpClient, proxyUrl *string, followRedirects bool, isRotatingProxy bool) (tls_client.HttpClient, bool, error) {
	changed := false

	if client == nil {
		return client, false, fmt.Errorf("no tls client for modification check")
	}

	if proxyUrl != nil {
		if client.GetProxy() != *proxyUrl || isRotatingProxy {
			err := client.SetProxy(*proxyUrl)
			if err != nil {
				return nil, false, fmt.Errorf("failed to change proxy url of client: %w", err)
			}

			changed = true
		}
	}

	if client.GetFollowRedirect() != followRedirects {
		client.SetFollowRedirect(followRedirects)
		changed = true
	}

	return client, changed, nil
}

func cookiesToMap(cookies []*http.Cookie) map[string]string {
	ret := make(map[string]string, 0)

	for _, c := range cookies {
		ret[c.Name] = c.Value
	}

	return ret
}

// maxBodySizeHint caps how much is allocated up front from a Content-Length
// header, so a lying server cannot make us reserve an arbitrary amount of
// memory before any body bytes arrive. Larger bodies still read fine; they
// just grow past the hint.
const maxBodySizeHint = 128 << 20

// readAllWithSizeHint reads r to EOF like io.ReadAll, but starts with a buffer
// sized from hint (usually Content-Length). io.ReadAll grows from 512 bytes,
// and for large bodies the discarded intermediate buffers add up to several
// times the body size (see issue #165).
func readAllWithSizeHint(r io.Reader, hint int64) ([]byte, error) {
	if hint <= 0 {
		return io.ReadAll(r)
	}
	if hint > maxBodySizeHint {
		hint = maxBodySizeHint
	}

	// One extra byte so reading exactly hint bytes does not force a grow
	// just to observe EOF.
	buf := make([]byte, 0, hint+1)
	for {
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf, nil
			}
			return buf, err
		}
		if len(buf) == cap(buf) {
			// Body is longer than announced: fall back to append's growth.
			buf = append(buf, 0)[:len(buf)]
		}
	}
}

// encodeDataURI returns "data:<mime>;base64,<body>" built in a single
// allocation instead of through Sprintf, EncodeToString and string concat.
func encodeDataURI(body []byte) string {
	prefix := "data:" + http.DetectContentType(body) + ";base64,"
	var sb strings.Builder
	sb.Grow(len(prefix) + base64.StdEncoding.EncodedLen(len(body)))
	sb.WriteString(prefix)
	enc := base64.NewEncoder(base64.StdEncoding, &sb)
	_, _ = enc.Write(body)
	_ = enc.Close()
	return sb.String()
}
