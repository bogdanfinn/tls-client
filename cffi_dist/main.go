package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sync"
	"time"
	"unsafe"

	http "github.com/bogdanfinn/fhttp"
	tls_client_cffi_src "github.com/bogdanfinn/tls-client/cffi_src"
	"github.com/google/uuid"
)

var (
	unsafePointers    = make(map[string]*C.char)
	unsafePointersLck = sync.Mutex{}
)

//export freeMemory
func freeMemory(responseId *C.char) {
	responseIdString := C.GoString(responseId)

	unsafePointersLck.Lock()
	defer unsafePointersLck.Unlock()

	ptr, ok := unsafePointers[responseIdString]

	if !ok {
		return
	}

	C.free(unsafe.Pointer(ptr))

	delete(unsafePointers, responseIdString)
}

//export destroyAll
func destroyAll() *C.char {
	tls_client_cffi_src.ClearSessionCache()

	out := tls_client_cffi_src.DestroyOutput{
		Id:      uuid.New().String(),
		Success: true,
	}

	jsonResponse, marshallError := json.Marshal(out)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export destroySession
func destroySession(destroySessionParams *C.char) *C.char {
	destroySessionParamsJson := C.GoString(destroySessionParams)

	destroySessionInput := tls_client_cffi_src.DestroySessionInput{}
	marshallError := json.Unmarshal([]byte(destroySessionParamsJson), &destroySessionInput)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	tls_client_cffi_src.RemoveSession(destroySessionInput.SessionId)

	out := tls_client_cffi_src.DestroyOutput{
		Id:      uuid.New().String(),
		Success: true,
	}

	jsonResponse, marshallError := json.Marshal(out)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse(destroySessionInput.SessionId, true, clientErr)
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export getCookiesFromSession
func getCookiesFromSession(getCookiesParams *C.char) *C.char {
	getCookiesParamsJson := C.GoString(getCookiesParams)

	cookiesInput := tls_client_cffi_src.GetCookiesFromSessionInput{}
	marshallError := json.Unmarshal([]byte(getCookiesParamsJson), &cookiesInput)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	tlsClient, err := tls_client_cffi_src.GetClient(cookiesInput.SessionId)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	u, parsErr := url.Parse(cookiesInput.Url)
	if parsErr != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(parsErr)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	cookies := tlsClient.GetCookies(u)

	out := tls_client_cffi_src.CookiesFromSessionOutput{
		Id:      uuid.New().String(),
		Cookies: transformCookies(cookies),
	}

	jsonResponse, marshallError := json.Marshal(out)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export addCookiesToSession
func addCookiesToSession(addCookiesParams *C.char) *C.char {
	addCookiesParamsJson := C.GoString(addCookiesParams)

	cookiesInput := tls_client_cffi_src.AddCookiesToSessionInput{}
	marshallError := json.Unmarshal([]byte(addCookiesParamsJson), &cookiesInput)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	tlsClient, err := tls_client_cffi_src.GetClient(cookiesInput.SessionId)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	u, parsErr := url.Parse(cookiesInput.Url)
	if parsErr != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(parsErr)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	tlsClient.SetCookies(u, buildCookies(cookiesInput.Cookies))

	allCookies := tlsClient.GetCookies(u)

	out := tls_client_cffi_src.CookiesFromSessionOutput{
		Id:      uuid.New().String(),
		Cookies: transformCookies(allCookies),
	}

	jsonResponse, marshallError := json.Marshal(out)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

// asyncRequests carries finished requestAsync results to waitNext.
var asyncRequests = tls_client_cffi_src.NewAsyncQueue[unsafe.Pointer](4096)

// requestAsync starts a request like request() and returns at once with a
// ticket (never 0). The result is collected with waitNext. The payload is
// copied before returning, so the caller may free it right away.
//
//export requestAsync
func requestAsync(requestParams *C.char) C.ulonglong {
	payload := C.GoString(requestParams)

	ticket := asyncRequests.Submit(func() unsafe.Pointer {
		cPayload := C.CString(payload)
		defer C.free(unsafe.Pointer(cPayload))

		return unsafe.Pointer(request(cPayload))
	})

	return C.ulonglong(ticket)
}

// waitNext returns the result of the next finished requestAsync call and
// writes its ticket to *ticket. timeoutMs 0 only checks, a negative value
// waits until a result arrives, a positive one waits at most that many
// milliseconds. It returns NULL, leaving *ticket untouched, when nothing
// finished in time. The result is the same JSON request() returns and is
// released with freeMemory(id).
//
// There is one queue per process, so collect results in one place: two threads
// that each run their own waitNext loop take each other's results. While a
// thread waits, a result can arrive before requestAsync has returned its
// ticket, so store the ticket under a lock the waiting thread takes too.
//
//export waitNext
func waitNext(timeoutMs C.int, ticket *C.ulonglong) *C.char {
	t, result, ok := asyncRequests.WaitNext(time.Duration(timeoutMs) * time.Millisecond)
	if !ok {
		return nil
	}

	if ticket != nil {
		*ticket = C.ulonglong(t)
	}

	return (*C.char)(result)
}

//export getAllCookiesFromSession
func getAllCookiesFromSession(getAllCookiesParams *C.char) *C.char {
	getAllCookiesParamsJson := C.GoString(getAllCookiesParams)

	cookiesInput := tls_client_cffi_src.GetAllCookiesFromSessionInput{}
	marshallError := json.Unmarshal([]byte(getAllCookiesParamsJson), &cookiesInput)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	tlsClient, err := tls_client_cffi_src.GetClient(cookiesInput.SessionId)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	cookies, err := tls_client_cffi_src.AllCookiesFromSession(tlsClient)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	out := tls_client_cffi_src.AllCookiesFromSessionOutput{
		Id:      uuid.New().String(),
		Cookies: cookies,
	}

	jsonResponse, marshallError := json.Marshal(out)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	responseString := C.CString(string(jsonResponse))

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export setCookiesToSession
func setCookiesToSession(setCookiesParams *C.char) *C.char {
	setCookiesParamsJson := C.GoString(setCookiesParams)

	cookiesInput := tls_client_cffi_src.SetCookiesToSessionInput{}
	marshallError := json.Unmarshal([]byte(setCookiesParamsJson), &cookiesInput)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	tlsClient, err := tls_client_cffi_src.GetClient(cookiesInput.SessionId)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	cookies, err := tls_client_cffi_src.SetCookiesToSession(tlsClient, cookiesInput.Cookies)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	out := tls_client_cffi_src.AllCookiesFromSessionOutput{
		Id:      uuid.New().String(),
		Cookies: cookies,
	}

	jsonResponse, marshallError := json.Marshal(out)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse(cookiesInput.SessionId, true, clientErr)
	}

	responseString := C.CString(string(jsonResponse))

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export request
func request(requestParams *C.char) (out *C.char) {
	// The host can't recover a Go panic, it would end its whole process. This also covers
	// requestAsync, which runs request on a goroutine.
	defer func() {
		if r := recover(); r != nil {
			out = handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(fmt.Errorf("request panicked: %v", r)))
		}
	}()

	requestParamsJson := C.GoString(requestParams)

	requestInput := tls_client_cffi_src.RequestInput{}
	marshallError := json.Unmarshal([]byte(requestParamsJson), &requestInput)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse("", false, clientErr)
	}

	tlsClient, sessionId, withSession, err := tls_client_cffi_src.CreateClient(requestInput)
	if err != nil {
		return handleErrorResponse(sessionId, withSession, err)
	}

	// A client without session is never used again, its HTTP/3 transports would keep their UDP sockets open forever.
	if !withSession {
		defer tlsClient.Close()
	}

	req, err := tls_client_cffi_src.BuildRequest(requestInput)
	if err != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(err)

		return handleErrorResponse(sessionId, withSession, clientErr)
	}

	cookies := buildCookies(requestInput.RequestCookies)

	if tlsClient.GetCookieJar() != nil && len(cookies) > 0 {
		tlsClient.SetCookies(req.URL, cookies)
	} else {
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
	}

	bandwidthMeasurement := tls_client_cffi_src.StartBandwidthMeasurement(tlsClient, requestInput)

	resp, reqErr := tlsClient.Do(req)

	if reqErr != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(fmt.Errorf("failed to do request: %w", reqErr))

		return handleErrorResponseWithBandwidth(sessionId, withSession, clientErr, bandwidthMeasurement.Usage())
	}

	if resp == nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(fmt.Errorf("response is nil"))

		return handleErrorResponseWithBandwidth(sessionId, withSession, clientErr, bandwidthMeasurement.Usage())
	}

	targetCookies := tlsClient.GetCookies(resp.Request.URL)

	response, err := tls_client_cffi_src.BuildResponse(sessionId, withSession, resp, targetCookies, requestInput)
	if err != nil {
		return handleErrorResponseWithBandwidth(sessionId, withSession, err, bandwidthMeasurement.Usage())
	}

	// After BuildResponse, so the fully read body is counted.
	response.Bandwidth = bandwidthMeasurement.Usage()

	jsonResponse, marshallError := json.Marshal(response)

	if marshallError != nil {
		clientErr := tls_client_cffi_src.NewTLSClientError(marshallError)

		return handleErrorResponse(sessionId, withSession, clientErr)
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[response.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export wsConnect
func wsConnect(wsConnectParams *C.char) *C.char {
	wsConnectParamsJson := C.GoString(wsConnectParams)

	wsConnectInput := tls_client_cffi_src.WsConnectInput{}
	if marshallError := json.Unmarshal([]byte(wsConnectParamsJson), &wsConnectInput); marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	out, clientErr := tls_client_cffi_src.WsConnect(wsConnectInput)
	if clientErr != nil {
		sessionId := ""
		withSession := false
		if wsConnectInput.SessionId != nil && *wsConnectInput.SessionId != "" {
			sessionId = *wsConnectInput.SessionId
			withSession = true
		}
		return handleErrorResponse(sessionId, withSession, clientErr)
	}

	jsonResponse, marshallError := json.Marshal(out)
	if marshallError != nil {
		return handleErrorResponse(out.SessionId, out.SessionId != "", tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export wsRead
func wsRead(wsReadParams *C.char) *C.char {
	wsReadParamsJson := C.GoString(wsReadParams)

	wsReadInput := tls_client_cffi_src.WsReadInput{}
	if marshallError := json.Unmarshal([]byte(wsReadParamsJson), &wsReadInput); marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	out, clientErr := tls_client_cffi_src.WsRead(wsReadInput)
	if clientErr != nil {
		return handleErrorResponse("", false, clientErr)
	}

	jsonResponse, marshallError := json.Marshal(out)
	if marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export wsWrite
func wsWrite(wsWriteParams *C.char) *C.char {
	wsWriteParamsJson := C.GoString(wsWriteParams)

	wsWriteInput := tls_client_cffi_src.WsWriteInput{}
	if marshallError := json.Unmarshal([]byte(wsWriteParamsJson), &wsWriteInput); marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	out, clientErr := tls_client_cffi_src.WsWrite(wsWriteInput)
	if clientErr != nil {
		return handleErrorResponse("", false, clientErr)
	}

	jsonResponse, marshallError := json.Marshal(out)
	if marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export wsClose
func wsClose(wsCloseParams *C.char) *C.char {
	wsCloseParamsJson := C.GoString(wsCloseParams)

	wsCloseInput := tls_client_cffi_src.WsCloseInput{}
	if marshallError := json.Unmarshal([]byte(wsCloseParamsJson), &wsCloseInput); marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	out, clientErr := tls_client_cffi_src.WsClose(wsCloseInput)
	if clientErr != nil {
		return handleErrorResponse("", false, clientErr)
	}

	jsonResponse, marshallError := json.Marshal(out)
	if marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

//export wsStats
func wsStats(wsStatsParams *C.char) *C.char {
	wsStatsParamsJson := C.GoString(wsStatsParams)

	wsStatsInput := tls_client_cffi_src.WsStatsInput{}
	if marshallError := json.Unmarshal([]byte(wsStatsParamsJson), &wsStatsInput); marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	out, clientErr := tls_client_cffi_src.WsStats(wsStatsInput)
	if clientErr != nil {
		return handleErrorResponse("", false, clientErr)
	}

	jsonResponse, marshallError := json.Marshal(out)
	if marshallError != nil {
		return handleErrorResponse("", false, tls_client_cffi_src.NewTLSClientError(marshallError))
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[out.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

func handleErrorResponse(sessionId string, withSession bool, err *tls_client_cffi_src.TLSClientError) *C.char {
	return handleErrorResponseWithBandwidth(sessionId, withSession, err, nil)
}

// Failed requests can still use bandwidth (e.g. a metered proxy), so report it.
func handleErrorResponseWithBandwidth(sessionId string, withSession bool, err *tls_client_cffi_src.TLSClientError, bandwidthUsage *tls_client_cffi_src.BandwidthUsage) *C.char {
	response := tls_client_cffi_src.Response{
		Id:        uuid.New().String(),
		Status:    0,
		Body:      err.Error(),
		Headers:   nil,
		Cookies:   nil,
		Bandwidth: bandwidthUsage,
	}

	if withSession {
		response.SessionId = sessionId
	}

	jsonResponse, marshallError := json.Marshal(response)

	if marshallError != nil {
		errStr := C.CString(marshallError.Error())

		return errStr
	}

	responseString := bytesToCString(jsonResponse)

	unsafePointersLck.Lock()
	unsafePointers[response.Id] = responseString
	unsafePointersLck.Unlock()

	return responseString
}

func buildCookies(cookies []tls_client_cffi_src.Cookie) []*http.Cookie {
	var ret []*http.Cookie

	for _, cookie := range cookies {
		ret = append(ret, &http.Cookie{
			Name:     cookie.Name,
			Value:    cookie.Value,
			Path:     cookie.Path,
			Domain:   cookie.Domain,
			Expires:  cookie.Expires.Time,
			MaxAge:   cookie.MaxAge,
			Secure:   cookie.Secure,
			HttpOnly: cookie.HttpOnly,
		})
	}

	return ret
}

func transformCookies(cookies []*http.Cookie) []tls_client_cffi_src.Cookie {
	var ret []tls_client_cffi_src.Cookie

	for _, cookie := range cookies {
		ret = append(ret, tls_client_cffi_src.Cookie{
			Name:     cookie.Name,
			Value:    cookie.Value,
			Path:     cookie.Path,
			Domain:   cookie.Domain,
			MaxAge:   cookie.MaxAge,
			Secure:   cookie.Secure,
			HttpOnly: cookie.HttpOnly,
			Expires: tls_client_cffi_src.Timestamp{
				Time: cookie.Expires,
			},
		})
	}

	return ret
}

func main() {
}

// bytesToCString copies b into a NUL-terminated C buffer owned by the caller
// (release it with C.free / freeMemory). C.CString(string(b)) would first copy
// b into a Go string and then copy that again into C memory; for large
// responses the extra Go copy is the size of the whole JSON (see issue #165).
func bytesToCString(b []byte) *C.char {
	p := C.malloc(C.size_t(len(b) + 1))
	if p == nil {
		panic("tls-client: out of memory allocating response buffer")
	}
	dst := unsafe.Slice((*byte)(p), len(b)+1)
	copy(dst, b)
	dst[len(b)] = 0
	return (*C.char)(p)
}
