// use version 2 of koffi: version 3 unloads the library when node exits, which a Go library does not
// support, so the process hangs instead of exiting after an async call
const koffi = require('koffi');

// load the tls-client shared package for your OS you are currently running your nodejs script (i'm running on mac)
const library = koffi.load('./../dist/tls-client-xgo-1.16.0-darwin-amd64.dylib');
const tlsClientLibrary = {
    'request': library.func('request', 'string', ['string']),
    'getCookiesFromSession': library.func('getCookiesFromSession', 'string', ['string']),
    'addCookiesToSession': library.func('addCookiesToSession', 'string', ['string']),
    'freeMemory': library.func('freeMemory', 'void', ['string']),
    'destroyAll': library.func('destroyAll', 'string', []),
    'destroySession': library.func('destroySession', 'string', ['string'])
};

const requestPayload = {
    "tlsClientIdentifier": "chrome_150",
    "followRedirects": false,
    "insecureSkipVerify": false,
    "withoutCookieJar": false,
    "withCustomCookieJar": false,
    "isByteRequest": false,
    "forceHttp1": false,
    "withRandomTLSExtensionOrder": false,
    "timeoutSeconds": 30,
    "timeoutMilliseconds": 0,
    "sessionId": "my-session-id",
    "proxyUrl": "",
    "isRotatingProxy": false,
    "certificatePinningHosts": {},
    "headers": {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.9",
        "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
        "accept-encoding": "gzip, deflate, br",
        "accept-language": "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
    },
    "headerOrder": [
        "accept",
        "user-agent",
        "accept-encoding",
        "accept-language"
    ],
    "requestUrl": "https://microsoft.com",
    "requestMethod": "GET",
    "requestBody": "",
    "requestCookies": []
}

// call the library with the requestPayload as string
const requestPromise = new Promise((resolve, reject) => {
    tlsClientLibrary.request.async(JSON.stringify(requestPayload), (err, response) => {
        // convert response string to json
        const responseObject = JSON.parse(response)

        console.log(responseObject)
        tlsClientLibrary.freeMemory(responseObject.id)
        resolve(responseObject)
    })
})


const payload = {
    sessionId: 'my-session-id',
    url: "https://microsoft.com",
}

// the session only exists once the first request has created it, so wait for that
const cookiePromise = requestPromise.then(() => new Promise((resolve, reject) => {
    tlsClientLibrary.getCookiesFromSession.async(JSON.stringify(payload), (err, cookiesResponse) => {
        const cookiesInSession = JSON.parse(cookiesResponse)

        console.log(cookiesInSession)
        tlsClientLibrary.freeMemory(cookiesInSession.id)
        resolve(cookiesInSession)
    })
}))