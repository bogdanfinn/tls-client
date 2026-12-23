const koffi = require('koffi');
const fs = require("fs")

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
    "forceHttp1": false,
    "withDebug": false,
    "withRandomTLSExtensionOrder": false,
    "isByteResponse": true,
    "isByteRequest": false,
    "catchPanics": false,
    "timeoutSeconds": 30,
    "timeoutMilliseconds": 0,
    "certificatePinningHosts": {},
    "proxyUrl": "",
    "isRotatingProxy": false,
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
    "requestUrl": "https://avatars.githubusercontent.com/u/17678241?v=4",
    "requestMethod": "GET",
    "requestBody": "",
    "requestCookies": []
}

// call the library with the requestPayload as string
const response = tlsClientLibrary.request(JSON.stringify(requestPayload));

// convert response string to json
const responseObject = JSON.parse(response)

const base64Data = responseObject.body.replace(/^data:image\/png;base64,/, "");

const done = fs.writeFile("./example.png", base64Data, 'base64', () => {

})