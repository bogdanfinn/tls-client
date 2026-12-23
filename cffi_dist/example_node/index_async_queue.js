// use version 2 of koffi: version 3 unloads the library when node exits, which a Go library does not
// support, so the process hangs instead of exiting
const koffi = require('koffi');

// Many requests in flight, one thread waiting for all of them.
//
// request.async (see index_async.js) blocks one thread of the libuv pool per request, so only
// UV_THREADPOOL_SIZE requests (4 by default) run at the same time. requestAsync returns a ticket at
// once and waitNext hands back whichever request finishes next, so one pool thread is enough.
// Both need a shared library newer than version 1.18.1.

// load the tls-client shared package for your OS (pass its path as the first argument)
const tlsClientLibrary = koffi.load(process.argv[2] || './../dist/tls-client-darwin-arm64.dylib');

const requestAsync = tlsClientLibrary.func('uint64_t requestAsync(const char *payload)');
const waitNext = tlsClientLibrary.func('const char *waitNext(int timeoutMs, _Out_ uint64_t *ticket)');
const freeMemory = tlsClientLibrary.func('void freeMemory(const char *id)');

const pending = new Map(); // ticket -> resolve function of the promise
let waiting = false;

function send(payload) {
    return new Promise((resolve) => {
        const ticket = requestAsync(JSON.stringify(payload));
        // Results are handled in a callback on this thread, so none can come in before the ticket is stored.
        pending.set(Number(ticket), resolve);

        if (!waiting) {
            waitForResults();
        }
    });
}

// Runs only while requests are in flight, so node can exit when all of them are done.
function waitForResults() {
    waiting = true;

    const ticket = [0];

    // waits up to one second on a pool thread, the event loop stays free
    waitNext.async(1000, ticket, (err, response) => {
        if (err) {
            throw err;
        }

        while (response !== null) {
            settle(Number(ticket[0]), response);
            // take everything else that is finished already, without waiting
            response = waitNext(0, ticket);
        }

        if (pending.size > 0) {
            waitForResults();
        } else {
            waiting = false;
        }
    });
}

function settle(ticket, response) {
    // convert response string to json
    const responseObject = JSON.parse(response);
    freeMemory(responseObject.id);

    const resolve = pending.get(ticket);
    pending.delete(ticket);
    resolve(responseObject);
}

const url = process.argv[3] || 'https://tls.peet.ws/api/clean';

const requests = Array.from({length: 20}, () => send({
    "tlsClientIdentifier": "chrome_150",
    "requestUrl": url,
    "requestMethod": "GET",
    "timeoutSeconds": 30
}));

Promise.all(requests).then((responses) => {
    for (const response of responses) {
        // a failed request has status 0 and the error message in body
        console.log(response.status, response.body.slice(0, 80));
    }
});
