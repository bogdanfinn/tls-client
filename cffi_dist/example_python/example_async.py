import ctypes
import json
import sys
import threading
from concurrent.futures import Future

# Many requests in flight, one thread waiting for all of them.
#
# request() blocks the calling thread until the response is in, so every
# in-flight request costs one OS thread. requestAsync() returns a ticket at
# once and waitNext() hands back whichever request finishes next.

# load the tls-client shared package for your OS (pass its path as the first argument)
library = ctypes.cdll.LoadLibrary(sys.argv[1] if len(sys.argv) > 1 else './../dist/tls-client-darwin-arm64.dylib')

requestAsync = library.requestAsync
requestAsync.argtypes = [ctypes.c_char_p]
requestAsync.restype = ctypes.c_ulonglong

waitNext = library.waitNext
waitNext.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_ulonglong)]
waitNext.restype = ctypes.c_void_p

freeMemory = library.freeMemory
freeMemory.argtypes = [ctypes.c_char_p]

pending = {}  # ticket -> Future
pending_lock = threading.Lock()


def poll_loop():
    ticket = ctypes.c_ulonglong(0)
    while True:
        # wait up to one second for the next finished request
        ptr = waitNext(1000, ctypes.byref(ticket))
        if ptr is None:
            continue

        response = json.loads(ctypes.string_at(ptr))
        freeMemory(response['id'].encode('utf-8'))

        with pending_lock:
            future = pending.pop(ticket.value)
        future.set_result(response)


def send(payload):
    future = Future()
    # poll_loop can get the result before requestAsync has returned the ticket,
    # the lock makes it wait until the ticket is stored
    with pending_lock:
        ticket = requestAsync(json.dumps(payload).encode('utf-8'))
        pending[ticket] = future
    return future


threading.Thread(target=poll_loop, daemon=True).start()

url = sys.argv[2] if len(sys.argv) > 2 else 'https://tls.peet.ws/api/clean'
futures = [
    send({
        "tlsClientIdentifier": "chrome_150",
        "requestUrl": url,
        "requestMethod": "GET",
        "timeoutSeconds": 30,
    })
    for _ in range(20)
]

for future in futures:
    response = future.result()
    print(response['status'], response['body'][:80])
