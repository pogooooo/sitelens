import json

ORIGIN = "https://probe.example"
CANARY = "sitelens-synthetic-private-value"
HARDENED = {
    "Content-Type": "text/html",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; form-action 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Set-Cookie": "secure=demo; Secure; HttpOnly; SameSite=Strict",
}


def har_entry(path, headers, body="<html><body>fixture</body></html>", status=200):
    url = ORIGIN + path if path.startswith("/") else path
    return {
        "startedDateTime": "2026-11-01T00:00:00Z",
        "request": {
            "url": url, "method": "GET", "httpVersion": "HTTP/2",
            "headers": [{"name": "Authorization", "value": "Bearer " + CANARY}],
        },
        "response": {
            "status": status, "httpVersion": "HTTP/2",
            "headers": [{"name": key, "value": value} for key, value in headers.items()],
            "content": {"size": len(body.encode()), "text": body},
        },
    }


def encode_har(entries):
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "SiteLens fixture", "version": "1"},
                              "entries": entries}}).encode()


def contract_har():
    vulnerable = {
        "Content-Type": "text/html",
        "Set-Cookie": "fixture=" + CANARY,
        "Server": "nginx/1.22.0",
        "X-Powered-By": "PHP/7.0",
        "Access-Control-Allow-Origin": "*",
    }
    entries = [
        har_entry(f"/record-{i}/{CANARY}?token={CANARY}", vulnerable,
                  f'<html><head><script src="http://external.example/mixed.js"></script></head><body>{CANARY}</body></html>')
        for i in range(60)
    ]
    entries.extend([
        har_entry("/bad-csp", {**HARDENED, "Content-Security-Policy": "default-src *; script-src *"}),
        har_entry("/missing-type", {key: value for key, value in HARDENED.items() if key != "Content-Type"}),
        har_entry("/error-info", HARDENED, "<html><div>Internal Server Error</div></html>"),
        har_entry("/hardened", HARDENED),
        har_entry("https://external.example/out-of-scope", vulnerable),
    ])
    return encode_har(entries)
