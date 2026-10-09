"""Strict CSP (no inline script/style), other browser hardening headers, and no-store for the API."""
CSP = ("default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
EXTRA = {
    "Content-Security-Policy": CSP,
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def security_headers(get_response):
    def middleware(request):
        response = get_response(request)
        for name, value in EXTRA.items():
            response.setdefault(name, value)
        if request.path.startswith("/api/"):
            response["Cache-Control"] = "no-store"  # responses can hold ciphertext and wrapped keys
        return response

    return middleware
