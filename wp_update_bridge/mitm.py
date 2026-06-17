import socket
import ssl

from . import certs, config, http_forward


TLS_CIPHERS = (
    "ECDHE-RSA-AES128-SHA:"
    "ECDHE-RSA-AES256-SHA:"
    "ECDHE-RSA-AES128-SHA256:"
    "ECDHE-RSA-AES256-SHA384:"
    "AES128-SHA:"
    "AES256-SHA:"
    "AES128-SHA256:"
    "AES256-SHA256:"
    "DES-CBC3-SHA:"
    "DEFAULT:"
    "@SECLEVEL=0"
)


def build_server_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if hasattr(ssl, "TLSVersion"):
        context.minimum_version = ssl.TLSVersion.TLSv1
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.options |= getattr(ssl, "OP_NO_TLSv1_3", 0)
    context.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    try:
        context.set_ciphers(TLS_CIPHERS)
    except ssl.SSLError as exc:
        print(f"[TLS WARN] Could not apply legacy cipher list: {exc}")
    try:
        context.set_ecdh_curve("prime256v1")
    except (ssl.SSLError, NotImplementedError, ValueError):
        pass
    context.load_cert_chain(str(certs.LEAF_PEM_PATH), str(certs.LEAF_KEY_PATH))
    return context


def log_client_hello_prefix(prefix):
    if not config.DEBUG_TLS:
        return
    rendered = " ".join(f"{byte:02x}" for byte in prefix)
    print(f"[TLS DEBUG] First bytes after CONNECT: {rendered}")
    if len(prefix) >= 3 and prefix[0] == 0x16:
        record_version = prefix[1:3]
        label = {
            b"\x03\x01": "TLS 1.0 record",
            b"\x03\x02": "TLS 1.1 record",
            b"\x03\x03": "TLS 1.2 record",
        }.get(record_version, f"TLS record 0x{record_version.hex()}")
        print(f"[TLS DEBUG] TLS ClientHello started: {label}")


def handle_intercepted_tunnel(client, context):
    print("[TLS MITM] Waiting for phone TLS handshake...")
    tls_sock = None
    try:
        tls_sock = context.wrap_socket(client, server_side=True)
        print("[TLS MITM] Handshake OK")
        print(f"[TLS MITM] Negotiated version: {tls_sock.version()}")

        request = http_forward.read_http_request(tls_sock)
        if request is None:
            print("[TLS MITM] Phone closed before sending decrypted HTTP request")
            return

        print(f"[DECRYPTED REQUEST] {request.method.upper()} {request.target} {request.version}")
        response = http_forward.forward_decrypted_to_community(request)
        tls_sock.sendall(response)
    except (ssl.SSLError, OSError, ConnectionResetError, BrokenPipeError) as exc:
        print(f"[TLS MITM ERROR] TLS handshake/decrypt failed: {exc}")
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass
