import argparse
import socket
import sys
import threading
import socketserver
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

try:
    from . import certs, config, mitm, proxy
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from wp_update_bridge import certs, config, mitm, proxy  # type: ignore


class CertificateInstallHandler(BaseHTTPRequestHandler):
    cer_path = certs.CA_DER_PATH

    def do_GET(self):
        if self.path in {"/install.html", "/index.html"}:
            self._serve_install_page()
        elif self.path.lower().endswith((".p7b", ".p7c")):
            self._serve_pkcs7_bundle()
        elif self.path.lower().endswith(".pem"):
            self._serve_pem_cert()
        else:
            self._serve_cert()

    def do_HEAD(self):
        # Match the known WP8.0-working script: HEAD follows the same handler path
        # and emits the same headers as GET. The handler suppresses the body.
        self._serve_cert(head_only=True)

    def log_message(self, format, *args):
        print(f"[CERT SERVER] {self.address_string()} {format % args}")

    def _serve_cert(self, head_only=False):
        lower_path = self.path.lower()
        is_wp81 = "wp81" in lower_path or "sha256" in lower_path
        cert_path = certs.WP81_CA_DER_PATH if is_wp81 else certs.WP8_CA_DER_PATH
        data = cert_path.read_bytes()
        filename = "fe2_root_ca.cer"
        if is_wp81:
            filename = "fe2_root_ca_wp81_sha256.cer"
        elif lower_path.endswith(".crt"):
            filename = "fe2_root_ca.crt"
        if "pkix" in lower_path:
            content_type = "application/pkix-cert"
        elif "octet" in lower_path:
            content_type = "application/octet-stream"
        elif "user" in lower_path:
            content_type = "application/x-x509-user-cert"
        elif lower_path.endswith(".der"):
            content_type = "application/x-x509-ca-cert"
        else:
            content_type = "application/x-x509-ca-cert"
        disposition = f'attachment; filename="{filename}"'
        if "inline" in lower_path:
            disposition = f'inline; filename="{filename}"'
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", disposition)
        if is_wp81 or "cache" in lower_path:
            self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def _serve_pem_cert(self):
        lower_path = self.path.lower()
        cert_path = certs.WP81_CA_PEM_PATH if "wp81" in lower_path or "sha256" in lower_path else certs.WP8_CA_PEM_PATH
        data = cert_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-pem-file")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_pkcs7_bundle(self):
        lower_path = self.path.lower()
        if "dual" in lower_path:
            bundle_path = certs.DUAL_ROOTS_P7B_PATH
        elif "wp81" in lower_path or "sha256" in lower_path:
            bundle_path = certs.WP81_CA_P7B_PATH
        else:
            bundle_path = certs.WP8_CA_P7B_PATH
        data = bundle_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-pkcs7-certificates")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_install_page(self):
        local_ip = get_lan_ip()
        body = f"""<!doctype html>
<html>
<head><title>Windows Phone Legacy Update Bridge</title></head>
<body>
<h1>Install Update Bridge Certificate</h1>
<p>WP8.0 should use the SHA-1 legacy root. WP8.1 may use either root.</p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/">Install WP8.0 SHA-1 root from /</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/wp8.cer">Install WP8.0 SHA-1 root</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/wp8.crt">Install WP8.0 SHA-1 root as CRT</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/wp8.p7b">Install WP8.0 SHA-1 PKCS7 bundle</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/wp81.cer">Install WP8.1 SHA-256 root</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/wp81.crt">Install WP8.1 SHA-256 root as CRT</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/dual_roots.p7b">Install dual-root PKCS7 bundle</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root.cer">Install root.cer (WP8.0 alias)</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root.crt">Install root.crt (WP8.0 alias)</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root.der">Install root.der</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root_pkix.cer">Install PKIX MIME variant</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root_octet.cer">Install octet-stream MIME variant</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root_user.cer">Install user-cert MIME variant</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root_inline.cer">Install inline filename variant</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root_attachment.cer">Download attachment variant</a></p>
<p><a href="http://{local_ip}:{config.CERT_SERVER_PORT}/root.pem">PEM fallback</a></p>
</body>
</html>
""".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description="Windows Phone Legacy Update Bridge")
    parser.add_argument("--regen-ca", action="store_true", help="Regenerate the local root CA and leaf certificate")
    parser.add_argument(
        "--legacy-sha1-ca",
        action="store_true",
        help="Regenerate CA and leaf certificates with SHA-1 signatures for stricter WP8.0 cert compatibility",
    )
    args = parser.parse_args()

    certs.ensure_certificates(regen_ca=args.regen_ca or args.legacy_sha1_ca, legacy_sha1=args.legacy_sha1_ca)
    tls_context = mitm.build_server_context()
    local_ip = get_lan_ip()

    cert_server = ReusableThreadingHTTPServer(("", config.CERT_SERVER_PORT), CertificateInstallHandler)
    proxy_server = proxy.ThreadedProxyServer(("", config.PROXY_PORT), proxy.ProxyHandler, tls_context)

    cert_thread = threading.Thread(target=cert_server.serve_forever, daemon=True)
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    cert_thread.start()
    proxy_thread.start()

    print("")
    print(f"Certificate install server: http://{local_ip}:{config.CERT_SERVER_PORT}/")
    print(f"Certificate direct CER:     http://{local_ip}:{config.CERT_SERVER_PORT}/fe2_root_ca.cer")
    print(f"Proxy server:               {local_ip}:{config.PROXY_PORT}")
    print("")
    print("Configure Windows Phone Wi-Fi proxy with the Proxy server above.")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            threading.Event().wait(3600)
    except KeyboardInterrupt:
        print("\n[SHUTDOWN] Stopping servers...")
    finally:
        cert_server.shutdown()
        proxy_server.shutdown()
        cert_server.server_close()
        proxy_server.server_close()


def get_lan_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        sock.close()


if __name__ == "__main__":
    main()
