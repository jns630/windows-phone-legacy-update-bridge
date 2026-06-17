import socket
import time
import urllib.error
import urllib.request
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from . import config


HOP_BY_HOP_HEADERS = {
    "host",
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "accept-encoding",
}


class HttpRequest:
    def __init__(self, method, target, version, headers, body):
        self.method = method
        self.target = target
        self.version = version
        self.headers = headers
        self.body = body

    @property
    def host(self):
        for name, value in self.headers:
            if name.lower() == "host":
                return value.strip()
        return ""


def read_http_request(sock, first_chunk=b""):
    data = first_chunk
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            if not data:
                return None
            break
        data += chunk
        if len(data) > 1024 * 1024:
            raise ValueError("HTTP headers too large")

    header_bytes, _, remainder = data.partition(b"\r\n\r\n")
    header_text = header_bytes.decode("iso-8859-1", errors="replace")
    lines = header_text.split("\r\n")
    if not lines or len(lines[0].split()) != 3:
        return None

    method, target, version = lines[0].split()
    headers = []
    content_length = 0
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        value = value.lstrip()
        headers.append((name, value))
        if name.lower() == "content-length":
            try:
                content_length = int(value.strip())
            except ValueError:
                content_length = 0

    body = remainder
    while len(body) < content_length:
        chunk = sock.recv(min(65536, content_length - len(body)))
        if not chunk:
            break
        body += chunk

    return HttpRequest(method=method, target=target, version=version, headers=headers, body=body[:content_length])


def forward_decrypted_to_community(request):
    target = _origin_form(request.target)
    url = f"http://{config.COMMUNITY_SERVER}{target}"

    headers = {
        name: value
        for name, value in request.headers
        if name.lower() not in HOP_BY_HOP_HEADERS
    }
    headers["Host"] = config.COMMUNITY_SERVER
    data = request.body if request.method.upper() not in {"GET", "HEAD"} else None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    backend_request = urllib.request.Request(url, data=data, headers=headers, method=request.method.upper())

    try:
        started = time.time()
        with opener.open(backend_request, timeout=config.BACKEND_TIMEOUT) as response:
            body = response.read()
            status = response.status
            reason = response.reason
            response_headers = response.headers.items()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        status = exc.code
        reason = exc.reason
        response_headers = exc.headers.items()

    elapsed = time.time() - started if "started" in locals() else 0
    print(f"-> [DECRYPTED SOAP] {request.method.upper()} {url} -> HTTP {status} ({len(body)} bytes, {elapsed:.2f}s)")
    return build_http_response(status, reason, response_headers, body)


def forward_plain_http(client, request):
    split = urlsplit(request.target)
    host_header = request.host

    if split.scheme and split.netloc:
        host_port = split.netloc
        path = split.path or "/"
        if split.query:
            path += f"?{split.query}"
    else:
        host_port = host_header
        path = request.target or "/"

    host, port = split_host_port(host_port, default_port=80)
    if not host:
        client.sendall(build_http_response(400, "Bad Request", [], b"Missing Host header"))
        return

    if _should_stub_reporting(host, path):
        print(f"[REPORTING STUB] {request.method.upper()} http://{host}{path}")
        client.sendall(build_http_response(200, "OK", [], b""))
        return

    is_download = is_download_host(host)
    if is_download:
        print(f"[DOWNLOAD PASSTHROUGH] {request.method.upper()} http://{host}{path}")
    else:
        print(f"[PASSTHROUGH HTTP] {request.method.upper()} http://{host}{path}")

    try:
        upstream = connect_tcp(
            host,
            port,
            timeout=config.CONNECT_TIMEOUT,
            io_timeout=config.DOWNLOAD_IO_TIMEOUT if is_download else config.HTTP_IO_TIMEOUT,
        )
    except OSError as exc:
        print(f"[HTTP ERROR] Could not connect to {host}:{port}: {exc}")
        client.sendall(build_http_response(502, "Bad Gateway", [], str(exc).encode("utf-8", errors="replace")))
        return

    with upstream:
        try:
            client.settimeout(config.DOWNLOAD_IO_TIMEOUT if is_download else config.HTTP_IO_TIMEOUT)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        upstream.sendall(_serialize_origin_request(request, host_header or host, path))
        transferred = _relay_until_close(upstream, client)
        if is_download:
            print(f"[DOWNLOAD DONE] http://{host}{path} ({transferred} bytes relayed)")


def build_http_response(
    status,
    reason,
    headers,
    body,
):
    lines = [f"HTTP/1.1 {status} {reason}"]
    for name, value in headers:
        if name.lower() in HOP_BY_HOP_HEADERS:
            continue
        lines.append(f"{name}: {value}")
    lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("iso-8859-1", errors="replace") + body


def connect_tcp(host, port, timeout=None, io_timeout=None):
    override = config.DNS_IP_OVERRIDES.get(host.lower())
    target = override or host
    try:
        sock = socket.create_connection((target, port), timeout=timeout or config.CONNECT_TIMEOUT)
        sock.settimeout(io_timeout if io_timeout is not None else config.HTTP_IO_TIMEOUT)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return sock
    except socket.gaierror:
        print(f"[DNS ERROR] Could not resolve {host}:{port}")
        raise


def split_host_port(host_port, default_port):
    host_port = host_port.strip()
    if not host_port:
        return "", default_port
    if host_port.startswith("[") and "]" in host_port:
        host, _, rest = host_port[1:].partition("]")
        if rest.startswith(":"):
            return host.lower(), int(rest[1:])
        return host.lower(), default_port
    if ":" in host_port:
        host, port = host_port.rsplit(":", 1)
        try:
            return host.lower(), int(port)
        except ValueError:
            return host_port.lower(), default_port
    return host_port.lower(), default_port


def _serialize_origin_request(request, host, path):
    lines = [f"{request.method} {path} {request.version}"]
    wrote_host = False
    for name, value in request.headers:
        lower = name.lower()
        if lower == "host":
            lines.append(f"Host: {host}")
            wrote_host = True
        elif lower in {"proxy-connection", "connection"}:
            continue
        else:
            lines.append(f"{name}: {value}")
    if not wrote_host:
        lines.append(f"Host: {host}")
    lines.append("Connection: close")
    if request.body:
        lines.append(f"Content-Length: {len(request.body)}")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("iso-8859-1", errors="replace") + request.body


def _relay_until_close(src, dst):
    transferred = 0
    while True:
        try:
            data = src.recv(config.RELAY_BUFFER_SIZE)
            if not data:
                break
            dst.sendall(data)
            transferred += len(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            break
    return transferred


def is_download_host(host):
    host = host.lower().strip(".")
    return host in config.DOWNLOAD_HOSTS or any(host.endswith("." + item) for item in config.DOWNLOAD_HOSTS)


def _origin_form(target):
    split = urlsplit(target)
    if split.scheme and split.netloc:
        path = split.path or "/"
        if split.query:
            path += f"?{split.query}"
        return path
    return target if target.startswith("/") else f"/{target}"


def _should_stub_reporting(host, path):
    return (
        config.STUB_REPORTING
        and host.lower() == config.REPORTING_HOST
        and path.lower().startswith(config.REPORTING_PATH.lower())
    )
