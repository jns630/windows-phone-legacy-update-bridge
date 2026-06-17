import select
import socket
import socketserver
import threading

from . import config, http_forward, mitm


class ThreadedProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, tls_context):
        self.tls_context = tls_context
        super().__init__(server_address, handler_class)


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(45)
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            request = http_forward.read_http_request(client)
            if request is None:
                return
            if request.method.upper() == "CONNECT":
                self._handle_connect(request)
            else:
                http_forward.forward_plain_http(client, request)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            print(f"[PROXY ERROR] {self.client_address}: {exc}")

    def _handle_connect(self, request):
        host, port = http_forward.split_host_port(request.target, default_port=443)
        host = host.lower()

        if host in config.ACCOUNT_ENDPOINTS:
            print(f"[ACCOUNT PASSTHROUGH] {host}:{port}")
            self._connect_passthrough(host, port)
            return

        if config.DROP_TELEMETRY and host in config.TELEMETRY_ENDPOINTS:
            print(f"[TELEMETRY DROP] {host}:{port}")
            self.request.sendall(http_forward.build_http_response(204, "No Content", [], b""))
            return

        if host == config.TARGET_HOST and port == config.INTERCEPT_TARGET_PORT:
            print(f"[INTERCEPT MATCH] Caught secure update tunnel for: {host}:{port}")
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._log_first_tls_bytes()
            mitm.handle_intercepted_tunnel(self.request, self.server.tls_context)
            return

        print(f"[CONNECT PASSTHROUGH] {host}:{port}")
        self._connect_passthrough(host, port)

    def _connect_passthrough(self, host, port):
        try:
            upstream = http_forward.connect_tcp(
                host,
                port,
                timeout=config.CONNECT_TIMEOUT,
                io_timeout=config.CONNECT_RELAY_TIMEOUT,
            )
        except OSError as exc:
            try:
                self.request.sendall(
                    http_forward.build_http_response(
                        502,
                        "Bad Gateway",
                        [],
                        str(exc).encode("utf-8", errors="replace"),
                    )
                )
            except OSError:
                pass
            return

        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        try:
            self.request.settimeout(config.CONNECT_RELAY_TIMEOUT)
            upstream.settimeout(config.CONNECT_RELAY_TIMEOUT)
        except OSError:
            pass
        with upstream:
            self._relay_bidirectional(self.request, upstream)

    def _log_first_tls_bytes(self):
        if not config.DEBUG_TLS:
            return
        try:
            prefix = self.request.recv(8, socket.MSG_PEEK)
        except (BlockingIOError, socket.timeout, OSError) as exc:
            print(f"[TLS DEBUG] Could not peek TLS ClientHello bytes: {exc}")
            return
        if prefix:
            mitm.log_client_hello_prefix(prefix)

    @staticmethod
    def _relay_bidirectional(left, right):
        stop = threading.Event()

        def pump(src, dst):
            while not stop.is_set():
                try:
                    readable, _, _ = select.select([src], [], [], 1)
                    if not readable:
                        continue
                    data = src.recv(config.RELAY_BUFFER_SIZE)
                    if not data:
                        break
                    dst.sendall(data)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    break
            stop.set()
            for sock in (src, dst):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        t1 = threading.Thread(target=pump, args=(left, right), daemon=True)
        t2 = threading.Thread(target=pump, args=(right, left), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
