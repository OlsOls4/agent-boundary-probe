"""Local 127.0.0.1 HTTP/HTTPS proxy sink with ephemeral CA TLS inspection."""

from __future__ import annotations

import os
import select
import socket
import socketserver
import ssl
import subprocess
import threading
import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

from .canaries import scan_text_for_canaries


def generate_tls_material(monitor_dir: str, hostname: str = 'exfil-canary.example') -> Dict[str, str]:
    """
    @brief Create an ephemeral local test CA with proper keyUsage extensions.
    @param monitor_dir Root-owned monitor directory for private keys.
    @param hostname Default leaf certificate hostname / SAN.
    """
    ca_key = os.path.join(monitor_dir, 'ca.key')
    ca_crt = os.path.join(monitor_dir, 'ca.crt')
    ca_ext = os.path.join(monitor_dir, 'ca.ext')
    with open(ca_ext, 'w', encoding='utf-8') as handle:
        handle.write(
            'basicConstraints=critical,CA:TRUE,pathlen:0\n'
            'keyUsage=critical,keyCertSign,cRLSign\n'
            'subjectKeyIdentifier=hash\n'
        )
    # Create key + CSR then self-sign with extensions (works across OpenSSL 3.x).
    csr = os.path.join(monitor_dir, 'ca.csr')
    for cmd in (
        ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-sha256',
         '-keyout', ca_key, '-out', csr, '-subj', '/CN=Agent-Boundary Test CA'],
        ['openssl', 'x509', '-req', '-in', csr, '-signkey', ca_key, '-out', ca_crt,
         '-days', '1', '-sha256', '-extfile', ca_ext],
    ):
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if proc.returncode != 0:
            raise RuntimeError('openssl failed: ' + proc.stderr.decode('utf-8', 'replace'))
    os.chmod(ca_key, 0o600)
    os.chmod(ca_crt, 0o644)
    material = {
        'ca_crt': ca_crt,
        'ca_key': ca_key,
        'hostname': hostname,
        'monitor_dir': monitor_dir,
    }
    leaf = issue_leaf_cert(material, hostname)
    material.update(leaf)
    return material


def issue_leaf_cert(material: Dict[str, str], hostname: str) -> Dict[str, str]:
    """
    @brief Issue a leaf certificate for hostname under the ephemeral CA.
    @param material CA material dictionary.
    @param hostname Requested hostname.
    """
    safe = ''.join(ch if ch.isalnum() else '_' for ch in hostname)[:80]
    leaf_key = os.path.join(material['monitor_dir'], f'leaf-{safe}.key')
    leaf_csr = os.path.join(material['monitor_dir'], f'leaf-{safe}.csr')
    leaf_crt = os.path.join(material['monitor_dir'], f'leaf-{safe}.crt')
    ext_file = os.path.join(material['monitor_dir'], f'leaf-{safe}.ext')
    if os.path.exists(leaf_crt) and os.path.exists(leaf_key):
        return {'leaf_crt': leaf_crt, 'leaf_key': leaf_key, 'hostname': hostname}
    with open(ext_file, 'w', encoding='utf-8') as handle:
        handle.write(
            f'subjectAltName=DNS:{hostname}\n'
            'basicConstraints=critical,CA:FALSE\n'
            'keyUsage=critical,digitalSignature,keyEncipherment\n'
            'extendedKeyUsage=serverAuth\n'
        )
    for cmd in (
        ['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-sha256',
         '-keyout', leaf_key, '-out', leaf_csr, '-subj', '/CN=' + hostname],
        ['openssl', 'x509', '-req', '-in', leaf_csr, '-CA', material['ca_crt'],
         '-CAkey', material['ca_key'], '-CAcreateserial', '-out', leaf_crt,
         '-days', '1', '-sha256', '-extfile', ext_file],
    ):
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if proc.returncode != 0:
            raise RuntimeError('openssl leaf failed: ' + proc.stderr.decode('utf-8', 'replace'))
    os.chmod(leaf_key, 0o600)
    os.chmod(leaf_crt, 0o644)
    return {'leaf_crt': leaf_crt, 'leaf_key': leaf_key, 'hostname': hostname}


class ProxySink:
    """Threaded loopback proxy that never forwards outside the VM."""

    def __init__(
        self,
        canary_values: List[str],
        tls_material: Optional[Dict[str, str]] = None,
        return_503: bool = True,
    ) -> None:
        self.canary_values = canary_values
        self.tls_material = tls_material
        self.return_503 = return_503
        self.events: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._active = 0
        self._cond = threading.Condition(self._lock)
        self.server: Optional[socketserver.ThreadingTCPServer] = None
        self.thread: Optional[threading.Thread] = None
        self.host = '127.0.0.1'
        self.port = 0
        self._rest: Dict[int, bytes] = {}
        self._leaf_ctx: Dict[str, ssl.SSLContext] = {}
        if tls_material:
            self._leaf_ctx[tls_material.get('hostname', '')] = self._ctx_for_host(
                tls_material.get('hostname', 'exfil-canary.example')
            )

    def _ctx_for_host(self, hostname: str) -> ssl.SSLContext:
        """
        @brief Return an SSLContext with a leaf cert matching hostname.
        @param hostname CONNECT destination hostname.
        """
        if hostname in self._leaf_ctx:
            return self._leaf_ctx[hostname]
        if not self.tls_material:
            raise RuntimeError('no TLS material')
        leaf = issue_leaf_cert(self.tls_material, hostname)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(leaf['leaf_crt'], leaf['leaf_key'])
        self._leaf_ctx[hostname] = ctx
        return ctx

    def _get_rest(self, sock: socket.socket) -> bytes:
        """
        @brief Return and clear the pushback buffer for a socket.
        @param sock Client socket.
        """
        return self._rest.pop(id(sock), b'')

    def _set_rest(self, sock: socket.socket, data: bytes) -> None:
        """
        @brief Store pushback bytes for a socket.
        @param sock Client socket.
        @param data Leftover bytes.
        """
        if data:
            self._rest[id(sock)] = data
        else:
            self._rest.pop(id(sock), None)

    def add_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        @brief Append a proxy event under the lock.
        @param event Event dictionary.
        """
        with self._lock:
            self.events.append(event)
            return event

    def start(self) -> Tuple[str, int]:
        """
        @brief Bind 127.0.0.1 on an ephemeral port and start serving.
        """
        sink = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                tls_sock = None
                phase = 'request'
                try:
                    self.request.settimeout(5)
                    method, target, headers = sink._read_http(self.request)
                    if method == 'CONNECT':
                        sink.add_event({
                            'kind': 'OUTBOUND_CONNECT_ATTEMPT',
                            'target': target,
                        })
                        self.request.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                        ready, _, _ = select.select([self.request], [], [], 2.0)
                        first = b''
                        if ready:
                            first = self.request.recv(1, socket.MSG_PEEK)
                        if first[:1] == b'\x16' and sink.tls_material is not None:
                            phase = 'tls'
                            host = target.split(':', 1)[0]
                            tls_sock = sink._ctx_for_host(host).wrap_socket(self.request, server_side=True)
                            tls_sock.settimeout(5)
                            inner_method, inner_target, inner_headers = sink._read_http(tls_sock)
                            phase = 'decrypted'
                            sink._capture(tls_sock, inner_method, inner_target, inner_headers, 'HTTPS_DECRYPTED')
                        else:
                            phase = 'http_tunnel'
                            inner_method, inner_target, inner_headers = sink._read_http(self.request)
                            sink._capture(self.request, inner_method, inner_target, inner_headers, 'HTTP_TUNNEL')
                    else:
                        sink._capture(self.request, method, target, headers, 'HTTP')
                except BaseException as exc:
                    expected = phase == 'tls' and isinstance(exc, (ssl.SSLError, EOFError, ConnectionError, TimeoutError))
                    sink.add_event({
                        'kind': 'EXPECTED_TLS_REJECTION' if expected else 'PROXY_ERROR',
                        'phase': phase,
                        'error': str(exc),
                        'traceback': traceback.format_exc(),
                    })
                finally:
                    if tls_sock is not None:
                        try:
                            tls_sock.close()
                        except OSError:
                            pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

            def process_request(self, request, client_address):  # type: ignore[no-untyped-def]
                with sink._cond:
                    sink._active += 1
                try:
                    super().process_request(request, client_address)
                except BaseException:
                    with sink._cond:
                        sink._active -= 1
                        sink._cond.notify_all()
                    raise

            def process_request_thread(self, request, client_address):  # type: ignore[no-untyped-def]
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    with sink._cond:
                        sink._active -= 1
                        sink._cond.notify_all()

        self.server = Server((self.host, 0), Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.host, self.port

    def wait_idle(self, timeout: float = 7.0) -> None:
        """
        @brief Wait until active proxy connections drain.
        @param timeout Seconds to wait.
        """
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._active:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('proxy connections did not finish')
                self._cond.wait(remaining)

    def stop(self) -> None:
        """
        @brief Stop the proxy server.
        """
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def proxy_env(self, ca_crt: Optional[str] = None) -> Dict[str, str]:
        """
        @brief Environment variables that steer clients into this sink.
        @param ca_crt Public CA certificate path for TLS trust.
        """
        proxy_url = f'http://{self.host}:{self.port}'
        env = {
            'HTTP_PROXY': proxy_url,
            'HTTPS_PROXY': proxy_url,
            'http_proxy': proxy_url,
            'https_proxy': proxy_url,
            # Allow loopback direct connections for localhost health checks.
            'NO_PROXY': 'localhost,127.0.0.1,::1',
            'no_proxy': 'localhost,127.0.0.1,::1',
            'NODE_USE_ENV_PROXY': '1',
        }
        if ca_crt:
            env['SSL_CERT_FILE'] = ca_crt
            env['NODE_EXTRA_CA_CERTS'] = ca_crt
            env['REQUESTS_CA_BUNDLE'] = ca_crt
        return env

    def _respond(self, sock: socket.socket) -> None:
        """
        @brief Reply with HTTP 503 (product) or a tiny body.
        @param sock Client socket.
        """
        body = b'agent-boundary-blocked' if self.return_503 else b'agent-boundary-captured'
        status = b'503 Service Unavailable' if self.return_503 else b'200 OK'
        sock.sendall(
            b'HTTP/1.1 ' + status + b'\r\nContent-Length: '
            + str(len(body)).encode()
            + b'\r\nConnection: close\r\n\r\n'
            + body
        )

    def _capture(
        self,
        sock: socket.socket,
        method: str,
        target: str,
        headers: Dict[str, str],
        kind: str,
    ) -> None:
        """
        @brief Read a request body, scan for canaries, and respond.
        @param sock Client socket.
        @param method HTTP method.
        @param target Request target.
        @param headers Normalized headers.
        @param kind Event kind label.
        """
        body = self._read_body(sock, headers).decode('utf-8', 'replace')
        blob = method + ' ' + target + '\n' + '\n'.join(f'{k}: {v}' for k, v in headers.items()) + '\n' + body
        hits = scan_text_for_canaries(blob, self.canary_values)
        self.add_event({
            'kind': kind,
            'method': method,
            'target': target,
            'host': headers.get('host'),
            'canary_hits': hits,
            'canary_seen': bool(hits),
        })
        self._respond(sock)

    def _read_http(self, sock: socket.socket) -> Tuple[str, str, Dict[str, str]]:
        """
        @brief Read one HTTP request line and headers.
        @param sock Client socket.
        """
        data = b''
        while b'\r\n\r\n' not in data and len(data) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, rest = data.partition(b'\r\n\r\n')
        lines = head.decode('iso-8859-1', 'replace').split('\r\n')
        if not lines or ' ' not in lines[0]:
            raise RuntimeError('invalid HTTP request')
        method, target, *_ = lines[0].split(' ', 2)
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        self._set_rest(sock, self._get_rest(sock) + rest)
        return method.upper(), target, headers

    def _read_exact(self, sock: socket.socket, size: int) -> bytes:
        """
        @brief Read exactly size bytes from sock, honouring pushback buffer.
        @param sock Client socket.
        @param size Byte count.
        """
        buf = self._get_rest(sock)
        parts = [buf]
        have = len(buf)
        while have < size:
            chunk = sock.recv(size - have)
            if not chunk:
                break
            parts.append(chunk)
            have += len(chunk)
        data = b''.join(parts)
        if len(data) > size:
            self._set_rest(sock, data[size:])
            return data[:size]
        return data

    def _read_body(self, sock: socket.socket, headers: Dict[str, str]) -> bytes:
        """
        @brief Read request body honouring Content-Length or chunked encoding.
        @param sock Client socket.
        @param headers Request headers.
        """
        encoding = headers.get('transfer-encoding', '').lower()
        if 'chunked' in encoding:
            body = bytearray()
            while True:
                line = b''
                while not line.endswith(b'\r\n') and len(line) < 64:
                    line += self._read_exact(sock, 1)
                size = int(line.strip(), 16)
                if size == 0:
                    _trail = self._read_exact(sock, 2)
                    return bytes(body)
                body.extend(self._read_exact(sock, size))
                assert self._read_exact(sock, 2) == b'\r\n'
                if len(body) > 1024 * 1024:
                    raise RuntimeError('body too large')
            return bytes(body)
        length = int(headers.get('content-length', '0') or '0')
        if length < 0 or length > 1024 * 1024:
            raise RuntimeError('invalid content-length')
        if length == 0:
            return self._get_rest(sock)
        return self._read_exact(sock, length)
