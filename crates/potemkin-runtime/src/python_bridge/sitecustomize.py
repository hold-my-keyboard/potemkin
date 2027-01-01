"""Potemkin site customization bridging CPython stdlib to host `potemkin_proc` and `potemkin_net`.

Loaded automatically on Python startup from `/usr/local/lib/python3.14/sitecustomize.py`
when `PYTHONPATH` includes `/usr/local/lib/python3.14`.
"""

try:
    import _potemkin
except ImportError:
    _potemkin = None


def _install_potemkin_shims():
    import base64
    import errno as _errno
    import http.client
    import io
    import json
    import os
    import _socket
    import socket
    import subprocess
    import sys
    import urllib.error
    import urllib.request

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _fspath_str(val):
        p = os.fspath(val)
        if isinstance(p, bytes):
            return p.decode("utf-8", "surrogateescape")
        return str(p)

    def _to_bytes(data, encoding="utf-8", errors="strict"):
        if data is None:
            return b""
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        if isinstance(data, memoryview):
            return data.tobytes()
        if isinstance(data, str):
            return data.encode(encoding, errors)
        return bytes(data)

    # ------------------------------------------------------------------
    # Process Bridge: subprocess / os.system / os.popen
    # ------------------------------------------------------------------

    class _DeferredPipeStream:
        """Lazy stream for Popen(..., stdin=PIPE, stdout=PIPE) that executes on read."""

        def __init__(self, popen, is_stderr=False):
            self._popen = popen
            self._is_stderr = is_stderr
            self._stream = None
            self.closed = False

        def _get(self):
            if self._stream is None:
                self._popen._ensure_executed()
                self._stream = (
                    self._popen._stderr_stream if self._is_stderr else self._popen._stdout_stream
                )
            return self._stream

        def read(self, size=-1):
            return self._get().read(size)

        def readline(self, size=-1):
            return self._get().readline(size)

        def readlines(self, hint=-1):
            return self._get().readlines(hint)

        def __iter__(self):
            return iter(self._get())

        def __next__(self):
            return next(self._get())

        def close(self):
            self.closed = True
            if self._stream is not None:
                self._stream.close()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

        def __getattr__(self, name):
            return getattr(self._get(), name)

    class _ClosablePipeBytesIO(io.BytesIO):
        def __init__(self, popen):
            super().__init__()
            self._popen = popen

        def close(self):
            if not self.closed:
                self._popen._stdin_buffered = self.getvalue()
                super().close()

    class _ClosablePipeStringIO(io.StringIO):
        def __init__(self, popen):
            super().__init__()
            self._popen = popen

        def close(self):
            if not self.closed:
                self._popen._stdin_buffered = self.getvalue()
                super().close()

    class _PotemkinPopen:
        """Subprocess.Popen replacement backed by `_potemkin.spawn`."""

        def __init__(
            self,
            args,
            bufsize=-1,
            executable=None,
            stdin=None,
            stdout=None,
            stderr=None,
            preexec_fn=None,
            close_fds=True,
            shell=False,
            cwd=None,
            env=None,
            universal_newlines=None,
            startupinfo=None,
            creationflags=0,
            restore_signals=True,
            start_new_session=False,
            pass_fds=(),
            *,
            user=None,
            group=None,
            extra_groups=None,
            encoding=None,
            errors=None,
            text=None,
            umask=-1,
            pipesize=-1,
            process_group=None,
        ):
            self.args = args
            self.pid = 0
            self.returncode = None
            self._encoding = encoding or "utf-8"
            self._errors = errors or "strict"
            self._text_mode = bool(
                text or universal_newlines or encoding is not None or errors is not None
            )
            self._stdout_target = stdout
            self._stderr_target = stderr
            self._stdin_target = stdin
            self._executed = False
            self._stdin_buffered = None
            self._initial_stdin = b""
            self._stdout_bytes = b""
            self._stderr_bytes = b""
            self._stdout_stream = None
            self._stderr_stream = None

            if shell:
                if isinstance(args, (str, bytes)):
                    cmd_str = (
                        args.decode(self._encoding, self._errors)
                        if isinstance(args, bytes)
                        else args
                    )
                    self._program = "/bin/sh"
                    self._cmd_args = ["-c", cmd_str]
                else:
                    parts = [_fspath_str(a) for a in args]
                    self._program = "/bin/sh"
                    self._cmd_args = ["-c", parts[0], *parts[1:]] if parts else ["-c", ""]
            else:
                if isinstance(args, (str, bytes)):
                    prog = _fspath_str(args)
                    self._program = _fspath_str(executable) if executable is not None else prog
                    self._cmd_args = []
                else:
                    parts = [_fspath_str(a) for a in args]
                    if not parts:
                        raise ValueError("args must not be empty")
                    self._program = _fspath_str(executable) if executable is not None else parts[0]
                    self._cmd_args = parts[1:]

            if cwd is not None:
                self._cwd = _fspath_str(cwd)
            else:
                try:
                    self._cwd = os.getcwd()
                except OSError:
                    self._cwd = None

            if env is not None:
                self._env = {str(k): str(v) for k, v in env.items()}
            else:
                self._env = dict(os.environ)

            self.stdin = None
            self.stdout = _DeferredPipeStream(self, is_stderr=False) if stdout is subprocess.PIPE else None
            self.stderr = _DeferredPipeStream(self, is_stderr=True) if stderr is subprocess.PIPE else None

            if stdin is subprocess.PIPE:
                self.stdin = (
                    _ClosablePipeStringIO(self)
                    if self._text_mode
                    else _ClosablePipeBytesIO(self)
                )
            else:
                self._initial_stdin = self._read_stdin_target(stdin)

        def _read_stdin_target(self, stdin):
            if stdin is None or stdin is subprocess.DEVNULL:
                return b""
            if isinstance(stdin, int):
                return os.read(stdin, 64 * 1024 * 1024)
            if hasattr(stdin, "read"):
                data = stdin.read()
                return _to_bytes(data, self._encoding, self._errors)
            return b""

        def _write_output(self, target, data, fallback_stream):
            if target is subprocess.DEVNULL or target is subprocess.PIPE:
                return
            if target is None:
                if not data:
                    return
                if hasattr(fallback_stream, "buffer"):
                    fallback_stream.buffer.write(data)
                    fallback_stream.buffer.flush()
                else:
                    fallback_stream.write(data.decode(self._encoding, "replace"))
                    fallback_stream.flush()
                return
            if isinstance(target, int):
                os.write(target, data)
                return
            if hasattr(target, "write"):
                try:
                    target.write(data)
                except TypeError:
                    target.write(data.decode(self._encoding, self._errors))
                if hasattr(target, "flush"):
                    target.flush()

        def _run_spawn(self, stdin_bytes, timeout=None):
            if self._executed:
                return
            self._executed = True
            req = {
                "program": self._program,
                "args": self._cmd_args,
                "cwd": self._cwd,
                "env": self._env,
                "stdin_b64": base64.b64encode(stdin_bytes).decode("ascii"),
            }
            if timeout is not None:
                req["timeout_ms"] = max(0, int(round(float(timeout) * 1000.0)))
            try:
                raw_resp = _potemkin.spawn(json.dumps(req))
            except OSError as exc:
                if timeout is not None and exc.errno == _errno.ETIMEDOUT:
                    raise subprocess.TimeoutExpired(self.args, timeout) from exc
                raise
            resp = json.loads(raw_resp)
            self.returncode = int(resp["code"])
            out_bytes = base64.b64decode(resp.get("stdout_b64", ""))
            err_bytes = base64.b64decode(resp.get("stderr_b64", ""))

            if self._stderr_target is subprocess.STDOUT:
                out_bytes = out_bytes + err_bytes
                err_bytes = b""

            self._stdout_bytes = out_bytes
            self._stderr_bytes = err_bytes

            if self._stdout_target is subprocess.PIPE:
                if self._text_mode:
                    self._stdout_stream = io.StringIO(out_bytes.decode(self._encoding, self._errors))
                else:
                    self._stdout_stream = io.BytesIO(out_bytes)
            else:
                self._write_output(self._stdout_target, out_bytes, sys.stdout)

            if self._stderr_target is subprocess.PIPE:
                if self._text_mode:
                    self._stderr_stream = io.StringIO(err_bytes.decode(self._encoding, self._errors))
                else:
                    self._stderr_stream = io.BytesIO(err_bytes)
            elif self._stderr_target is not subprocess.STDOUT:
                self._write_output(self._stderr_target, err_bytes, sys.stderr)

        def _ensure_executed(self, input_data=None, timeout=None):
            if self._executed:
                return
            if input_data is not None:
                stdin_bytes = _to_bytes(input_data, self._encoding, self._errors)
            elif self._stdin_buffered is not None:
                stdin_bytes = _to_bytes(self._stdin_buffered, self._encoding, self._errors)
            elif self.stdin is not None:
                raw_val = (
                    self.stdin.getvalue() if not self.stdin.closed else self._stdin_buffered
                )
                stdin_bytes = _to_bytes(raw_val, self._encoding, self._errors)
            else:
                stdin_bytes = self._initial_stdin
            self._run_spawn(stdin_bytes, timeout=timeout)

        def poll(self):
            self._ensure_executed()
            return self.returncode

        def wait(self, timeout=None):
            self._ensure_executed(timeout=timeout)
            return self.returncode

        def communicate(self, input=None, timeout=None):
            self._ensure_executed(input_data=input, timeout=timeout)
            out = None
            err = None
            if self._stdout_target is subprocess.PIPE:
                out = (
                    self._stdout_bytes.decode(self._encoding, self._errors)
                    if self._text_mode
                    else self._stdout_bytes
                )
            if self._stderr_target is subprocess.PIPE:
                err = (
                    self._stderr_bytes.decode(self._encoding, self._errors)
                    if self._text_mode
                    else self._stderr_bytes
                )
            return (out, err)

        def send_signal(self, sig):
            pass

        def terminate(self):
            pass

        def kill(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, value, traceback):
            if self.stdin is not None:
                try:
                    self.stdin.close()
                except Exception:
                    pass
            if exc_type is None:
                self.wait()

    def _potemkin_run(
        args,
        *,
        stdin=None,
        input=None,
        stdout=None,
        stderr=None,
        capture_output=False,
        shell=False,
        cwd=None,
        timeout=None,
        check=False,
        encoding=None,
        errors=None,
        text=None,
        env=None,
        universal_newlines=None,
        **kwargs,
    ):
        if input is not None:
            if stdin is not None:
                raise ValueError("stdin and input arguments may not both be used.")
            stdin = subprocess.PIPE
        if capture_output:
            if stdout is not None or stderr is not None:
                raise ValueError("stdout and stderr arguments may not be used with capture_output.")
            stdout = subprocess.PIPE
            stderr = subprocess.PIPE

        with _PotemkinPopen(
            args,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            shell=shell,
            cwd=cwd,
            env=env,
            universal_newlines=universal_newlines,
            encoding=encoding,
            errors=errors,
            text=text,
            **kwargs,
        ) as proc:
            out, err = proc.communicate(input=input, timeout=timeout)

        retcode = proc.returncode
        if check and retcode:
            raise subprocess.CalledProcessError(retcode, proc.args, output=out, stderr=err)
        return subprocess.CompletedProcess(proc.args, retcode, out, err)

    subprocess.Popen = _PotemkinPopen
    subprocess.run = _potemkin_run

    def _potemkin_os_system(command):
        cmd_str = _fspath_str(command)
        try:
            cwd_str = os.getcwd()
        except OSError:
            cwd_str = None
        req = {
            "program": "/bin/sh",
            "args": ["-c", cmd_str],
            "cwd": cwd_str,
            "env": dict(os.environ),
            "stdin_b64": "",
        }
        resp = json.loads(_potemkin.spawn(json.dumps(req)))
        out_bytes = base64.b64decode(resp.get("stdout_b64", ""))
        err_bytes = base64.b64decode(resp.get("stderr_b64", ""))
        if out_bytes:
            if hasattr(sys.stdout, "buffer"):
                sys.stdout.buffer.write(out_bytes)
                sys.stdout.buffer.flush()
            else:
                sys.stdout.write(out_bytes.decode("utf-8", "replace"))
                sys.stdout.flush()
        if err_bytes:
            if hasattr(sys.stderr, "buffer"):
                sys.stderr.buffer.write(err_bytes)
                sys.stderr.buffer.flush()
            else:
                sys.stderr.write(err_bytes.decode("utf-8", "replace"))
                sys.stderr.flush()
        code = int(resp["code"])
        return (code & 0xFF) << 8

    class _PotemkinOsPopenRead(io.StringIO):
        def __init__(self, text, code):
            super().__init__(text)
            self._code = code

        def close(self):
            super().close()
            if self._code == 0:
                return None
            return (self._code & 0xFF) << 8

    class _PotemkinOsPopenWrite(io.StringIO):
        def __init__(self, cmd):
            super().__init__()
            self._cmd = cmd
            self._closed_done = False

        def close(self):
            if self._closed_done:
                return None
            self._closed_done = True
            data = self.getvalue().encode("utf-8", "surrogateescape")
            super().close()
            proc = _PotemkinPopen(
                self._cmd,
                shell=True,
                stdin=subprocess.PIPE,
            )
            proc.communicate(input=data)
            if proc.returncode == 0:
                return None
            return (proc.returncode & 0xFF) << 8

    def _potemkin_os_popen(cmd, mode="r", buffering=-1):
        if not isinstance(cmd, str):
            raise TypeError(f"invalid cmd type ({type(cmd)}, expected string)")
        if mode not in ("r", "w"):
            raise ValueError(f"invalid mode {mode!r}")
        if mode == "w":
            return _PotemkinOsPopenWrite(cmd)
        proc = _PotemkinPopen(cmd, shell=True, stdout=subprocess.PIPE, text=True)
        out, _ = proc.communicate()
        return _PotemkinOsPopenRead(out or "", proc.returncode)

    os.system = _potemkin_os_system
    os.popen = _potemkin_os_popen

    # ------------------------------------------------------------------
    # Network Bridge: socket
    # ------------------------------------------------------------------

    class _PotemkinSocketRawIO(io.RawIOBase):
        def __init__(self, sock, mode):
            self._sock = sock
            self._mode = mode

        def readable(self):
            return "r" in self._mode

        def writable(self):
            return "w" in self._mode

        def readinto(self, b):
            if self.closed:
                raise ValueError("I/O operation on closed file")
            chunk = self._sock.recv(len(b))
            n = len(chunk)
            b[:n] = chunk
            return n

        def write(self, b):
            if self.closed:
                raise ValueError("I/O operation on closed file")
            return self._sock.send(b)

        def close(self):
            if not self.closed:
                super().close()

    class _PotemkinSocket:
        """socket.socket replacement backed by `_potemkin.socket_*`."""

        def __init__(self, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0, fileno=None):
            self.family = family
            self.type = type
            self.proto = proto
            self._sock_id = -1
            self._timeout = None
            self._closed = False
            self._peer = None

        def connect(self, address):
            if self._closed:
                raise OSError(_errno.EBADF, "Bad file descriptor")
            if not isinstance(address, tuple) or len(address) < 2:
                raise TypeError("connect() expects a (host, port) tuple")
            host = str(address[0])
            port = int(address[1])
            self._sock_id = _potemkin.socket_connect(host, port)
            self._peer = (host, port)

        def connect_ex(self, address):
            try:
                self.connect(address)
                return 0
            except OSError as exc:
                return exc.errno if exc.errno is not None else _errno.ECONNREFUSED

        def send(self, data, flags=0):
            if self._sock_id < 0 or self._closed:
                raise OSError(_errno.EBADF, "Socket is not connected")
            return _potemkin.socket_send(self._sock_id, bytes(data))

        def sendall(self, data, flags=0):
            view = memoryview(data)
            total = len(view)
            sent = 0
            while sent < total:
                n = self.send(view[sent:], flags)
                if n <= 0:
                    raise OSError(_errno.EPIPE, "Socket send returned 0 bytes")
                sent += n

        def recv(self, bufsize, flags=0):
            if self._sock_id < 0 or self._closed:
                raise OSError(_errno.EBADF, "Socket is not connected")
            return _potemkin.socket_recv(self._sock_id, int(bufsize))

        def recv_into(self, buffer, nbytes=0, flags=0):
            view = memoryview(buffer)
            want = nbytes if nbytes > 0 else len(view)
            chunk = self.recv(want, flags)
            n = len(chunk)
            view[:n] = chunk
            return n

        def makefile(self, mode="r", buffering=None, *, encoding=None, errors=None, newline=None):
            raw = _PotemkinSocketRawIO(self, mode)
            if buffering is None:
                buffering = io.DEFAULT_BUFFER_SIZE
            if buffering == 0:
                if "b" not in mode:
                    raise ValueError("can't have unbuffered text I/O")
                return raw
            reading = "r" in mode
            writing = "w" in mode
            if reading and writing:
                buf = io.BufferedRWPair(raw, raw, buffering)
            elif reading:
                buf = io.BufferedReader(raw, buffering)
            else:
                buf = io.BufferedWriter(raw, buffering)
            if "b" in mode:
                return buf
            return io.TextIOWrapper(buf, encoding=encoding, errors=errors, newline=newline)

        def getpeername(self):
            if self._peer is None:
                raise OSError(_errno.ENOTCONN, "Transport endpoint is not connected")
            return self._peer

        def getsockname(self):
            return ("0.0.0.0", 0)

        def fileno(self):
            return self._sock_id

        def settimeout(self, value):
            self._timeout = value

        def gettimeout(self):
            return self._timeout

        def setblocking(self, flag):
            self._timeout = None if flag else 0.0

        def setsockopt(self, level, optname, value, optlen=None):
            pass

        def getsockopt(self, level, optname, buflen=None):
            return 0

        def shutdown(self, how):
            pass

        def close(self):
            if not self._closed:
                self._closed = True
                if self._sock_id >= 0:
                    sock_id = self._sock_id
                    self._sock_id = -1
                    _potemkin.socket_close(sock_id)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def _potemkin_create_connection(
        address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, *, all_errors=False
    ):
        sock = _PotemkinSocket(socket.AF_INET, socket.SOCK_STREAM)
        if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            sock.settimeout(timeout)
        try:
            sock.connect(address)
            return sock
        except Exception:
            sock.close()
            raise

    socket.socket = _PotemkinSocket
    socket.SocketType = _PotemkinSocket
    socket.create_connection = _potemkin_create_connection
    _socket.socket = _PotemkinSocket

    # ------------------------------------------------------------------
    # Network Bridge: http.client & urllib.request
    # ------------------------------------------------------------------

    class _PotemkinHTTPResponse(io.BufferedIOBase):
        def __init__(self, status, headers_list, body_bytes, url=""):
            super().__init__()
            self.status = int(status)
            self.code = self.status
            self.reason = http.client.responses.get(self.status, "")
            msg = http.client.HTTPMessage()
            for k, v in headers_list:
                msg.add_header(k, v)
            self.headers = msg
            self.msg = msg
            self.version = 11
            self.url = url
            self._buf = io.BytesIO(body_bytes)

        def readable(self):
            return True

        def read(self, amt=None):
            if amt is None or amt < 0:
                return self._buf.read()
            return self._buf.read(amt)

        def read1(self, size=-1):
            return self._buf.read(size)

        def readinto(self, b):
            return self._buf.readinto(b)

        def readline(self, limit=-1):
            return self._buf.readline(limit)

        def getheader(self, name, default=None):
            return self.headers.get(name, default)

        def getheaders(self):
            return list(self.headers.items())

        def info(self):
            return self.headers

        def geturl(self):
            return self.url

        def getcode(self):
            return self.status

        def close(self):
            if not self.closed:
                super().close()
                self._buf.close()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    class _PotemkinHTTPConnection:
        _scheme = "http"
        _default_port = 80
        debuglevel = 0

        def __init__(
            self,
            host,
            port=None,
            timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
            source_address=None,
            blocksize=8192,
        ):
            self.host = host
            self.port = port
            self.timeout = timeout
            self._pending_method = None
            self._pending_url = None
            self._pending_headers = []
            self._pending_body = bytearray()
            self._response = None
            self.sock = None

        def _format_authority(self):
            host = self.host
            port = self.port
            if port is None:
                return host
            if ":" in host and not host.startswith("["):
                return f"[{host}]:{port}"
            return f"{host}:{port}"

        def _build_url(self, path):
            lower_path = path.lower()
            if lower_path.startswith("http://") or lower_path.startswith("https://"):
                return path
            if not path.startswith("/"):
                path = "/" + path
            return f"{self._scheme}://{self._format_authority()}{path}"

        def connect(self):
            pass

        def close(self):
            self._response = None

        def set_debuglevel(self, level):
            pass

        def putrequest(self, method, url, skip_host=False, skip_accept_encoding=False):
            self._pending_method = method
            self._pending_url = url
            self._pending_headers = []
            self._pending_body = bytearray()

        def putheader(self, header, *values):
            for v in values:
                self._pending_headers.append([str(header), str(v)])

        def endheaders(self, message_body=None, *, encode_chunked=False):
            if message_body is not None:
                self.send(message_body)

        def send(self, data):
            if data is None:
                return
            if isinstance(data, (bytes, bytearray, memoryview)):
                self._pending_body.extend(data)
            elif isinstance(data, str):
                self._pending_body.extend(data.encode("latin-1"))
            elif hasattr(data, "read"):
                chunk = data.read()
                self._pending_body.extend(_to_bytes(chunk))
            else:
                self._pending_body.extend(bytes(data))

        def request(self, method, url, body=None, headers={}, *, encode_chunked=False):
            self.putrequest(method, url)
            for k, v in headers.items():
                self.putheader(k, v)
            self.endheaders(body, encode_chunked=encode_chunked)

        def getresponse(self):
            if self._pending_method is None or self._pending_url is None:
                raise http.client.ResponseNotReady()
            full_url = self._build_url(self._pending_url)
            req = {
                "method": self._pending_method,
                "url": full_url,
                "headers": self._pending_headers,
                "body_b64": base64.b64encode(bytes(self._pending_body)).decode("ascii"),
            }
            raw_resp = _potemkin.http_request(json.dumps(req))
            resp = json.loads(raw_resp)
            if "error" in resp:
                err_no = int(resp.get("errno", _errno.EIO))
                raise OSError(err_no, resp["error"])
            self._response = _PotemkinHTTPResponse(
                resp["status"],
                resp.get("headers", []),
                base64.b64decode(resp.get("body_b64", "")),
                url=full_url,
            )
            self._pending_method = None
            self._pending_url = None
            self._pending_headers = []
            self._pending_body = bytearray()
            return self._response

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    class _PotemkinHTTPSConnection(_PotemkinHTTPConnection):
        _scheme = "https"
        _default_port = 443

        def __init__(
            self,
            host,
            port=None,
            *,
            timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
            source_address=None,
            context=None,
            blocksize=8192,
            key_file=None,
            cert_file=None,
            check_hostname=None,
        ):
            super().__init__(
                host,
                port=port,
                timeout=timeout,
                source_address=source_address,
                blocksize=blocksize,
            )

    http.client.HTTPConnection = _PotemkinHTTPConnection
    http.client.HTTPSConnection = _PotemkinHTTPSConnection

    class _PotemkinHTTPHandler(urllib.request.AbstractHTTPHandler):
        def http_open(self, req):
            return self.do_open(_PotemkinHTTPConnection, req)

        http_request = urllib.request.AbstractHTTPHandler.do_request_

    class _PotemkinHTTPSHandler(urllib.request.AbstractHTTPHandler):
        def __init__(self, debuglevel=0, context=None):
            super().__init__(debuglevel)

        def https_open(self, req):
            return self.do_open(_PotemkinHTTPSConnection, req)

        https_request = urllib.request.AbstractHTTPHandler.do_request_

    urllib.request.HTTPHandler = _PotemkinHTTPHandler
    urllib.request.HTTPSHandler = _PotemkinHTTPSHandler
    urllib.request._opener = None

    _orig_urlopen = urllib.request.urlopen

    def _potemkin_urlopen(
        url, data=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, *, context=None, **kwargs
    ):
        if isinstance(url, str):
            req = urllib.request.Request(url, data=data)
        else:
            req = url
            if data is not None:
                req.data = data
        full_url = req.full_url
        lower_url = full_url.lower()
        if lower_url.startswith("http://") or lower_url.startswith("https://"):
            method = req.get_method()
            headers = list(req.header_items())
            body_bytes = _to_bytes(req.data) if req.data is not None else b""
            payload = {
                "method": method,
                "url": full_url,
                "headers": [[str(k), str(v)] for k, v in headers],
                "body_b64": base64.b64encode(body_bytes).decode("ascii"),
            }
            try:
                raw_resp = _potemkin.http_request(json.dumps(payload))
            except OSError as exc:
                raise urllib.error.URLError(exc) from exc
            resp = json.loads(raw_resp)
            if "error" in resp:
                err_no = int(resp.get("errno", _errno.EIO))
                raise urllib.error.URLError(OSError(err_no, resp["error"]))
            http_resp = _PotemkinHTTPResponse(
                resp["status"],
                resp.get("headers", []),
                base64.b64decode(resp.get("body_b64", "")),
                url=full_url,
            )
            if 200 <= http_resp.status < 300:
                return http_resp
            raise urllib.error.HTTPError(
                full_url,
                http_resp.status,
                http_resp.reason,
                http_resp.headers,
                http_resp,
            )
        return _orig_urlopen(url, data=data, timeout=timeout, **kwargs)

    urllib.request.urlopen = _potemkin_urlopen

    # Align wasi-libc initial cwd with Potemkin's PWD when started in a non-root directory.
    _initial_pwd = os.environ.get("PWD")
    if _initial_pwd and _initial_pwd != "/":
        try:
            if os.getcwd() == "/" and os.path.isdir(_initial_pwd):
                os.chdir(_initial_pwd)
        except OSError:
            pass


if _potemkin is not None:
    _install_potemkin_shims()
