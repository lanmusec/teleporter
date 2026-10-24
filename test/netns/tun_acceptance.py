#!/usr/bin/env python3
"""Linux netns TUN 验收的辅助进程。

只依赖 Python 3 标准库：
- host-servers：测试上游 DNS（A/NXDOMAIN）与非 egress 直连 echo 服务。
- socks：测试用 SOCKS5 CONNECT 服务，记录目标并回显标记。
- client-tests：在 netns 内验证 fake-IP、NXDOMAIN 兜底、非 egress 直连与特殊域名。
- rpc-apply/rpc-restore：net-helper RPC 客户端（4 字节大端长度 + JSON）。
- selftest：不需要 TUN 的自检，验证 DNS/SOCKS/RPC 辅助代码。

真实 TUN 数据面由 test/netns/tun-mode-acceptance.sh 驱动。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

EGRESS_CIDR = "203.0.113.0/24"
EGRESS_IP = "203.0.113.10"
DIRECT_IP = "10.66.0.1"
EGRESS_NAME = "egress.example"
DIRECT_NAME = "direct.example"
FALLBACK_NAME = "corp.internal"
SPECIAL_NAME = "blocked.test"
FAKE_CIDR = "198.18.0.0/16"
DNS_PORT = 53
SOCKS_PORT = 1080
HTTP_ECHO_PORT = 18080

RPC_PROTOCOL = "1"


def log(message: str) -> None:
    print(message, flush=True)


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr, flush=True)
    raise SystemExit(1)


# ---------------------------------------------------------------- DNS helpers


def build_query(name: str, qtype: int = 1) -> bytes:
    qid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in name.rstrip(".").split(".")
    ) + b"\x00"
    return header + question + struct.pack("!HH", qtype, 1)


def parse_question(data: bytes) -> tuple[int, int, str]:
    """返回 (id, 问题区结束偏移, 名称)。仅支持单问题、无压缩的查询。"""
    if len(data) < 12:
        raise ValueError("DNS 查询过短")
    qid, _flags, qdcount = struct.unpack("!HHH", data[:6])
    if qdcount != 1:
        raise ValueError("只支持单问题查询")
    pos = 12
    labels = []
    while True:
        length = data[pos]
        pos += 1
        if length == 0:
            break
        if length & 0xC0:
            raise ValueError("不支持压缩的问题名称")
        labels.append(data[pos : pos + length].decode("ascii", "replace"))
        pos += length
    pos += 4  # qtype + qclass
    return qid, pos, ".".join(labels)


def parse_answers(data: bytes) -> tuple[int, list[str]]:
    if len(data) < 12:
        raise ValueError("DNS 响应过短")
    _qid, flags, qdcount, ancount = struct.unpack("!HHHH", data[:8])
    rcode = flags & 0xF
    pos = 12
    for _ in range(qdcount):
        while True:
            length = data[pos]
            pos += 1
            if length == 0:
                break
            if length & 0xC0:
                pos += 1
                break
            pos += length
        pos += 4
    answers: list[str] = []
    for _ in range(ancount):
        while True:
            length = data[pos]
            if length & 0xC0 == 0xC0:
                pos += 2
                break
            pos += 1
            if length == 0:
                break
            pos += length
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        rdata = data[pos : pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            answers.append(socket.inet_ntoa(rdata))
    return rcode, answers


def dns_reply(query: bytes) -> bytes | None:
    try:
        qid, end, name = parse_question(query)
    except (ValueError, IndexError):
        return None
    question = query[12:end]
    if name == EGRESS_NAME:
        answer = socket.inet_aton(EGRESS_IP)
    elif name == DIRECT_NAME:
        answer = socket.inet_aton(DIRECT_IP)
    else:
        header = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0)
        return header + question
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + answer
    return header + question + record


def dns_query(server: str, port: int, name: str, timeout: float = 4.0) -> tuple[int, list[str]]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(build_query(name), (server, port))
        data, _addr = sock.recvfrom(4096)
    return parse_answers(data)


# ------------------------------------------------------------------- servers


class HostServers:
    def __init__(self, bind: str, dns_port: int, echo_port: int) -> None:
        self.stop = threading.Event()
        self.dns = self._bind_udp(bind, dns_port)
        self.echo = self._bind_tcp(bind, echo_port)
        self.dns_port = self.dns.getsockname()[1]
        self.echo_port = self.echo.getsockname()[1]
        self.threads = [
            threading.Thread(target=self._serve_dns, daemon=True),
            threading.Thread(target=self._serve_echo, daemon=True),
        ]

    @staticmethod
    def _bind_udp(bind: str, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind, port))
        return sock

    @staticmethod
    def _bind_tcp(bind: str, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((bind, port))
        sock.listen(16)
        return sock

    def start(self) -> None:
        for thread in self.threads:
            thread.start()

    def close(self) -> None:
        self.stop.set()
        for sock in (self.dns, self.echo):
            try:
                sock.close()
            except OSError:
                pass

    def _serve_dns(self) -> None:
        self.dns.settimeout(0.5)
        while not self.stop.is_set():
            try:
                data, addr = self.dns.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            reply = dns_reply(data)
            if reply:
                try:
                    self.dns.sendto(reply, addr)
                except OSError:
                    pass

    def _serve_echo(self) -> None:
        self.echo.settimeout(0.5)
        while not self.stop.is_set():
            try:
                conn, _addr = self.echo.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                try:
                    conn.sendall(b"PONG DIRECT\n")
                except OSError:
                    pass


class SocksServer:
    """无认证 SOCKS5，仅 CONNECT；不实际拨号，直接回显目标。"""

    def __init__(self, bind: str, port: int, log_path: Path) -> None:
        self.stop = threading.Event()
        self.log_path = log_path
        self.log_lock = threading.Lock()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((bind, port))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def close(self) -> None:
        self.stop.set()
        try:
            self.listener.close()
        except OSError:
            pass

    def _record(self, target: str) -> None:
        with self.log_lock:
            with self.log_path.open("a", encoding="utf-8") as out:
                out.write(f"CONNECT {target}\n")

    def _serve(self) -> None:
        self.listener.settimeout(0.5)
        while not self.stop.is_set():
            try:
                conn, _addr = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5)
            try:
                greeting = recv_exact(conn, 2)
                if greeting[0] != 5:
                    return
                methods = recv_exact(conn, greeting[1])
                if 0 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x00")
                head = recv_exact(conn, 4)
                if head[0] != 5 or head[1] != 1:
                    conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                    return
                atyp = head[3]
                if atyp == 1:
                    target = socket.inet_ntoa(recv_exact(conn, 4))
                elif atyp == 3:
                    length = recv_exact(conn, 1)[0]
                    target = recv_exact(conn, length).decode("ascii")
                elif atyp == 4:
                    target = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
                else:
                    conn.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
                    return
                port = struct.unpack("!H", recv_exact(conn, 2))[0]
                self._record(f"{target}:{port}")
                conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                conn.sendall(f"PONG {target}:{port}\n".encode())
            except (OSError, ValueError, struct.error):
                return


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("连接提前关闭")
        data += chunk
    return data


# --------------------------------------------------------------- RPC client


class RpcError(Exception):
    pass


class RpcClient:
    def __init__(self, path: str, token: str) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect(path)
        self.token = token
        self.next_id = 0
        hello = self.request(
            "hello",
            {"protocol_version": RPC_PROTOCOL, "app_version": "acceptance", "token": token},
        )
        if hello.get("protocol_version") != RPC_PROTOCOL:
            raise RpcError(f"helper 协议不匹配：{hello!r}")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _send(self, method: str, params: dict | None) -> int:
        self.next_id += 1
        body = json.dumps(
            {"id": self.next_id, "method": method, "params": params or {}}
        ).encode()
        self.sock.sendall(struct.pack("!I", len(body)) + body)
        return self.next_id

    def _read(self) -> dict:
        header = recv_exact(self.sock, 4)
        size = struct.unpack("!I", header)[0]
        return json.loads(recv_exact(self.sock, size))

    def request(self, method: str, params: dict | None = None) -> dict:
        request_id = self._send(method, params)
        while True:
            message = self._read()
            if "event" in message:
                continue
            if message.get("id") != request_id:
                continue
            if "error" in message:
                raise RpcError(f"{method}: {message['error']}")
            return message.get("result") or {}


def apply_config(socks_addr: str, egress: list[str], suffixes: list[str]) -> dict:
    return {
        "socks_addr": socks_addr,
        "egress_cidrs": egress,
        "udp_enabled": False,
        "dns_fallback": True,
        "dns_suffixes": suffixes,
    }


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


# --------------------------------------------------------------------- modes


def cmd_host_servers(args: argparse.Namespace) -> int:
    servers = HostServers(args.bind, args.dns_port, args.echo_port)
    servers.start()
    write_json(
        Path(args.ready_file),
        {"dns_port": servers.dns_port, "echo_port": servers.echo_port},
    )
    log(f"host servers ready dns={args.bind}:{servers.dns_port} echo={args.bind}:{servers.echo_port}")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    servers.close()
    return 0


def cmd_socks(args: argparse.Namespace) -> int:
    server = SocksServer(args.bind, args.port, Path(args.log))
    server.start()
    write_json(Path(args.ready_file), {"port": server.port})
    log(f"socks ready {args.bind}:{server.port}")
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    server.close()
    return 0


def cmd_client_tests(args: argparse.Namespace) -> int:
    failures = 0

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal failures
        if condition:
            log(f"PASS {name}")
        else:
            failures += 1
            log(f"FAIL {name} {detail}")

    def query(name: str) -> tuple[int, list[str]]:
        try:
            return dns_query(args.dns_server, args.dns_port, name)
        except OSError as err:
            fail(f"DNS 查询 {name} 失败：{err}")
            raise AssertionError  # pragma: no cover

    def connect(host: str, port: int) -> str:
        with socket.create_connection((host, port), timeout=5) as sock:
            data = b""
            while b"\n" not in data:
                chunk = sock.recv(256)
                if not chunk:
                    break
                data += chunk
        return data.decode(errors="replace").strip()

    fake = lambda ip: ip.startswith("198.18.")  # noqa: E731

    rcode, answers = query(EGRESS_NAME)
    check("egress DNS 返回 fake-IP", rcode == 0 and len(answers) == 1 and fake(answers[0]), repr(answers))
    if rcode == 0 and answers:
        marker = connect(answers[0], args.socks_port)
        check("egress 经 SOCKS 到达", marker == f"PONG {EGRESS_IP}:{args.socks_port}", marker)

    rcode, answers = query(FALLBACK_NAME)
    check("NXDOMAIN 兜底返回 fake-IP", rcode == 0 and len(answers) == 1 and fake(answers[0]), repr(answers))
    if rcode == 0 and answers:
        marker = connect(answers[0], args.socks_port)
        check(
            "NXDOMAIN 兜底以域名进入 SOCKS",
            marker.startswith(f"PONG {FALLBACK_NAME}:"),
            marker,
        )

    rcode, answers = query(DIRECT_NAME)
    check(
        "非 egress 返回真实地址",
        rcode == 0 and answers == [DIRECT_IP],
        repr(answers),
    )
    marker = connect(args.direct_host, args.direct_port)
    check("非 egress 直连成功", marker == "PONG DIRECT", marker)

    rcode, _answers = query(SPECIAL_NAME)
    check("特殊域名不 fake（NXDOMAIN）", rcode == 3, f"rcode={rcode}")

    rcode, answers = query("localhost")
    check("localhost 返回 127.0.0.1", rcode == 0 and answers == ["127.0.0.1"], repr(answers))

    return 1 if failures else 0


def cmd_rpc_apply(args: argparse.Namespace) -> int:
    client = RpcClient(args.socket, args.token)
    try:
        status = client.request(
            "apply",
            apply_config(args.socks_addr, args.egress, args.suffixes),
        )
        write_json(Path(args.applied_file), status)
        log(f"APPLIED state={status.get('state')} routes={status.get('routes')}")
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        deadline = time.monotonic() + args.hold_seconds
        while not stop.is_set() and time.monotonic() < deadline:
            time.sleep(2)
            if stop.is_set():
                break
            client.request("heartbeat")
    finally:
        client.close()
    return 0


def cmd_rpc_restore(args: argparse.Namespace) -> int:
    client = RpcClient(args.socket, args.token)
    try:
        status = client.request("restore")
        log(f"RESTORED state={status.get('state')}")
        if status.get("state") not in ("disabled", "conflict"):
            fail(f"restore 状态异常：{status.get('state')}")
        if status.get("conflicts"):
            fail(f"restore 存在冲突：{status.get('conflicts')}")
    finally:
        client.close()
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    """在任意平台验证辅助代码；不创建 TUN、不改系统网络。"""
    servers = HostServers("127.0.0.1", 0, 0)
    servers.start()
    socks_log = Path(tempfile.mkdtemp(prefix="tp-socks-")) / "socks.log"
    socks = SocksServer("127.0.0.1", 0, socks_log)
    socks.start()
    try:
        rcode, answers = dns_query("127.0.0.1", servers.dns_port, EGRESS_NAME)
        assert rcode == 0 and answers == [EGRESS_IP], answers
        rcode, answers = dns_query("127.0.0.1", servers.dns_port, DIRECT_NAME)
        assert answers == [DIRECT_IP], answers
        rcode, _answers = dns_query("127.0.0.1", servers.dns_port, FALLBACK_NAME)
        assert rcode == 3, rcode

        with socket.create_connection(("127.0.0.1", servers.echo_port), timeout=3) as sock:
            assert sock.recv(64) == b"PONG DIRECT\n"

        with socket.create_connection(("127.0.0.1", socks.port), timeout=3) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert recv_exact(sock, 2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(EGRESS_IP) + struct.pack("!H", 80))
            assert recv_exact(sock, 10)[:2] == b"\x05\x00"
            marker = b""
            while b"\n" not in marker:
                chunk = sock.recv(128)
                if not chunk:
                    break
                marker += chunk
            assert marker == f"PONG {EGRESS_IP}:80\n".encode(), marker
        assert socks_log.read_text() == f"CONNECT {EGRESS_IP}:80\n"

        if args.helper:
            root = Path(tempfile.mkdtemp(prefix="tp-helper-selftest-"))
            tokens = root / "tokens"
            tokens.mkdir()
            token = "selftest-" + os.urandom(16).hex()
            (tokens / str(os.geteuid())).write_text(
                hashlib.sha256(token.encode()).hexdigest() + "\n", encoding="utf-8"
            )
            socket_path = root / "helper.sock"
            process = subprocess.Popen(
                [
                    args.helper,
                    "run",
                    "--state-dir",
                    str(root / "state"),
                    "--socket",
                    str(socket_path),
                    "--token-dir",
                    str(tokens),
                    "--log-level",
                    "error",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 10
                while not socket_path.exists() and time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError(process.stderr.read().decode(errors="replace") if process.stderr else "helper 退出")
                    time.sleep(0.05)
                client = RpcClient(str(socket_path), token)
                try:
                    status = client.request("status")
                    assert status.get("protocol_version") == RPC_PROTOCOL, status
                    assert status.get("state") == "disabled", status
                finally:
                    client.close()
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    finally:
        socks.close()
        servers.close()
    log("selftest PASS")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    host = sub.add_parser("host-servers")
    host.add_argument("--bind", default=DIRECT_IP)
    host.add_argument("--dns-port", type=int, default=DNS_PORT)
    host.add_argument("--echo-port", type=int, default=HTTP_ECHO_PORT)
    host.add_argument("--ready-file", required=True)
    host.set_defaults(func=cmd_host_servers)

    socks = sub.add_parser("socks")
    socks.add_argument("--bind", default="127.0.0.1")
    socks.add_argument("--port", type=int, default=SOCKS_PORT)
    socks.add_argument("--log", required=True)
    socks.add_argument("--ready-file", required=True)
    socks.set_defaults(func=cmd_socks)

    tests = sub.add_parser("client-tests")
    tests.add_argument("--dns-server", default="198.18.0.2")
    tests.add_argument("--dns-port", type=int, default=53)
    tests.add_argument("--direct-host", default=DIRECT_IP)
    tests.add_argument("--direct-port", type=int, default=HTTP_ECHO_PORT)
    tests.add_argument("--socks-port", type=int, default=HTTP_ECHO_PORT)
    tests.set_defaults(func=cmd_client_tests)

    apply = sub.add_parser("rpc-apply")
    apply.add_argument("--socket", required=True)
    apply.add_argument("--token", required=True)
    apply.add_argument("--socks-addr", default="127.0.0.1:1080")
    apply.add_argument("--egress", action="append", default=[])
    apply.add_argument("--suffixes", action="append", default=[])
    apply.add_argument("--hold-seconds", type=int, default=60)
    apply.add_argument("--applied-file", required=True)
    apply.set_defaults(func=cmd_rpc_apply)

    restore = sub.add_parser("rpc-restore")
    restore.add_argument("--socket", required=True)
    restore.add_argument("--token", required=True)
    restore.set_defaults(func=cmd_rpc_restore)

    selftest = sub.add_parser("selftest")
    selftest.add_argument("--helper")
    selftest.set_defaults(func=cmd_selftest)

    args = parser.parse_args(argv)
    if args.func is cmd_rpc_apply and not args.egress:
        args.egress = [EGRESS_CIDR]
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
