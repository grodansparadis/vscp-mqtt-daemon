#!/usr/bin/env python3
#
# Interoperability tests of the internal MQTT broker of mqttvscpd with the
# Mosquitto command line clients (mosquitto_pub / mosquitto_sub) and a
# small WebSocket client.
#
#   python3 tests/interop.py <path to mqttvscpd>
#
# Needs mosquitto_pub, mosquitto_sub and (for the TLS tests) openssl.
# Set MQTTVSCPD_INTEROP_KEEP=1 to keep the logs of a passing run.
#
# The MIT License (MIT) - Copyright © 2000-2027 Ake Hedman, the VSCP project

import base64
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

# argon2id of "secret" (as made by vscp-mkpasswd)
ADMIN_HASH = "$argon2id$v=19$m=8192,t=2,p=1$Z2hwoEuQX4aROdiGtQFRdw$bSDjuvFkja4Gm4S8GAb3GD0x9bj66R5vEg6sgOiCt0g"
# mosquitto_passwd 2.0 entry for alice / alicepw
ALICE = ("alice:$7$101$fgVAkGEK2gTH7FI1$XhkByHG0YCO9m15MRkIg+1FVa01mW/a+iFeZ4LENuHBZbgSSakc"
         "UIf2zUcuZDewNiJmGwLApijz+h1f/T0KvkA==")

DAEMON = sys.argv[1] if len(sys.argv) > 1 else "mqttvscpd"
WORK = tempfile.mkdtemp(prefix="mqttvscpd-interop-")
HAVE_OPENSSL = shutil.which("openssl") is not None
UNIX_SOCKETS = hasattr(socket, "AF_UNIX") and os.name != "nt"

failures = []
passes = 0


def check(name, cond, detail=""):
    global passes
    if cond:
        passes += 1
        print("  ok   " + name)
    else:
        failures.append(name)
        print("  FAIL " + name + (" -- " + detail if detail else ""))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def run(args, timeout=10, input=None):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=input)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"


def sub_start(args):
    """Start mosquitto_sub; returns the process (read its output with sub_end)."""
    p = subprocess.Popen(["mosquitto_sub"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.6)
    return p


def sub_end(p, timeout=6):
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return out, err


class Daemon:
    def __init__(self, name, broker, mqtt=None, users=True):
        self.name = name
        self.dir = os.path.join(WORK, name)
        os.makedirs(self.dir, exist_ok=True)
        cfg = {
            "runasuser": "",
            "guid": "FF:FF:FF:FF:FF:FF:FF:F5:00:00:00:00:00:00:00:01",
            "servername": "interop " + name,
            "classtypedb": os.path.join(self.dir, "events.sqlite3"),
            "maindb": os.path.join(self.dir, "main.sqlite3"),
            "logging": {
                "file-enable-log": True, "file-log-level": "debug",
                "file-path": os.path.join(self.dir, "daemon.log"),
                "console-enable-log": True, "console-log-level": "info",
                "syslog-enable-log": False, "udp-enable-log": False
            },
            "broker": broker,
            "mqtt": mqtt or {"host": "internal", "clientid": "mqttvscpd-" + name,
                             "subscribe": [{"topic": "vscp/#", "qos": 0, "format": "auto"}]}
        }
        if users:
            cfg["remoteuser"] = [
                {"username": "admin", "password": ADMIN_HASH, "privilege": "admin"},
                {"username": "reader", "password": ADMIN_HASH, "privilege": "receive-events",
                 "allowed_remotes": "-0.0.0.0/0,+127.0.0.1"},
                {"username": "far", "password": ADMIN_HASH, "privilege": "admin",
                 "allowed_remotes": "-0.0.0.0/0,+10.9.9.9"}
            ]
        self.cfgfile = os.path.join(self.dir, "cfg.json")
        with open(self.cfgfile, "w") as f:
            json.dump(cfg, f, indent=2)
        self.proc = None

    def start_noport(self):
        self.out = open(os.path.join(self.dir, "out.log"), "a")
        self.proc = subprocess.Popen([DAEMON, "-s", "-r", self.dir + "/", "-c", self.cfgfile], stdout=self.out, stderr=subprocess.STDOUT)

    def log(self):
        try:
            with open(os.path.join(self.dir, "out.log"), errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def start(self, port):
        self.out = open(os.path.join(self.dir, "out.log"), "a")
        self.proc = subprocess.Popen([DAEMON, "-s", "-r", self.dir + "/", "-c", self.cfgfile], stdout=self.out, stderr=subprocess.STDOUT)
        if wait_port(port):
            return True
        # Tell why: the end of the daemon's output
        self.out.flush()
        print("daemon %s did not open port %d (exit code %s). Its output:" % (self.name, port, self.proc.poll()))
        with open(os.path.join(self.dir, "out.log"), errors="replace") as f:
            print("".join(f.readlines()[-40:]))
        return False

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None
        self.out.close()


def make_certs():
    d = os.path.join(WORK, "certs")
    os.makedirs(d)

    def ossl(*a):
        r = subprocess.run(["openssl"] + list(a), cwd=d, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(r.stderr)

    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=interop-ca",
         "-keyout", "ca.key", "-out", "ca.crt")
    with open(os.path.join(d, "ext.cnf"), "w") as f:
        f.write("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    ossl("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
         "-extfile", "ext.cnf", "-out", "server.crt")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=admin", "-keyout", "client.key", "-out", "client.csr")
    ossl("x509", "-req", "-in", "client.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
         "-out", "client.crt")
    return d


# ---------------------------------------------------------------------------
# A minimal MQTT over WebSocket client


def ws_connect(port, path="/mqtt"):
    s = socket.create_connection(("127.0.0.1", port), 5)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n"
               % (path, key)).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return s, head.decode(errors="replace"), rest


def ws_send(s, payload):
    mask = os.urandom(4)
    n = len(payload)
    hdr = bytes([0x82])
    if n < 126:
        hdr += bytes([0x80 | n])
    else:
        hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
    s.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))


def ws_recv_frame(s, buf):
    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = s.recv(4096)
            if not chunk:
                raise EOFError
            buf += chunk
    need(2)
    op = buf[0] & 0x0F
    n = buf[1] & 0x7F
    pos = 2
    if n == 126:
        need(4)
        n = struct.unpack(">H", buf[2:4])[0]
        pos = 4
    elif n == 127:
        need(10)
        n = struct.unpack(">Q", buf[2:10])[0]
        pos = 10
    need(pos + n)
    return op, buf[pos:pos + n], buf[pos + n:]


def mqtt_str(s):
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def mqtt_packet(first, body):
    n = len(body)
    rl = b""
    while True:
        d = n % 128
        n //= 128
        rl += bytes([d | (0x80 if n else 0)])
        if not n:
            break
    return bytes([first]) + rl + body


# ---------------------------------------------------------------------------


def wait_until(cond, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return cond()


def extras():
    """TLS-PSK, dynamic security with mosquitto_ctrl, SIGHUP reload, connect retry."""
    p_c, p_psk, p_ext = free_port(), free_port(), free_port()
    cdir = os.path.join(WORK, "c-files")
    os.makedirs(cdir, exist_ok=True)
    pskfile = os.path.join(cdir, "psk")
    with open(pskfile, "w") as f:
        f.write("sensor:00112233445566778899aabbccddeeff\n")
    pwfile = os.path.join(cdir, "passwd")
    alice_hash = ALICE.split(":", 1)[1]
    with open(pwfile, "w") as f:
        f.write(ALICE + "\n" + "sensor:" + alice_hash + "\n")
    broker = {
        "enable": True,
        "allow-anonymous": False,
        "password-file": pwfile,
        "psk-file": pskfile,
        "listeners": [
            {"type": "mqtt", "address": "127.0.0.1", "port": p_c},
            {"type": "mqtts", "address": "127.0.0.1", "port": p_psk, "psk-hint": "vscp",
             "use-identity-as-username": True}
        ],
        "dynamic-security": {"file": os.path.join(cdir, "dynsec.json"),
                             "admin-username": "dsadmin", "admin-password": "dspw"}
    }
    c = Daemon("c", broker)
    print("Daemon C: TLS-PSK, dynamic security, reload")
    if not c.start(p_c):
        check("daemon C started", False)
        return
    try:
        C = ["-h", "127.0.0.1", "-p", str(p_c)]
        ADMIN = C + ["-u", "admin", "-P", "secret"]

        _, hout, herr = run(["mosquitto_pub", "--help"])
        if "--psk" in hout + herr:
            PSK = ["-h", "127.0.0.1", "-p", str(p_psk), "--psk-identity", "sensor"]
            s = sub_start(ADMIN + ["-t", "psk/t", "-C", "1", "-W", "5"])
            rc, _, err = run(["mosquitto_pub"] + PSK + ["--psk", "00112233445566778899aabbccddeeff",
                                                       "-t", "psk/t", "-m", "pre-shared"])
            out, _ = sub_end(s)
            check("TLS-PSK client (identity as user name)", rc == 0 and out.strip() == "pre-shared", err + out)
            rc, _, err = run(["mosquitto_pub"] + PSK + ["--psk", "ffeeddccbbaa99887766554433221100",
                                                       "-t", "psk/t", "-m", "x"])
            check("TLS-PSK wrong key refused", rc != 0, err)
        else:
            print("  skip TLS-PSK (mosquitto clients without --psk)")

        if shutil.which("mosquitto_ctrl"):
            CTRL = ["mosquitto_ctrl", "-h", "127.0.0.1", "-p", str(p_c), "-u", "dsadmin", "-P", "dspw", "dynsec"]
            rc, out, err = run(CTRL + ["createClient", "carol", "-p", "carolpw"])
            check("mosquitto_ctrl dynsec createClient", rc == 0, out + err)
            run(CTRL + ["createRole", "writer"])
            rc, out, err = run(CTRL + ["addRoleACL", "writer", "publishClientSend", "carol/#", "allow"])
            check("mosquitto_ctrl dynsec addRoleACL", rc == 0, out + err)
            rc, out, err = run(CTRL + ["addClientRole", "carol", "writer"])
            check("mosquitto_ctrl dynsec addClientRole", rc == 0, out + err)
            rc, out, err = run(CTRL + ["listClients"])
            check("mosquitto_ctrl dynsec listClients", "carol" in out and "dsadmin" in out, out + err)
            rc, out, err = run(CTRL + ["getClient", "carol"])
            check("mosquitto_ctrl dynsec getClient", "writer" in out, out + err)
            CAROL = C + ["-u", "carol", "-P", "carolpw"]
            s = sub_start(ADMIN + ["-t", "carol/#", "-t", "other/#", "-W", "4", "-v"])
            run(["mosquitto_pub"] + CAROL + ["-t", "carol/x", "-m", "mine"])
            run(["mosquitto_pub"] + CAROL + ["-t", "other/x", "-m", "not-mine"])
            out, _ = sub_end(s)
            check("dynamic security client and role ACL", out.strip() == "carol/x mine", out)
            rc, out, err = run(["mosquitto_ctrl", "-h", "127.0.0.1", "-p", str(p_c), "-u", "carol", "-P", "carolpw",
                                "dynsec", "listClients"], timeout=6)
            check("non-admin can not use dynamic security", "carol" not in out, out + err)
            run(CTRL + ["disableClient", "carol"])
            rc, _, err = run(["mosquitto_pub"] + CAROL + ["-t", "carol/x", "-m", "x"])
            check("disabled dynamic security client refused", rc != 0, err)
        else:
            print("  skip dynamic security (no mosquitto_ctrl)")

        if os.name != "nt":
            ALICE_C = C + ["-u", "alice", "-P", "alicepw"]
            rc, _, err = run(["mosquitto_pub"] + ALICE_C + ["-t", "x", "-m", "x"])
            check("alice before reload", rc == 0, err)
            s = subprocess.Popen(["mosquitto_sub"] + ALICE_C + ["-V", "5", "-t", "x", "-W", "15"],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(0.8)
            with open(pwfile, "w") as f:
                f.write("sensor:" + alice_hash + "\n")
            c.proc.send_signal(signal.SIGHUP)
            check("reload logged", wait_until(lambda: "rewrite rules reloaded" in c.log(), 5), c.log()[-500:])
            check("daemon still running after SIGHUP", c.proc.poll() is None)
            check("connected client of a removed user disconnected", wait_until(lambda: s.poll() is not None, 6))
            if s.poll() is None:
                s.kill()
            s.communicate()
            rc, _, err = run(["mosquitto_pub"] + ALICE_C + ["-t", "x", "-m", "x"])
            check("removed user refused after reload", rc != 0, err)
            rc, _, err = run(["mosquitto_pub"] + ADMIN + ["-t", "x", "-m", "x"])
            check("other users still work after reload", rc == 0, err)
    finally:
        c.stop()

    print("Daemon D: external broker not reachable at start")
    d = Daemon("d", {"enable": False}, mqtt={"host": "mqtt://127.0.0.1", "port": p_ext, "clientid": "mqttvscpd-d",
                                               "subscribe": [{"topic": "vscp/#", "qos": 0, "format": "auto"}]},
               users=False)
    d.start_noport()
    try:
        time.sleep(4)
        check("daemon waits for the broker instead of exiting", d.proc.poll() is None, d.log()[-800:])
        e = Daemon("e", {"enable": True, "allow-anonymous": True, "anonymous-rights": "admin",
                         "listeners": [{"type": "mqtt", "address": "127.0.0.1", "port": p_ext}]}, users=False)
        if e.start(p_ext):
            try:
                check("daemon connects when the broker comes up",
                      wait_until(lambda: "connected to the MQTT broker" in d.log(), 20), d.log()[-800:])
            finally:
                e.stop()
        else:
            check("daemon E started", False)
    finally:
        d.stop()
    check("waiting daemon stops on SIGTERM", d.proc is None)

MOSQ_DYNSEC_PATHS = ["/usr/lib/x86_64-linux-gnu/mosquitto_dynamic_security.so",
                     "/usr/lib/aarch64-linux-gnu/mosquitto_dynamic_security.so",
                     "/usr/lib/arm-linux-gnueabihf/mosquitto_dynamic_security.so",
                     "/usr/lib/mosquitto_dynamic_security.so",
                     "/opt/homebrew/lib/mosquitto_dynamic_security.so",
                     "/usr/local/lib/mosquitto_dynamic_security.so"]


def hooks_and_plugins():
    """Rewrite rules with variables, $CONTROL/broker/v1, and Mosquitto's own dynamic security plugin."""
    p_f = free_port()
    fdir = os.path.join(WORK, "f-files")
    os.makedirs(fdir, exist_ok=True)
    broker = {
        "enable": True,
        "allow-anonymous": False,
        "enable-control-api": True,
        "variables": {"site": "lab"},
        "rewrite": [{"topic": "raw/+", "new-topic": "{{site}}/{{topic.1}}",
                     "payload": "{\"from\":\"{{clientid}}\",\"v\":{{{payload}}}}"}],
        "listeners": [{"type": "mqtt", "address": "127.0.0.1", "port": p_f}]
    }
    plugin = next((x for x in MOSQ_DYNSEC_PATHS if os.path.exists(x)), None)
    if plugin and shutil.which("mosquitto_ctrl"):
        _, hout, herr = run(["mosquitto_ctrl", "--help"])
        if "version 2.0." not in hout + herr:
            plugin = None  # Mosquitto 2.1 plugins use broker functions this broker does not have
            print("  skip Mosquitto's dynamic security plugin (not Mosquitto 2.0)")
    if os.name != "nt" and plugin and shutil.which("mosquitto_ctrl"):
        dsfile = os.path.join(fdir, "dynsec.json")
        if os.path.exists(dsfile):
            os.remove(dsfile)
        rc, out, err = run(["mosquitto_ctrl", "dynsec", "init", dsfile, "mosqadmin", "mosqpw"])
        check("mosquitto_ctrl dynsec init", rc == 0, out + err)
        broker["plugins"] = [{"type": "mosquitto", "path": plugin, "options": {"config_file": dsfile}}]
    elif plugin:
        plugin = None
        print("  skip Mosquitto's dynamic security plugin (no mosquitto_ctrl, or Windows)")
    f = Daemon("f", broker)
    print("Daemon F: rewrite rules, control API, Mosquitto plugin")
    if not f.start(p_f):
        check("daemon F started", False)
        return
    try:
        F = ["-h", "127.0.0.1", "-p", str(p_f)]
        ADMIN = F + ["-u", "admin", "-P", "secret"]

        s = sub_start(ADMIN + ["-t", "lab/#", "-C", "1", "-W", "5", "-v"])
        run(["mosquitto_pub"] + ADMIN + ["-i", "pub-f", "-t", "raw/t1", "-m", "21.5"])
        out, _ = sub_end(s)
        check("rewrite rule with a variable and templates", out.strip() == 'lab/t1 {"from":"pub-f","v":21.5}', out)

        s = sub_start(ADMIN + ["-t", "$CONTROL/broker/v1/response", "-C", "1", "-W", "5"])
        run(["mosquitto_pub"] + ADMIN + ["-t", "$CONTROL/broker/v1",
                                         "-m", '{"commands":[{"command":"listPlugins"},{"command":"listListeners"}]}'])
        out, _ = sub_end(s)
        try:
            r = json.loads(out)
            names = [x["name"] for x in r["responses"][0]["data"]["plugins"]]
            ports = [x["port"] for x in r["responses"][1]["data"]["listeners"]]
            check("$CONTROL/broker/v1 listPlugins", "rewrite" in names and (not plugin or plugin in names), out)
            check("$CONTROL/broker/v1 listListeners", p_f in ports, out)
        except (ValueError, KeyError, IndexError):
            check("$CONTROL/broker/v1 answers", False, out)

        s = sub_start(ADMIN + ["-t", "$CONTROL/nothing/v1/response", "-C", "1", "-W", "5"])
        run(["mosquitto_pub"] + ADMIN + ["-t", "$CONTROL/nothing/v1", "-m", "{}"])
        out, _ = sub_end(s)
        check("unknown $CONTROL endpoint answered", "endpoint not available" in out, out)

        if plugin:
            CTRL = ["mosquitto_ctrl", "-h", "127.0.0.1", "-p", str(p_f), "-u", "mosqadmin", "-P", "mosqpw", "dynsec"]
            rc, out, err = run(CTRL + ["createClient", "dave", "-p", "davepw"])
            check("Mosquitto plugin: mosquitto_ctrl createClient", rc == 0, out + err)
            run(CTRL + ["createRole", "daves"])
            run(CTRL + ["addRoleACL", "daves", "publishClientSend", "dave/#", "allow"])
            run(CTRL + ["addClientRole", "dave", "daves"])
            rc, out, err = run(CTRL + ["listClients"])
            check("Mosquitto plugin: listClients", "dave" in out and "mosqadmin" in out, out + err)
            DAVE = F + ["-u", "dave", "-P", "davepw"]
            s = sub_start(ADMIN + ["-t", "dave/#", "-t", "else/#", "-W", "4", "-v"])
            run(["mosquitto_pub"] + DAVE + ["-t", "dave/x", "-m", "mine"])
            run(["mosquitto_pub"] + DAVE + ["-t", "else/x", "-m", "no"])
            out, _ = sub_end(s)
            check("Mosquitto plugin: client login and role ACL", out.strip() == "dave/x mine", out)
            rc, _, err = run(["mosquitto_pub"] + F + ["-u", "dave", "-P", "wrong", "-t", "dave/x", "-m", "x"])
            check("Mosquitto plugin: wrong password refused", rc != 0, err)
            rc, _, err = run(["mosquitto_pub"] + ADMIN + ["-t", "x", "-m", "x"])
            check("Mosquitto plugin: daemon users still work", rc == 0, err)
    finally:
        f.stop()


def main():
    if not shutil.which("mosquitto_pub") or not shutil.which("mosquitto_sub"):
        print("mosquitto_pub/mosquitto_sub not found: skipped")
        return 0

    p_mqtt, p_ws, p_tls, p_tlscert, p_b = (free_port() for _ in range(5))
    certs = make_certs() if HAVE_OPENSSL else None
    sockpath = os.path.join(WORK, "broker.sock")

    pwfile = os.path.join(WORK, "passwd")
    with open(pwfile, "w") as f:
        f.write(ALICE + "\n")

    listeners = [{"type": "mqtt", "address": "127.0.0.1", "port": p_mqtt},
                 {"type": "ws", "address": "127.0.0.1", "port": p_ws, "path": "/mqtt"}]
    if certs:
        listeners.append({"type": "mqtts", "address": "127.0.0.1", "port": p_tls,
                          "tls": {"certfile": certs + "/server.crt", "keyfile": certs + "/server.key"}})
        listeners.append({"type": "mqtts", "address": "127.0.0.1", "port": p_tlscert,
                          "use-identity-as-username": True,
                          "tls": {"certfile": certs + "/server.crt", "keyfile": certs + "/server.key",
                                  "cafile": certs + "/ca.crt", "require-certificate": True}})
    if UNIX_SOCKETS:
        listeners.append({"type": "unix", "socket": sockpath})

    broker = {
        "enable": True,
        "allow-anonymous": True,
        "anonymous-rights": "receive-events",
        "check-vscp-rights": True,
        "password-file": pwfile,
        "persistence": True,
        "persistence-file": os.path.join(WORK, "a", "state.json"),
        "sys-interval": 1,
        "listeners": listeners,
        "acl": [
            {"user": "admin", "topic": "#", "access": "readwrite"},
            {"user": "admin", "topic": "$SYS/#", "access": "read"},
            {"user": "reader", "topic": "#", "access": "readwrite"},
            {"user": "alice", "topic": "#", "access": "readwrite"},
            {"user": "alice", "topic": "secret/#", "access": "deny"},
            {"user": "$anonymous", "topic": "public/#", "access": "read"}
        ]
    }
    a = Daemon("a", broker)
    print("Starting daemon A (%s)" % WORK)
    if not a.start(p_mqtt):
        print("daemon A did not start")
        return 1

    ADMIN = ["-h", "127.0.0.1", "-p", str(p_mqtt), "-u", "admin", "-P", "secret"]
    ANON = ["-h", "127.0.0.1", "-p", str(p_mqtt)]
    ALICE_C = ["-h", "127.0.0.1", "-p", str(p_mqtt), "-u", "alice", "-P", "alicepw"]

    try:
        print("Authentication")
        rc, _, err = run(["mosquitto_pub"] + ADMIN[:-1] + ["wrong", "-t", "x", "-m", "x"])
        check("wrong password refused", rc != 0 and "bad user name or password" in err.lower(), err)
        rc, _, err = run(["mosquitto_pub", "-h", "127.0.0.1", "-p", str(p_mqtt), "-u", "far", "-P", "secret",
                          "-t", "x", "-m", "x"])
        check("allowed_remotes refuses 127.0.0.1", rc != 0, err)
        rc, _, err = run(["mosquitto_pub"] + ALICE_C + ["-t", "x", "-m", "x"])
        check("mosquitto_passwd file user", rc == 0, err)
        rc, _, err = run(["mosquitto_pub"] + ADMIN + ["-V", "5", "-t", "x", "-m", "x"])
        check("remoteuser argon2 user (v5)", rc == 0, err)
        rc, _, err = run(["mosquitto_pub"] + ADMIN + ["-V", "31", "-t", "x", "-m", "x"])
        check("MQTT 3.1", rc == 0, err)

        print("Publish / subscribe")
        for v in ("311", "5"):
            for q in ("0", "1", "2"):
                s = sub_start(ADMIN + ["-V", v, "-q", q, "-t", "t/" + v + q, "-C", "1", "-W", "5"])
                run(["mosquitto_pub"] + ADMIN + ["-V", v, "-q", q, "-t", "t/" + v + q, "-m", "m" + q])
                out, _ = sub_end(s)
                check("v%s QoS %s" % (v, q), out.strip() == "m" + q, out)

        payload = os.urandom(200000)
        bigf = os.path.join(WORK, "big.bin")
        with open(bigf, "wb") as f:
            f.write(payload)
        s = subprocess.Popen(["mosquitto_sub"] + ADMIN + ["-t", "big", "-C", "1", "-W", "8", "-N"],
                             stdout=subprocess.PIPE)
        time.sleep(0.6)
        run(["mosquitto_pub"] + ADMIN + ["-t", "big", "-q", "1", "-f", bigf])
        out, _ = s.communicate(timeout=10)
        check("200 kB binary payload", out == payload, "%d bytes" % len(out))

        run(["mosquitto_pub"] + ADMIN + ["-t", "ret/a", "-m", "kept", "-r", "-q", "1"])
        rc, out, _ = run(["mosquitto_sub"] + ADMIN + ["-t", "ret/#", "-C", "1", "-W", "3", "-F", "%r %p"])
        check("retained message", out.strip() == "1 kept", out)

        s = sub_start(ADMIN + ["-V", "5", "-t", "props", "-C", "1", "-W", "5", "-F", "%R|%D|%C|%P|%E"])
        run(["mosquitto_pub"] + ADMIN + ["-V", "5", "-t", "props", "-m", "x",
                                         "-D", "publish", "response-topic", "r/1",
                                         "-D", "publish", "correlation-data", "c1",
                                         "-D", "publish", "content-type", "text/plain",
                                         "-D", "publish", "user-property", "k", "v",
                                         "-D", "publish", "message-expiry-interval", "100"])
        out, _ = sub_end(s)
        f = out.strip().split("|")
        check("v5 properties forwarded", f[:4] == ["r/1", "c1", "text/plain", "k:v"] and len(f) == 5, out)

        s = sub_start(ADMIN + ["-V", "5", "-t", "$share/g/jobs", "-W", "4"])
        s2 = sub_start(ADMIN + ["-V", "5", "-t", "$share/g/jobs", "-W", "4"])
        for i in range(6):
            run(["mosquitto_pub"] + ADMIN + ["-t", "jobs", "-m", str(i)])
        o1, _ = sub_end(s)
        o2, _ = sub_end(s2)
        n1, n2 = len(o1.split()), len(o2.split())
        check("shared subscription splits the messages", n1 + n2 == 6 and n1 == 3, "%d + %d" % (n1, n2))

        print("Wills")
        s = sub_start(ADMIN + ["-t", "will/#", "-C", "1", "-W", "6"])
        w = subprocess.Popen(["mosquitto_sub"] + ADMIN + ["-i", "willer", "-t", "nothing", "-k", "5",
                                                          "--will-topic", "will/w", "--will-payload", "gone"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.6)
        w.kill()  # No DISCONNECT
        w.wait()
        out, _ = sub_end(s)
        check("will on lost connection", out.strip() == "gone", out)

        print("$SYS")
        rc, out, _ = run(["mosquitto_sub"] + ADMIN + ["-t", "$SYS/broker/#", "-W", "3", "-v"], timeout=8)
        check("$SYS/broker/version", "$SYS/broker/version mqttvscpd" in out, out[:200])
        check("$SYS/broker/uptime", "$SYS/broker/uptime" in out)
        check("$SYS/broker/clients/connected", "$SYS/broker/clients/connected" in out)
        check("$SYS/broker/load/messages/received/1min", "load/messages/received/1min" in out)
        rc, out, _ = run(["mosquitto_sub"] + ADMIN + ["-t", "#", "-W", "2", "-v"], timeout=6)
        check("# does not match $SYS", "$SYS" not in out)

        print("ACL and VSCP rights")
        run(["mosquitto_pub"] + ADMIN + ["-t", "public/news", "-m", "hi", "-r"])
        rc, out, _ = run(["mosquitto_sub"] + ANON + ["-t", "public/#", "-C", "1", "-W", "3"])
        check("anonymous may read public/#", out.strip() == "hi", out)
        rc, out, _ = run(["mosquitto_sub"] + ANON + ["-V", "5", "-t", "ret/#", "-C", "1", "-W", "2"])
        check("anonymous may not read ret/#", out.strip() == "", out)
        s = sub_start(ADMIN + ["-t", "public/x", "-C", "1", "-W", "3"])
        run(["mosquitto_pub"] + ANON + ["-t", "public/x", "-m", "w"])
        out, _ = sub_end(s)
        check("anonymous may not write public/#", out.strip() == "", out)
        s = sub_start(ADMIN + ["-t", "secret/x", "-C", "1", "-W", "3"])
        run(["mosquitto_pub"] + ALICE_C + ["-t", "secret/x", "-m", "s"])
        out, _ = sub_end(s)
        check("deny rule for alice", out.strip() == "", out)
        ev = json.dumps({"vscpHead": 0, "vscpClass": 10, "vscpType": 6,
                         "vscpGuid": "FF:FF:FF:FF:FF:FF:FF:FE:00:00:00:00:00:00:00:02", "vscpData": [1, 2]})
        s = sub_start(ADMIN + ["-t", "vscp/ev", "-W", "3"])
        run(["mosquitto_pub", "-h", "127.0.0.1", "-p", str(p_mqtt), "-u", "reader", "-P", "secret",
             "-t", "vscp/ev", "-m", ev])
        run(["mosquitto_pub"] + ADMIN + ["-t", "vscp/ev", "-m", ev])
        out, _ = sub_end(s)
        check("VSCP event needs the send right", len(out.strip().splitlines()) == 1, out)

        print("WebSockets")
        sock, head, rest = ws_connect(p_ws)
        check("WebSocket upgrade", " 101 " in head.split("\r\n")[0], head)
        check("WebSocket subprotocol mqtt", "Sec-WebSocket-Protocol: mqtt" in head)
        body = mqtt_str("MQTT") + bytes([4, 0xC2]) + struct.pack(">H", 30) + mqtt_str("ws1") + \
            mqtt_str("admin") + mqtt_str("secret")
        ws_send(sock, mqtt_packet(0x10, body))
        op, data, rest = ws_recv_frame(sock, rest)
        check("CONNACK over WebSocket", op == 2 and data == b"\x20\x02\x00\x00", repr(data))
        ws_send(sock, mqtt_packet(0x82, struct.pack(">H", 1) + mqtt_str("wst") + b"\x00"))
        op, data, rest = ws_recv_frame(sock, rest)
        check("SUBACK over WebSocket", data[:1] == b"\x90", repr(data))
        run(["mosquitto_pub"] + ADMIN + ["-t", "wst", "-m", "to-ws"])
        op, data, rest = ws_recv_frame(sock, rest)
        check("PUBLISH from TCP to WebSocket", data.endswith(b"to-ws"), repr(data))
        sock.close()

        if certs:
            print("TLS")
            tls = ["-h", "localhost", "-p", str(p_tls), "--cafile", certs + "/ca.crt", "-u", "admin", "-P", "secret"]
            s = sub_start(tls + ["-t", "tls/t", "-C", "1", "-W", "5"])
            run(["mosquitto_pub"] + ADMIN + ["-t", "tls/t", "-m", "secure"])
            out, err = sub_end(s)
            check("TLS listener", out.strip() == "secure", out + err)
            rc, _, err = run(["mosquitto_pub", "-h", "localhost", "-p", str(p_tls), "-t", "x", "-m", "x"])
            check("plain MQTT refused on the TLS port", rc != 0)
            cert = ["-h", "localhost", "-p", str(p_tlscert), "--cafile", certs + "/ca.crt",
                    "--cert", certs + "/client.crt", "--key", certs + "/client.key"]
            rc, _, err = run(["mosquitto_pub"] + cert + ["-t", "x", "-m", "x"])
            check("client certificate CN as user name", rc == 0, err)
            rc, _, err = run(["mosquitto_pub", "-h", "localhost", "-p", str(p_tlscert),
                              "--cafile", certs + "/ca.crt", "-t", "x", "-m", "x"])
            check("certificate required", rc != 0)

        if UNIX_SOCKETS:
            print("Unix socket")
            rc, _, err = run(["mosquitto_pub", "--unix", sockpath, "-u", "admin", "-P", "secret", "-t", "x", "-m", "x"])
            if "unknown option" in err.lower() or "--unix" in err:
                print("  skip (mosquitto clients without --unix)")
            else:
                check("Unix socket listener", rc == 0, err)

        print("Persistent session and restart")
        rc, _, err = run(["mosquitto_sub"] + ADMIN + ["-i", "keeper", "-c", "-q", "1", "-t", "queue/#", "-W", "1"],
                         timeout=5)
        run(["mosquitto_pub"] + ADMIN + ["-t", "queue/1", "-m", "while-away", "-q", "1"])
        a.stop()
        check("state saved on stop", os.path.exists(broker["persistence-file"]))
        if not a.start(p_mqtt):
            check("daemon restarted", False)
            return 1
        rc, out, _ = run(["mosquitto_sub"] + ADMIN + ["-i", "keeper", "-c", "-q", "1", "-t", "queue/#", "-C", "1",
                                                      "-W", "4"])
        check("queued message delivered after restart", out.strip() == "while-away", out)
        rc, out, _ = run(["mosquitto_sub"] + ADMIN + ["-t", "ret/#", "-C", "1", "-W", "3"])
        check("retained message kept over restart", out.strip() == "kept", out)

        print("Bridge")
        bbroker = {
            "enable": True, "allow-anonymous": True, "anonymous-rights": "admin",
            "listeners": [{"type": "mqtt", "address": "127.0.0.1", "port": p_b}],
            "bridges": [{
                "name": "to-a", "address": "127.0.0.1", "port": p_mqtt, "protocol-version": 5,
                "username": "admin", "password": "secret",
                "topics": [
                    {"pattern": "#", "direction": "out", "local-prefix": "up/", "remote-prefix": "from-b/"},
                    {"pattern": "#", "direction": "in", "local-prefix": "down/", "remote-prefix": "to-b/"}
                ]
            }]
        }
        b = Daemon("b", bbroker, users=False)
        if not b.start(p_b):
            check("daemon B started", False)
        else:
            BB = ["-h", "127.0.0.1", "-p", str(p_b)]
            time.sleep(1.5)  # Bridge connects
            rc, out, _ = run(["mosquitto_sub"] + ADMIN + ["-t", "$SYS/broker/connection/#", "-C", "1", "-W", "3"])
            check("bridge notification on A", out.strip() == "1", out)
            s = sub_start(ADMIN + ["-t", "from-b/#", "-C", "1", "-W", "4", "-v"])
            run(["mosquitto_pub"] + BB + ["-t", "up/x", "-m", "out"])
            out, _ = sub_end(s)
            check("bridge out (B up/x -> A from-b/x)", out.strip() == "from-b/x out", out)
            s = sub_start(BB + ["-t", "down/#", "-C", "1", "-W", "4", "-v"])
            run(["mosquitto_pub"] + ADMIN + ["-t", "to-b/y", "-m", "in"])
            out, _ = sub_end(s)
            check("bridge in (A to-b/y -> B down/y)", out.strip() == "down/y in", out)
            b.stop()
    finally:
        if a.proc:
            a.stop()

    extras()
    hooks_and_plugins()

    print("\n%d passed, %d failed" % (passes, len(failures)))
    if failures:
        print("Failed: " + ", ".join(failures))
        print("Logs are in " + WORK)
        return 1
    if os.environ.get("MQTTVSCPD_INTEROP_KEEP"):
        print("Logs are in " + WORK)
    else:
        shutil.rmtree(WORK, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
