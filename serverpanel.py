#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PyDactyl - a single-file, Pterodactyl-style game/app hosting panel.

INSTALL:   pip install flask psutil        (psutil is optional but recommended for CPU/RAM stats)
RUN:       python panel.py
OPEN:      http://localhost:8080   (first visit asks you to create the admin account)

Features
  * Client area (dark UI): server list with live stats, console (live output + command input),
    power controls, file manager + code editor, schedules (cron), backups, subusers with
    permissions, network/allocations, startup variables, settings, activity log
  * Admin area (AdminLTE style): overview, users, locations, nodes + allocations, nests/eggs
    (with variables + install scripts), servers (create/edit/suspend/reinstall/delete), settings
  * API keys (Bearer tokens) for the client API, CSRF protection, hashed passwords
  * Servers run as real processes in their own directory (or in Docker if USE_DOCKER=1)
  * Eggs included: Paper, Vanilla Minecraft, Node.js, Python, Discord bots (Python/Node), Static website, Custom
  * v2: stats fallback (psutil -> /proc -> docker), Fill v3 Paper installer, auto-restart on crash, autostart,
    Discord webhooks, 2FA (TOTP), login rate limiting, disk quotas, memory enforcement, extra allocations,
    file copy/move/pull-from-URL, egg import/export, impersonation, global activity log, DB backup, accent color
"""
import os, sys, re, io, json, time, uuid, shlex, shutil, signal, hashlib, secrets, sqlite3, zipfile
import tempfile, datetime, threading, collections, subprocess, functools, mimetypes
import base64, hmac, struct, socket, ipaddress, urllib.request, urllib.parse
from flask import (Flask, request, session, redirect, render_template, jsonify, send_file,
                   abort, flash, g, Response)
from markupsafe import Markup
from jinja2 import DictLoader
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import psutil
except Exception:
    psutil = None
    if os.environ.get("PANEL_NO_PIP") != "1":
        print("[setup] psutil missing - trying to install it for CPU/RAM stats...")
        for _extra in ([], ["--break-system-packages"]):
            try:
                subprocess.call([sys.executable, "-m", "pip", "install", "-q", "psutil"] + _extra,
                                timeout=240, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                import psutil
                break
            except Exception:
                psutil = None

# ----------------------------------------------------------------------------------------------
# CONFIG
# ----------------------------------------------------------------------------------------------
PANEL_NAME = os.environ.get("PANEL_NAME", "PyDactyl")
INSTALL_TIMEOUT = int(os.environ.get("INSTALL_TIMEOUT", "1200"))
VERSION = "2.0.0"
HOST = os.environ.get("PANEL_HOST", "0.0.0.0")
PORT = int(os.environ.get("PANEL_PORT", "8080"))
BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("PANEL_DATA", os.path.join(BASE, "panel_data"))
SERVERS_DIR = os.path.join(DATA_DIR, "servers")
BACKUPS_DIR = os.path.join(DATA_DIR, "backups")
DB_PATH = os.path.join(DATA_DIR, "panel.db")
USE_DOCKER = os.environ.get("USE_DOCKER", "0") == "1"
for _d in (DATA_DIR, SERVERS_DIR, BACKUPS_DIR):
    os.makedirs(_d, exist_ok=True)

SECRET_FILE = os.path.join(DATA_DIR, "secret.key")
if not os.path.exists(SECRET_FILE):
    with open(SECRET_FILE, "w") as f:
        f.write(secrets.token_hex(32))
SECRET = open(SECRET_FILE).read().strip()

app = Flask(__name__)
app.secret_key = SECRET
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

ALL_PERMS = ["control", "files", "backups", "schedules", "startup", "settings"]

# ----------------------------------------------------------------------------------------------
# DATABASE
# ----------------------------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, uuid TEXT, username TEXT UNIQUE, email TEXT UNIQUE,
  first_name TEXT, last_name TEXT, password TEXT, root_admin INTEGER DEFAULT 0, created TEXT);
CREATE TABLE IF NOT EXISTS locations(id INTEGER PRIMARY KEY, short TEXT UNIQUE, long TEXT);
CREATE TABLE IF NOT EXISTS nodes(id INTEGER PRIMARY KEY, name TEXT, location_id INTEGER, fqdn TEXT, memory INTEGER,
  disk INTEGER, created TEXT);
CREATE TABLE IF NOT EXISTS allocations(id INTEGER PRIMARY KEY, node_id INTEGER, ip TEXT, port INTEGER, server_id INTEGER,
  UNIQUE(node_id, ip, port));
CREATE TABLE IF NOT EXISTS nests(id INTEGER PRIMARY KEY, name TEXT, description TEXT);
CREATE TABLE IF NOT EXISTS eggs(id INTEGER PRIMARY KEY, nest_id INTEGER, name TEXT, description TEXT, docker_image TEXT,
  startup TEXT, stop_command TEXT, done_regex TEXT, install_script TEXT);
CREATE TABLE IF NOT EXISTS egg_variables(id INTEGER PRIMARY KEY, egg_id INTEGER, name TEXT, description TEXT,
  env_variable TEXT, default_value TEXT, user_editable INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS servers(id INTEGER PRIMARY KEY, uuid TEXT, short TEXT, name TEXT, description TEXT,
  owner_id INTEGER, node_id INTEGER, egg_id INTEGER, allocation_id INTEGER, memory INTEGER, cpu INTEGER, disk INTEGER,
  startup TEXT, image TEXT, suspended INTEGER DEFAULT 0, backup_limit INTEGER DEFAULT 3, installed INTEGER DEFAULT 0,
  created TEXT);
CREATE TABLE IF NOT EXISTS server_variables(server_id INTEGER, variable_id INTEGER, value TEXT,
  PRIMARY KEY(server_id, variable_id));
CREATE TABLE IF NOT EXISTS subusers(id INTEGER PRIMARY KEY, server_id INTEGER, user_id INTEGER, permissions TEXT,
  UNIQUE(server_id, user_id));
CREATE TABLE IF NOT EXISTS api_keys(id INTEGER PRIMARY KEY, user_id INTEGER, identifier TEXT, token_hash TEXT, memo TEXT,
  created TEXT, last_used TEXT);
CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY, server_id INTEGER, name TEXT, cron TEXT, action TEXT,
  payload TEXT, enabled INTEGER DEFAULT 1, last_run TEXT);
CREATE TABLE IF NOT EXISTS backups(id INTEGER PRIMARY KEY, server_id INTEGER, uuid TEXT, name TEXT, size INTEGER,
  created TEXT);
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, user_id INTEGER, server_id INTEGER, event TEXT, ip TEXT,
  created TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
"""


def conn():
    c = sqlite3.connect(DB_PATH, timeout=20)
    c.row_factory = sqlite3.Row
    return c


def q(sql, args=(), one=False):
    c = conn()
    try:
        rv = c.execute(sql, args).fetchall()
    finally:
        c.close()
    if one:
        return rv[0] if rv else None
    return rv


def x(sql, args=()):
    c = conn()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid
    finally:
        c.close()


def now():
    return datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def get_setting(k, default=None):
    r = q("select value from settings where key=?", (k,), one=True)
    return r["value"] if r else default


def set_setting(k, v):
    x("insert or replace into settings(key,value) values(?,?)", (k, v))


# ----------------------------------------------------------------------------------------------
# DEFAULT EGGS
# ----------------------------------------------------------------------------------------------
INSTALL_HELPERS = r'''
# pydactyl-install-v2
import os, sys, json, socket, time, urllib.request
socket.setdefaulttimeout(30)
UA = "PyDactyl-Panel/2.0 (self-hosted game server panel)"
def get(u, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(u, headers={"User-Agent": UA})
            return json.load(urllib.request.urlopen(req, timeout=30))
        except Exception as e:
            print("Request failed (%s): %s" % (u, e)); sys.stdout.flush(); time.sleep(2)
    raise SystemExit("ERROR: could not reach " + u)
def download(url, dest):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=30) as r, open(dest, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0); done = 0; last = 0
        while True:
            b = r.read(65536)
            if not b: break
            f.write(b); done += len(b)
            if time.time() - last > 2:
                last = time.time()
                print("  downloaded %d%%" % (done * 100 // total) if total else "  downloaded %d KB" % (done // 1024)); sys.stdout.flush()
    print("Download finished (%d KB)" % (os.path.getsize(dest) // 1024))
'''

PAPER_INSTALL = INSTALL_HELPERS + r'''
base = "https://fill.papermc.io/v3/projects/paper"
want = os.environ.get("MINECRAFT_VERSION", "latest")
if want == "latest":
    vs = get(base)["versions"]
    cands = [v for grp in vs.values() for v in grp] if isinstance(vs, dict) else list(vs)
    cands = cands[:15]
else:
    cands = [want]
url = None
for ver in cands:
    builds = get(base + "/versions/" + ver + "/builds")
    ok = [b for b in builds if b.get("channel") == "STABLE"]
    if not ok and want != "latest":
        ok = builds
    if ok:
        url = ok[0]["downloads"]["server:default"]["url"]
        print("Selected Paper %s build %s" % (ver, ok[0].get("id")))
        break
if not url:
    raise SystemExit("ERROR: no downloadable Paper build found")
download(url, "server.jar")
open("eula.txt", "w").write("eula=true\n")
print("Install complete.")
'''

VANILLA_INSTALL = INSTALL_HELPERS + r'''
m = get("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json")
want = os.environ.get("MINECRAFT_VERSION", "latest")
if want == "latest":
    want = m["latest"]["release"]
vurl = [e["url"] for e in m["versions"] if e["id"] == want]
if not vurl:
    raise SystemExit("ERROR: unknown Minecraft version " + want)
dl = get(vurl[0])["downloads"]["server"]["url"]
print("Selected Minecraft", want)
download(dl, "server.jar")
open("eula.txt", "w").write("eula=true\n")
print("Install complete.")
'''

STATIC_INSTALL = r'''
import os
d = os.environ.get("WEB_DIR", "public")
os.makedirs(d, exist_ok=True)
p = os.path.join(d, "index.html")
if not os.path.exists(p):
    open(p, "w").write("<h1>Hello from PyDactyl!</h1>")
print("Install complete.")
'''

PIP_INSTALL = r'''
import os, subprocess, sys
if os.path.exists("requirements.txt"):
    print("Installing requirements.txt ...")
    subprocess.call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
else:
    open("main.py", "a").close() if not os.path.exists("main.py") else None
print("Install complete.")
'''

NPM_INSTALL = r'''
import os, subprocess
if os.path.exists("package.json"):
    print("Running npm install ...")
    subprocess.call("npm install", shell=True)
elif not os.path.exists("index.js"):
    open("index.js", "w").write("console.log('Hello from your Node.js server!');\n")
print("Install complete.")
'''

DEFAULT_EGGS = [
    ("Minecraft", "Minecraft Java servers", [
        dict(name="Paper", description="High performance Spigot fork.", image="eclipse-temurin:21-jre",
             startup="java -Xms128M -Xmx{{SERVER_MEMORY}}M -jar {{SERVER_JARFILE}} --nogui --port {{SERVER_PORT}}",
             stop="stop", done=r'\)! For help, type', install=PAPER_INSTALL,
             vars=[("Server Jar File", "The jar file to run.", "SERVER_JARFILE", "server.jar", 1),
                   ("Minecraft Version", "Version to install (or latest).", "MINECRAFT_VERSION", "latest", 1)]),
        dict(name="Vanilla Minecraft", description="Official Mojang server.", image="eclipse-temurin:21-jre",
             startup="java -Xms128M -Xmx{{SERVER_MEMORY}}M -jar {{SERVER_JARFILE}} --nogui --port {{SERVER_PORT}}",
             stop="stop", done=r'\)! For help, type', install=VANILLA_INSTALL,
             vars=[("Server Jar File", "The jar file to run.", "SERVER_JARFILE", "server.jar", 1),
                   ("Minecraft Version", "Version to install (or latest).", "MINECRAFT_VERSION", "latest", 1)]),
    ]),
    ("Generic", "General purpose application eggs", [
        dict(name="Node.js", description="Run any Node.js app.", image="node:20", startup="node {{MAIN_FILE}}",
             stop="^C", done="", install=NPM_INSTALL,
             vars=[("Main File", "Entry file.", "MAIN_FILE", "index.js", 1)]),
        dict(name="Python", description="Run any Python script.", image="python:3.12",
             startup="{{PYTHON}} -u {{PY_FILE}}", stop="^C", done="", install=PIP_INSTALL,
             vars=[("Python File", "Script to run.", "PY_FILE", "main.py", 1)]),
        dict(name="Custom Command", description="Run any shell command.", image="ubuntu:22.04",
             startup="{{STARTUP_CMD}}", stop="^C", done="", install="print('Nothing to install.')",
             vars=[("Command", "Shell command.", "STARTUP_CMD", "echo Hello && sleep 3600", 1)]),
    ]),
    ("Bots", "Chat & Discord bots", [
        dict(name="Discord Bot (Python)", description="discord.py style bots.", image="python:3.12",
             startup="{{PYTHON}} -u {{PY_FILE}}", stop="^C", done="", install=PIP_INSTALL,
             vars=[("Python File", "Bot entry file.", "PY_FILE", "bot.py", 1)]),
        dict(name="Discord Bot (Node.js)", description="discord.js style bots.", image="node:20",
             startup="node {{MAIN_FILE}}", stop="^C", done="", install=NPM_INSTALL,
             vars=[("Main File", "Bot entry file.", "MAIN_FILE", "index.js", 1)]),
    ]),
    ("Web", "Websites", [
        dict(name="Static Website", description="Serve a folder with Python's http.server.", image="python:3.12",
             startup="{{PYTHON}} -m http.server {{SERVER_PORT}} --bind {{SERVER_IP}} --directory {{WEB_DIR}}",
             stop="^C", done="", install=STATIC_INSTALL,
             vars=[("Web Directory", "Folder to serve.", "WEB_DIR", "public", 1)]),
    ]),
]


MIGRATIONS = {
    "users": [("totp_secret", "TEXT"), ("totp_enabled", "INTEGER DEFAULT 0")],
    "servers": [("auto_restart", "INTEGER DEFAULT 0"), ("autostart", "INTEGER DEFAULT 0"),
                ("webhook_url", "TEXT"), ("alloc_limit", "INTEGER DEFAULT 3")],
}


def migrate():
    for t, cols in MIGRATIONS.items():
        have = {r["name"] for r in q("pragma table_info(%s)" % t)}
        for n, d in cols:
            if n not in have:
                x("alter table %s add column %s %s" % (t, n, d))


def init_db():
    c = conn()
    c.executescript(SCHEMA)
    c.commit()
    c.close()
    migrate()
    if not q("select 1 from locations limit 1"):
        lid = x("insert into locations(short,long) values('local','This machine')")
        mem = int(psutil.virtual_memory().total / 1048576) if psutil else 8192
        try:
            disk = int(shutil.disk_usage(DATA_DIR).free / 1048576)
        except Exception:
            disk = 50000
        nid = x("insert into nodes(name,location_id,fqdn,memory,disk,created) values(?,?,?,?,?,?)",
                ("Local Node", lid, "localhost", mem, disk, now()))
    for nest, desc, eggs in DEFAULT_EGGS:
        n = q("select id from nests where name=?", (nest,), one=True)
        nid = n["id"] if n else x("insert into nests(name,description) values(?,?)", (nest, desc))
        for e in eggs:
            ex = q("select * from eggs where name=?", (e["name"],), one=True)
            if ex:
                if e["name"] in ("Paper", "Vanilla Minecraft") and "pydactyl-install-v2" not in (ex["install_script"] or ""):
                    x("update eggs set install_script=? where id=?", (e["install"], ex["id"]))
                continue
            eid = x("insert into eggs(nest_id,name,description,docker_image,startup,stop_command,done_regex,install_script)"
                    " values(?,?,?,?,?,?,?,?)",
                    (nid, e["name"], e["description"], e["image"], e["startup"], e["stop"], e["done"], e["install"]))
            for vn, d, env, dv, ue in e["vars"]:
                x("insert into egg_variables(egg_id,name,description,env_variable,default_value,user_editable)"
                  " values(?,?,?,?,?,?)", (eid, vn, d, env, dv, ue))


# ----------------------------------------------------------------------------------------------
# PROCESS MANAGER
# ----------------------------------------------------------------------------------------------
PROCS = {}
PROCS_LOCK = threading.Lock()
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class Proc:
    def __init__(self, sid):
        self.sid = sid
        self.p = None
        self.buf = collections.deque(maxlen=3000)
        self.n = 0
        self.lock = threading.Lock()
        self.state = "offline"
        self.started = None
        self.cache = {}
        self.cname = None
        self.net_prev = None
        self.cpu_prev = None
        self.dst = (0, 0)
        self.dst_t = 0
        self.stop_req = False
        self.crashes = []

    def log(self, line):
        with self.lock:
            self.n += 1
            self.buf.append((self.n, line))

    def since(self, n):
        with self.lock:
            return [l for i, l in self.buf if i > n], self.n


def proc_of(sid):
    with PROCS_LOCK:
        if sid not in PROCS:
            PROCS[sid] = Proc(sid)
        return PROCS[sid]


def server_dir(srv):
    d = os.path.join(SERVERS_DIR, srv["uuid"])
    os.makedirs(d, exist_ok=True)
    return d


def full_server(sid):
    return q("""select s.*, a.ip as ip, a.port as port, n.fqdn as fqdn, n.name as node_name, e.name as egg_name,
                e.stop_command as stop_command, e.done_regex as done_regex, e.install_script as install_script
                from servers s join allocations a on a.id=s.allocation_id join nodes n on n.id=s.node_id
                join eggs e on e.id=s.egg_id where s.id=?""", (sid,), one=True)


def build_env(srv):
    env = {}
    for r in q("""select v.env_variable as k, coalesce(sv.value, v.default_value) as val from egg_variables v
                  left join server_variables sv on sv.variable_id=v.id and sv.server_id=? where v.egg_id=?""",
               (srv["id"], srv["egg_id"])):
        env[r["k"]] = r["val"] or ""
    env["SERVER_MEMORY"] = str(srv["memory"] or 1024)
    env["SERVER_IP"] = srv["ip"]
    env["SERVER_PORT"] = str(srv["port"])
    env["PYTHON"] = shlex.quote(sys.executable) if os.name != "nt" else '"%s"' % sys.executable
    return env


def render_startup(srv):
    cmd = srv["startup"]
    for k, v in build_env(srv).items():
        cmd = cmd.replace("{{%s}}" % k, str(v))
    return cmd


def reader(pr, srv_row):
    p = pr.p
    rx = None
    if srv_row["done_regex"]:
        try:
            rx = re.compile(srv_row["done_regex"])
        except re.error:
            rx = None
    if not rx:
        pr.state = "running"
    try:
        for raw in iter(p.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            pr.log(line)
            if rx and pr.state == "starting" and rx.search(line):
                pr.state = "running"
    except Exception:
        pass
    code = p.wait()
    intentional = pr.stop_req
    pr.log("[%s Daemon]: Server marked as offline (exit code %s)" % (PANEL_NAME, code))
    pr.state = "offline"
    pr.started = None
    pr.p = None
    pr.cache = {}
    pr.cpu_prev = None
    try:
        fresh = full_server(pr.sid)
    except Exception:
        fresh = None
    if not fresh:
        return
    if intentional:
        notify(fresh, "\U0001F534 Server stopped.", 0xe5484d)
        return
    notify(fresh, "\U0001F4A5 Server crashed or exited unexpectedly (exit code %s)." % code, 0xf1a834)
    if fresh["auto_restart"] and not fresh["suspended"]:
        t = time.time()
        pr.crashes = [c for c in pr.crashes if t - c < 120] + [t]
        if len(pr.crashes) > 3:
            pr.log("[%s Daemon]: Crash loop detected - auto-restart paused." % PANEL_NAME)
        else:
            pr.log("[%s Daemon]: Crash detected - restarting in 3 seconds..." % PANEL_NAME)
            time.sleep(3)
            start_server(pr.sid)


def start_server(sid):
    srv = full_server(sid)
    pr = proc_of(sid)
    if pr.state in ("starting", "running", "stopping", "installing"):
        return False, "Server is %s." % pr.state
    if srv["suspended"]:
        return False, "Server is suspended."
    if not srv["installed"]:
        return False, "Installation did not complete. Open the console and press Retry install (or Settings > Reinstall)."
    pr.stop_req = False
    cmd = render_startup(srv)
    cwd = server_dir(srv)
    env = dict(os.environ)
    env.update(build_env(srv))
    pr.log("[%s Daemon]: Starting server: %s" % (PANEL_NAME, cmd))
    try:
        if USE_DOCKER:
            pr.cname = "pyd_" + srv["uuid"][:12]
            args = ["docker", "run", "--rm", "-i", "--name", pr.cname, "-v", "%s:/home/container" % cwd,
                    "-w", "/home/container"]
            for al in q("select port from allocations where server_id=?", (srv["id"],)):
                args += ["-p", "%s:%s/tcp" % (al["port"], al["port"]), "-p", "%s:%s/udp" % (al["port"], al["port"])]
            if srv["memory"]:
                args += ["-m", "%dm" % srv["memory"]]
            if srv["cpu"]:
                args += ["--cpus", str(srv["cpu"] / 100.0)]
            for k, v in build_env(srv).items():
                args += ["-e", "%s=%s" % (k, v)]
            args += [srv["image"], "sh", "-c", cmd]
            p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        else:
            kw = {}
            if os.name == "posix":
                kw["start_new_session"] = True
            p = subprocess.Popen(cmd, shell=True, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, bufsize=0, **kw)
    except Exception as e:
        pr.log("[%s Daemon]: Failed to start: %s" % (PANEL_NAME, e))
        return False, str(e)
    pr.p = p
    pr.state = "starting"
    pr.started = time.time()
    threading.Thread(target=reader, args=(pr, srv), daemon=True).start()
    notify(srv, "\U0001F7E2 Server is starting.", 0x2ecc71)
    return True, "ok"


def kill_tree(pr):
    p = pr.p
    if not p:
        return
    if USE_DOCKER and pr.cname:
        subprocess.call(["docker", "kill", pr.cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    try:
        if psutil:
            parent = psutil.Process(p.pid)
            for c in parent.children(recursive=True):
                try:
                    c.kill()
                except Exception:
                    pass
            parent.kill()
        elif os.name == "posix":
            os.killpg(os.getpgid(p.pid), signal.SIGKILL)
        else:
            subprocess.call(["taskkill", "/F", "/T", "/PID", str(p.pid)])
    except Exception:
        try:
            p.kill()
        except Exception:
            pass


def stop_server(sid, kill=False):
    pr = proc_of(sid)
    if not pr.p or pr.p.poll() is not None:
        return False, "Server is not running."
    pr.stop_req = True
    if kill:
        pr.log("[%s Daemon]: Killing server process." % PANEL_NAME)
        kill_tree(pr)
        return True, "ok"
    srv = full_server(sid)
    cmd = srv["stop_command"] or "^C"
    pr.state = "stopping"
    try:
        if cmd.startswith("^"):
            sig = {"^C": signal.SIGINT, "^D": signal.SIGTERM}.get(cmd.upper(), signal.SIGINT)
            if os.name == "posix" and not USE_DOCKER:
                os.killpg(os.getpgid(pr.p.pid), sig)
            elif USE_DOCKER:
                subprocess.call(["docker", "stop", pr.cname])
            else:
                kill_tree(pr)
        else:
            pr.p.stdin.write((cmd + "\n").encode())
            pr.p.stdin.flush()
    except Exception:
        kill_tree(pr)

    def watchdog(p=pr.p):
        for _ in range(60):
            if p.poll() is not None:
                return
            time.sleep(0.5)
        pr.log("[%s Daemon]: Server did not stop in time, killing." % PANEL_NAME)
        kill_tree(pr)

    threading.Thread(target=watchdog, daemon=True).start()
    return True, "ok"


def restart_server(sid):
    def work():
        pr = proc_of(sid)
        if pr.p and pr.p.poll() is None:
            stop_server(sid)
            for _ in range(80):
                if not pr.p:
                    break
                time.sleep(0.5)
        start_server(sid)
    threading.Thread(target=work, daemon=True).start()


def send_command(sid, text):
    pr = proc_of(sid)
    if not pr.p or pr.p.poll() is not None:
        return False
    try:
        pr.p.stdin.write((text + "\n").encode())
        pr.p.stdin.flush()
        return True
    except Exception:
        return False


def install_server(sid):
    srv = full_server(sid)
    pr = proc_of(sid)
    if pr.state == "installing":
        return
    pr.state = "installing"
    pr.log("[%s Daemon]: Beginning installation process..." % PANEL_NAME)
    cwd = server_dir(srv)
    env = dict(os.environ)
    env.update(build_env(srv))
    fd, path = tempfile.mkstemp(suffix=".py")
    ok = False
    try:
        with os.fdopen(fd, "w") as f:
            f.write(srv["install_script"] or "print('No install script.')")
        p = subprocess.Popen([sys.executable, "-u", path], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def too_slow():
            pr.log("[%s Daemon]: Install timed out after %ds - killing it." % (PANEL_NAME, INSTALL_TIMEOUT))
            try:
                p.kill()
            except Exception:
                pass

        timer = threading.Timer(INSTALL_TIMEOUT, too_slow)
        timer.daemon = True
        timer.start()
        for raw in iter(p.stdout.readline, b""):
            pr.log(raw.decode("utf-8", "replace").rstrip())
        code = p.wait()
        timer.cancel()
        ok = code == 0
        pr.log("[%s Daemon]: Installation %s." % (PANEL_NAME, "completed" if ok else "FAILED (code %s)" % code))
        x("update servers set installed=? where id=?", (1 if ok else 0, sid))
    except Exception as e:
        pr.log("[%s Daemon]: Install error: %s" % (PANEL_NAME, e))
    finally:
        try:
            os.remove(path)
        except Exception:
            pass
        pr.state = "offline"
    notify(srv, "\u2705 Installation completed." if ok else "\u274C Installation failed.", 0x2ecc71 if ok else 0xe5484d)


DISK_CACHE = {}


def dir_size(path):
    total = 0
    for root, dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def disk_usage(srv):
    c = DISK_CACHE.get(srv["id"])
    if c and time.time() - c[0] < 15:
        return c[1]
    v = dir_size(server_dir(srv))
    DISK_CACHE[srv["id"]] = (time.time(), v)
    return v


CLK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") and "SC_CLK_TCK" in os.sysconf_names else 100
PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") and "SC_PAGE_SIZE" in os.sysconf_names else 4096


def stats_psutil(pr):
    cpu = mem = 0
    try:
        root = psutil.Process(pr.p.pid)
        for pp in [root] + root.children(recursive=True):
            if pp.pid not in pr.cache:
                pr.cache[pp.pid] = pp
                pp.cpu_percent(None)
        for pid in list(pr.cache):
            pp = pr.cache[pid]
            try:
                cpu += pp.cpu_percent(None)
                mem += pp.memory_info().rss
            except Exception:
                pr.cache.pop(pid, None)
    except Exception:
        pass
    return cpu, mem


def stats_procfs(pr):
    """Linux/Android fallback when psutil is unavailable: walk /proc for the process tree."""
    try:
        kids = collections.defaultdict(list)
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    st = open("/proc/%s/stat" % d).read()
                    kids[int(st[st.rindex(")") + 2:].split()[1])].append(int(d))
                except Exception:
                    pass
        pids = [pr.p.pid]
        i = 0
        while i < len(pids):
            pids.extend(kids.get(pids[i], []))
            i += 1
        rss = ticks = 0
        for pid in pids:
            try:
                st = open("/proc/%d/stat" % pid).read()
                f = st[st.rindex(")") + 2:].split()
                ticks += int(f[11]) + int(f[12])
                rss += int(f[21]) * PAGE
            except Exception:
                pass
        t = time.time()
        cpu = 0.0
        if pr.cpu_prev and t > pr.cpu_prev[0]:
            cpu = max(0.0, (ticks - pr.cpu_prev[1]) / float(CLK) / (t - pr.cpu_prev[0]) * 100)
        pr.cpu_prev = (t, ticks)
        return cpu, rss
    except Exception:
        return 0, 0


def docker_stats(pr):
    if time.time() - pr.dst_t > 3:
        pr.dst_t = time.time()

        def work():
            try:
                out = subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}",
                                               pr.cname], timeout=20, stderr=subprocess.DEVNULL).decode().strip()
                c, m = out.split("|")
                mm = re.match(r"([\d.]+)\s*([KMGT]?)i?B", m.split("/")[0].strip())
                mult = {"": 1, "K": 1024, "M": 1048576, "G": 1073741824, "T": 1099511627776}[mm.group(2)]
                pr.dst = (float(c.strip("%")), int(float(mm.group(1)) * mult))
            except Exception:
                pass

        threading.Thread(target=work, daemon=True).start()
    return pr.dst


def resources(srv):
    pr = proc_of(srv["id"])
    cpu = mem = 0
    src = "none"
    if pr.p and pr.p.poll() is None:
        if USE_DOCKER and pr.cname:
            cpu, mem = docker_stats(pr)
            src = "docker"
        else:
            if psutil:
                cpu, mem = stats_psutil(pr)
                src = "psutil"
            if (not psutil or mem == 0) and os.path.isdir("/proc/self"):
                c2, m2 = stats_procfs(pr)
                if m2 or not psutil:
                    cpu, mem, src = (cpu or c2), (m2 or mem), "procfs"
    return dict(state=pr.state, cpu=round(cpu, 1), mem=mem, mem_limit=(srv["memory"] or 0) * 1048576,
                disk=disk_usage(srv), disk_limit=(srv["disk"] or 0) * 1048576,
                uptime=int(time.time() - pr.started) if pr.started else 0,
                installed=bool(srv["installed"]), src=src)


def monitor_loop():
    """Optional memory enforcement (Admin > Settings)."""
    while True:
        time.sleep(5)
        try:
            if get_setting("enforce_memory", "0") != "1":
                continue
            grace = int(get_setting("mem_grace", "30"))
            for sid, pr in list(PROCS.items()):
                if pr.p and pr.p.poll() is None and pr.state in ("running", "starting"):
                    srv = full_server(sid)
                    if not srv or not srv["memory"]:
                        continue
                    if resources(srv)["mem"] > srv["memory"] * 1048576 * (1 + grace / 100.0):
                        pr.log("[%s Daemon]: Server exceeded its memory limit - killing." % PANEL_NAME)
                        stop_server(sid, kill=True)
                        notify(srv, "\u26A0 Killed: exceeded memory limit.", 0xe5484d)
        except Exception as e:
            print("monitor error:", e)


# ----------------------------------------------------------------------------------------------
# BACKUPS
# ----------------------------------------------------------------------------------------------
def create_backup(srv, name=None):
    cnt = q("select count(*) c from backups where server_id=?", (srv["id"],), one=True)["c"]
    if srv["backup_limit"] is not None and cnt >= srv["backup_limit"]:
        return False, "Backup limit reached (%d)." % srv["backup_limit"]
    bid = str(uuid.uuid4())
    path = os.path.join(BACKUPS_DIR, bid + ".zip")
    root = server_dir(srv)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for dp, dn, fn in os.walk(root):
            for f in fn:
                fp = os.path.join(dp, f)
                try:
                    z.write(fp, os.path.relpath(fp, root))
                except Exception:
                    pass
    name = name or "Backup at " + now()
    x("insert into backups(server_id,uuid,name,size,created) values(?,?,?,?,?)",
      (srv["id"], bid, name, os.path.getsize(path), now()))
    return True, bid


def restore_backup(srv, b):
    root = server_dir(srv)
    for e in os.listdir(root):
        p = os.path.join(root, e)
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    with zipfile.ZipFile(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip")) as z:
        z.extractall(root)


# ----------------------------------------------------------------------------------------------
# SCHEDULER
# ----------------------------------------------------------------------------------------------
def cron_field(f, v, lo, hi):
    for part in f.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/")
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            a, b = map(int, part.split("-"))
        else:
            a = int(part)
            b = hi if step > 1 else a
        if a <= v <= b and (v - a) % step == 0:
            return True
    return False


def cron_match(expr, dt):
    try:
        m, h, dom, mon, dow = expr.split()
        return all([cron_field(m, dt.minute, 0, 59), cron_field(h, dt.hour, 0, 23), cron_field(dom, dt.day, 1, 31),
                    cron_field(mon, dt.month, 1, 12), cron_field(dow, (dt.weekday() + 1) % 7, 0, 6)])
    except Exception:
        return False


def run_schedule(s):
    srv = full_server(s["server_id"])
    if not srv:
        return
    a, payload = s["action"], s["payload"] or ""
    if a == "command":
        send_command(srv["id"], payload)
    elif a == "power":
        if payload == "start":
            start_server(srv["id"])
        elif payload == "stop":
            stop_server(srv["id"])
        elif payload == "restart":
            restart_server(srv["id"])
        elif payload == "kill":
            stop_server(srv["id"], kill=True)
    elif a == "backup":
        create_backup(srv, payload or None)
    x("insert into activity(user_id,server_id,event,ip,created) values(?,?,?,?,?)",
      (None, srv["id"], "schedule:%s (%s)" % (s["name"], a), "system", now()))


def scheduler_loop():
    while True:
        try:
            dt = datetime.datetime.now()
            stamp = dt.strftime("%Y%m%d%H%M")
            for s in q("select * from schedules where enabled=1"):
                if s["last_run"] != stamp and cron_match(s["cron"], dt):
                    x("update schedules set last_run=? where id=?", (stamp, s["id"]))
                    threading.Thread(target=run_schedule, args=(s,), daemon=True).start()
        except Exception as e:
            print("scheduler error:", e)
        time.sleep(15)


# ----------------------------------------------------------------------------------------------
# AUTH / HELPERS
# ----------------------------------------------------------------------------------------------
def notify(srv, text, color=0x2f89fc):
    try:
        url = srv["webhook_url"]
    except Exception:
        url = None
    if not url or not url.startswith("https://"):
        return

    def w():
        try:
            data = json.dumps({"embeds": [{"title": srv["name"], "description": text, "color": color,
                                           "timestamp": datetime.datetime.utcnow().isoformat()}]}).encode()
            urllib.request.urlopen(urllib.request.Request(
                url, data=data, headers={"Content-Type": "application/json", "User-Agent": "PyDactyl"}), timeout=10)
        except Exception:
            pass
    threading.Thread(target=w, daemon=True).start()


def totp(secret, t=None, step=30):
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    c = int((t or time.time()) // step)
    h = hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)


def totp_ok(secret, code):
    code = (code or "").strip().replace(" ", "")
    return any(secrets.compare_digest(totp(secret, time.time() + d * 30), code) for d in (-1, 0, 1))


LOGIN_FAILS = collections.defaultdict(list)


def rate_limited():
    t = time.time()
    LOGIN_FAILS[request.remote_addr] = [v for v in LOGIN_FAILS[request.remote_addr] if t - v < 300]
    return len(LOGIN_FAILS[request.remote_addr]) >= 8


def note_fail():
    LOGIN_FAILS[request.remote_addr].append(time.time())


def check_url(url):
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only http(s) URLs are allowed.")
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))
    except socket.gaierror:
        raise ValueError("Cannot resolve host.")
    for i in infos:
        ip = ipaddress.ip_address(i[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("Refusing to fetch from a private/internal address.")


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


SAFE_OPENER = urllib.request.build_opener(SafeRedirect())


def check_quota(srv, extra=0):
    lim = (srv["disk"] or 0) * 1048576
    if lim and dir_size(server_dir(srv)) + extra > lim:
        abort(413, "Disk limit reached for this server.")


def system_stats():
    d = dict(cpu=0, mem_used=0, mem_total=0, disk_used=0, disk_total=0)
    try:
        if psutil:
            d["cpu"] = psutil.cpu_percent(interval=0.2)
            vm = psutil.virtual_memory()
            d["mem_used"], d["mem_total"] = vm.used, vm.total
        else:
            if hasattr(os, "getloadavg"):
                d["cpu"] = min(100.0, os.getloadavg()[0] * 100 / (os.cpu_count() or 1))
            if os.path.exists("/proc/meminfo"):
                mi = dict(l.split(":") for l in open("/proc/meminfo").read().splitlines() if ":" in l)
                tot = int(mi["MemTotal"].split()[0]) * 1024
                av = int(mi.get("MemAvailable", mi["MemFree"]).split()[0]) * 1024
                d["mem_total"], d["mem_used"] = tot, tot - av
    except Exception:
        pass
    try:
        du = shutil.disk_usage(DATA_DIR)
        d["disk_used"], d["disk_total"] = du.used, du.total
    except Exception:
        pass
    return d


def finish_login(u):
    nxt = request.args.get("next") or "/"
    session.clear()
    session["uid"] = u["id"]
    session["csrf"] = secrets.token_hex(16)
    x("insert into activity(user_id,server_id,event,ip,created) values(?,?,?,?,?)",
      (u["id"], None, "auth:login", request.remote_addr, now()))
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")


def sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


def current_user():
    if hasattr(g, "_u"):
        return g._u
    u = None
    uid = session.get("uid")
    if uid:
        u = q("select * from users where id=?", (uid,), one=True)
    else:
        h = request.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            k = q("select * from api_keys where token_hash=?", (sha(h[7:].strip()),), one=True)
            if k:
                u = q("select * from users where id=?", (k["user_id"],), one=True)
                x("update api_keys set last_used=? where id=?", (now(), k["id"]))
    g._u = u
    return u


def login_required(f):
    @functools.wraps(f)
    def w(*a, **kw):
        if not current_user():
            if request.path.startswith("/api/"):
                return jsonify(error="Unauthenticated"), 401
            return redirect("/auth/login")
        return f(*a, **kw)
    return w


def admin_required(f):
    @functools.wraps(f)
    @login_required
    def w(*a, **kw):
        if not current_user()["root_admin"]:
            abort(403)
        return f(*a, **kw)
    return w


def log_activity(event, server_id=None):
    u = current_user()
    x("insert into activity(user_id,server_id,event,ip,created) values(?,?,?,?,?)",
      (u["id"] if u else None, server_id, event, request.remote_addr, now()))


def get_srv(ident, perm=None):
    u = current_user()
    s = q("select id from servers where short=? or uuid=?", (ident, ident), one=True)
    if not s:
        abort(404)
    srv = full_server(s["id"])
    if u["root_admin"] or srv["owner_id"] == u["id"]:
        perms = list(ALL_PERMS) + ["owner"]
    else:
        su = q("select * from subusers where server_id=? and user_id=?", (srv["id"], u["id"]), one=True)
        if not su:
            abort(404)
        perms = json.loads(su["permissions"] or "[]")
    if perm and perm not in perms:
        abort(403)
    return srv, perms


def human(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return "%.1f %s" % (n, u) if u != "B" else "%d B" % n
        n /= 1024
    return "%.1f PB" % n


app.jinja_env.filters["human"] = human


@app.before_request
def csrf_protect():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return
        t = request.form.get("_csrf") or request.headers.get("X-CSRF-Token")
        if not t or not secrets.compare_digest(t, session["csrf"]):
            abort(400, "CSRF token mismatch. Reload the page.")


@app.context_processor
def inject():
    return dict(user=current_user(), panel_name=get_setting("name", PANEL_NAME), version=VERSION,
                csrf_input=Markup('<input type="hidden" name="_csrf" value="%s">' % session.get("csrf", "")),
                csrf_token=session.get("csrf", ""), ALL_PERMS=ALL_PERMS, now_year=datetime.datetime.now().year,
                accent=get_setting("accent", "#2f89fc"), impersonating=bool(session.get("impersonator")))


@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(400)
@app.errorhandler(413)
@app.errorhandler(429)
def err(e):
    if request.path.startswith("/api/"):
        return jsonify(error=getattr(e, "description", str(e))), getattr(e, "code", 500)
    return render_template("error.html", code=e.code, msg=e.description), e.code


# ----------------------------------------------------------------------------------------------
# AUTH ROUTES
# ----------------------------------------------------------------------------------------------
@app.route("/auth/setup", methods=["GET", "POST"])
def setup():
    if q("select 1 from users limit 1"):
        return redirect("/auth/login")
    if request.method == "POST":
        f = request.form
        if len(f["password"]) < 8:
            flash("Password must be at least 8 characters.", "danger")
        else:
            uid = x("insert into users(uuid,username,email,first_name,last_name,password,root_admin,created)"
                    " values(?,?,?,?,?,?,1,?)", (str(uuid.uuid4()), f["username"].strip(), f["email"].strip().lower(),
                                                 f.get("first_name", "Admin"), f.get("last_name", "User"),
                                                 generate_password_hash(f["password"]), now()))
            session["uid"] = uid
            return redirect("/")
    return render_template("login.html", mode="setup")


@app.route("/auth/login", methods=["GET", "POST"])
def login():
    if not q("select 1 from users limit 1"):
        return redirect("/auth/setup")
    if request.method == "POST":
        if rate_limited():
            abort(429, "Too many failed attempts. Try again in a few minutes.")
        ident = request.form["username"].strip().lower()
        u = q("select * from users where lower(username)=? or lower(email)=?", (ident, ident), one=True)
        if u and check_password_hash(u["password"], request.form["password"]):
            if u["totp_enabled"]:
                session.clear()
                session["pending_2fa"] = u["id"]
                return redirect("/auth/2fa")
            return finish_login(u)
        note_fail()
        flash("These credentials do not match our records.", "danger")
    return render_template("login.html", mode="login")


@app.route("/auth/2fa", methods=["GET", "POST"])
def two_factor():
    uid = session.get("pending_2fa")
    if not uid:
        return redirect("/auth/login")
    u = q("select * from users where id=?", (uid,), one=True)
    if request.method == "POST":
        if rate_limited():
            abort(429, "Too many failed attempts. Try again in a few minutes.")
        if u and totp_ok(u["totp_secret"], request.form.get("code")):
            return finish_login(u)
        note_fail()
        flash("Invalid authentication code.", "danger")
    return render_template("login.html", mode="2fa")


@app.route("/auth/logout")
def logout():
    session.clear()
    return redirect("/auth/login")


# ----------------------------------------------------------------------------------------------
# CLIENT: DASHBOARD / ACCOUNT
# ----------------------------------------------------------------------------------------------
def visible_servers(u, show_all=False):
    if u["root_admin"] and show_all:
        rows = q("select id from servers order by name")
    else:
        rows = q("""select id from servers where owner_id=? or id in (select server_id from subusers where user_id=?)
                    order by name""", (u["id"], u["id"]))
    return [full_server(r["id"]) for r in rows]


@app.route("/")
@login_required
def dashboard():
    u = current_user()
    show_all = request.args.get("all") == "1"
    return render_template("dash.html", servers=visible_servers(u, show_all), show_all=show_all)


@app.route("/api/servers/resources")
@login_required
def api_all_resources():
    u = current_user()
    out = {}
    for s in visible_servers(u, request.args.get("all") == "1"):
        out[s["short"]] = resources(s)
    return jsonify(out)


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    u = current_user()
    if request.method == "POST":
        a = request.form.get("action")
        if a == "email":
            if check_password_hash(u["password"], request.form["password"]):
                x("update users set email=? where id=?", (request.form["email"].strip().lower(), u["id"]))
                flash("Email updated.", "success")
            else:
                flash("Wrong password.", "danger")
        elif a == "password":
            if not check_password_hash(u["password"], request.form["current"]):
                flash("Current password is wrong.", "danger")
            elif request.form["new"] != request.form["confirm"] or len(request.form["new"]) < 8:
                flash("Passwords must match and be at least 8 characters.", "danger")
            else:
                x("update users set password=? where id=?", (generate_password_hash(request.form["new"]), u["id"]))
                flash("Password updated.", "success")
        elif a == "key":
            tok = "ptlc_" + secrets.token_urlsafe(32)
            x("insert into api_keys(user_id,identifier,token_hash,memo,created) values(?,?,?,?,?)",
              (u["id"], tok[:16], sha(tok), request.form.get("memo", ""), now()))
            flash("API key created. Copy it now, it will not be shown again: " + tok, "success")
        elif a == "2fa_begin":
            session["totp_new"] = base64.b32encode(os.urandom(10)).decode().rstrip("=")
        elif a == "2fa_confirm":
            sec = session.get("totp_new")
            if sec and totp_ok(sec, request.form.get("code")):
                x("update users set totp_secret=?, totp_enabled=1 where id=?", (sec, u["id"]))
                session.pop("totp_new", None)
                flash("Two-factor authentication enabled.", "success")
            else:
                flash("That code is not valid. Try again.", "danger")
        elif a == "2fa_disable":
            if check_password_hash(u["password"], request.form.get("password", "")):
                x("update users set totp_secret=null, totp_enabled=0 where id=?", (u["id"],))
                flash("Two-factor authentication disabled.", "success")
            else:
                flash("Wrong password.", "danger")
        elif a == "delkey":
            x("delete from api_keys where id=? and user_id=?", (request.form["id"], u["id"]))
        return redirect("/account")
    keys = q("select * from api_keys where user_id=?", (u["id"],))
    acts = q("select * from activity where user_id=? order by id desc limit 15", (u["id"],))
    tn = session.get("totp_new")
    uri = ("otpauth://totp/%s:%s?secret=%s&issuer=%s" % (urllib.parse.quote(get_setting("name", PANEL_NAME)),
           urllib.parse.quote(u["username"]), tn, urllib.parse.quote(get_setting("name", PANEL_NAME)))) if tn else ""
    return render_template("account.html", keys=keys, acts=acts, totp_new=tn, totp_uri=uri)


# ----------------------------------------------------------------------------------------------
# CLIENT: SERVER PAGES
# ----------------------------------------------------------------------------------------------
def spage(tpl, ident, perm=None, tab="", **kw):
    srv, perms = get_srv(ident, perm)
    return render_template(tpl, srv=srv, perms=perms, tab=tab, **kw)


@app.route("/server/<ident>")
@login_required
def server_console(ident):
    return spage("console.html", ident, None, "console")


@app.route("/server/<ident>/files")
@login_required
def server_files(ident):
    return spage("files.html", ident, "files", "files")


@app.route("/server/<ident>/schedules", methods=["GET", "POST"])
@login_required
def server_schedules(ident):
    srv, perms = get_srv(ident, "schedules")
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "add":
            if len(f["cron"].split()) != 5:
                flash("Cron needs 5 fields: minute hour day-of-month month day-of-week", "danger")
            else:
                x("insert into schedules(server_id,name,cron,action,payload) values(?,?,?,?,?)",
                  (srv["id"], f["name"], f["cron"].strip(), f["act"], f.get("payload", "")))
                log_activity("schedule:create", srv["id"])
        elif a == "del":
            x("delete from schedules where id=? and server_id=?", (f["id"], srv["id"]))
        elif a == "toggle":
            x("update schedules set enabled=1-enabled where id=? and server_id=?", (f["id"], srv["id"]))
        elif a == "run":
            s = q("select * from schedules where id=? and server_id=?", (f["id"], srv["id"]), one=True)
            if s:
                threading.Thread(target=run_schedule, args=(s,), daemon=True).start()
                flash("Schedule executed.", "success")
        return redirect("/server/%s/schedules" % ident)
    return render_template("schedules.html", srv=srv, perms=perms, tab="schedules",
                           rows=q("select * from schedules where server_id=?", (srv["id"],)))


@app.route("/server/<ident>/backups", methods=["GET", "POST"])
@login_required
def server_backups(ident):
    srv, perms = get_srv(ident, "backups")
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "create":
            ok, msg = create_backup(srv, f.get("name") or None)
            flash("Backup created." if ok else msg, "success" if ok else "danger")
            log_activity("backup:create", srv["id"])
            if ok:
                notify(srv, "\U0001F4BE Backup created.")
        else:
            b = q("select * from backups where id=? and server_id=?", (f.get("id"), srv["id"]), one=True)
            if b and a == "delete":
                try:
                    os.remove(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip"))
                except OSError:
                    pass
                x("delete from backups where id=?", (b["id"],))
            elif b and a == "restore":
                if proc_of(srv["id"]).state != "offline":
                    flash("Stop the server before restoring a backup.", "danger")
                else:
                    restore_backup(srv, b)
                    flash("Backup restored.", "success")
                    log_activity("backup:restore", srv["id"])
        return redirect("/server/%s/backups" % ident)
    return render_template("backups.html", srv=srv, perms=perms, tab="backups",
                           rows=q("select * from backups where server_id=? order by id desc", (srv["id"],)))


@app.route("/server/<ident>/backups/<int:bid>/download")
@login_required
def backup_download(ident, bid):
    srv, _ = get_srv(ident, "backups")
    b = q("select * from backups where id=? and server_id=?", (bid, srv["id"]), one=True) or abort(404)
    return send_file(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip"), as_attachment=True,
                     download_name=re.sub(r"[^\w.-]+", "_", b["name"]) + ".zip")


@app.route("/server/<ident>/users", methods=["GET", "POST"])
@login_required
def server_users(ident):
    srv, perms = get_srv(ident, "owner")
    if request.method == "POST":
        f = request.form
        if f.get("action") == "add":
            tu = q("select * from users where lower(email)=?", (f["email"].strip().lower(),), one=True)
            if not tu:
                flash("No user with that email exists.", "danger")
            elif tu["id"] == srv["owner_id"]:
                flash("That user already owns this server.", "danger")
            else:
                pl = [p for p in ALL_PERMS if f.get("perm_" + p)]
                x("insert or replace into subusers(server_id,user_id,permissions) values(?,?,?)",
                  (srv["id"], tu["id"], json.dumps(pl)))
                log_activity("user:add", srv["id"])
        elif f.get("action") == "del":
            x("delete from subusers where id=? and server_id=?", (f["id"], srv["id"]))
        return redirect("/server/%s/users" % ident)
    rows = q("""select su.*, u.username, u.email from subusers su join users u on u.id=su.user_id
                where su.server_id=?""", (srv["id"],))
    return render_template("users.html", srv=srv, perms=perms, tab="users", rows=rows, json=json)


@app.route("/server/<ident>/network", methods=["GET", "POST"])
@login_required
def server_network(ident):
    srv, perms = get_srv(ident)
    if request.method == "POST":
        if "settings" not in perms:
            abort(403)
        a = request.form.get("action")
        cnt = q("select count(*) c from allocations where server_id=?", (srv["id"],), one=True)["c"]
        if a == "add":
            if cnt >= (srv["alloc_limit"] or 1):
                flash("Allocation limit reached (%d)." % (srv["alloc_limit"] or 1), "danger")
            else:
                f = q("select id from allocations where node_id=? and server_id is null order by port limit 1",
                      (srv["node_id"],), one=True)
                if f:
                    x("update allocations set server_id=? where id=?", (srv["id"], f["id"]))
                    log_activity("network:add", srv["id"])
                else:
                    flash("No free allocations are available on this node.", "danger")
        elif a == "del":
            aid = int(request.form["id"])
            if aid != srv["allocation_id"]:
                x("update allocations set server_id=null where id=? and server_id=?", (aid, srv["id"]))
        elif a == "primary":
            if proc_of(srv["id"]).state != "offline":
                flash("Stop the server before changing the primary allocation.", "danger")
            else:
                x("update servers set allocation_id=? where id=?", (int(request.form["id"]), srv["id"]))
        return redirect("/server/%s/network" % ident)
    al = q("select * from allocations where server_id=? order by port", (srv["id"],))
    return render_template("network.html", srv=srv, perms=perms, tab="network", al=al)


@app.route("/server/<ident>/startup", methods=["GET", "POST"])
@login_required
def server_startup(ident):
    srv, perms = get_srv(ident, "startup")
    u = current_user()
    vars_ = q("""select v.*, coalesce(sv.value, v.default_value) as value from egg_variables v
                 left join server_variables sv on sv.variable_id=v.id and sv.server_id=? where v.egg_id=?""",
              (srv["id"], srv["egg_id"]))
    if request.method == "POST":
        for v in vars_:
            key = "var_%d" % v["id"]
            if key in request.form and (v["user_editable"] or u["root_admin"]):
                x("insert or replace into server_variables(server_id,variable_id,value) values(?,?,?)",
                  (srv["id"], v["id"], request.form[key]))
        log_activity("startup:update", srv["id"])
        flash("Startup variables updated.", "success")
        return redirect("/server/%s/startup" % ident)
    return render_template("startup.html", srv=srv, perms=perms, tab="startup", vars=vars_,
                           command=render_startup(srv))


@app.route("/server/<ident>/settings", methods=["GET", "POST"])
@login_required
def server_settings(ident):
    srv, perms = get_srv(ident, "settings")
    if request.method == "POST":
        a = request.form.get("action")
        if a == "rename":
            x("update servers set name=?, description=? where id=?",
              (request.form["name"], request.form.get("description", ""), srv["id"]))
            log_activity("settings:rename", srv["id"])
            flash("Server details updated.", "success")
        elif a == "options":
            wh = request.form.get("webhook_url", "").strip()
            if wh and not wh.startswith("https://"):
                flash("Webhook URL must start with https://", "danger")
            else:
                x("update servers set auto_restart=?, autostart=?, webhook_url=? where id=?",
                  (1 if request.form.get("auto_restart") else 0, 1 if request.form.get("autostart") else 0, wh, srv["id"]))
                log_activity("settings:options", srv["id"])
                flash("Options saved.", "success")
        elif a == "reinstall":
            if proc_of(srv["id"]).state != "offline":
                flash("Stop the server before reinstalling.", "danger")
            else:
                threading.Thread(target=install_server, args=(srv["id"],), daemon=True).start()
                log_activity("settings:reinstall", srv["id"])
                flash("Reinstall started. Watch the console.", "success")
        return redirect("/server/%s/settings" % ident)
    return render_template("settings.html", srv=srv, perms=perms, tab="settings")


@app.route("/server/<ident>/activity")
@login_required
def server_activity(ident):
    srv, perms = get_srv(ident)
    rows = q("""select a.*, u.username from activity a left join users u on u.id=a.user_id
                where a.server_id=? order by a.id desc limit 100""", (srv["id"],))
    return render_template("activity.html", srv=srv, perms=perms, tab="activity", rows=rows)


# ----------------------------------------------------------------------------------------------
# CLIENT API (console, power, files)
# ----------------------------------------------------------------------------------------------
@app.route("/api/server/<ident>/console")
@login_required
def api_console(ident):
    srv, _ = get_srv(ident)
    pr = proc_of(srv["id"])
    since = int(request.args.get("since", 0))
    lines, n = pr.since(since)
    if since > n:
        lines, n = pr.since(0)
    return jsonify(lines=[ANSI_RE.sub("", l) for l in lines], n=n, res=resources(srv))


@app.route("/api/server/<ident>/command", methods=["POST"])
@login_required
def api_command(ident):
    srv, _ = get_srv(ident, "control")
    cmd = (request.get_json(silent=True) or {}).get("command", "")
    pr = proc_of(srv["id"])
    pr.log("> " + cmd)
    ok = send_command(srv["id"], cmd)
    log_activity("console:command", srv["id"])
    return jsonify(ok=ok)


@app.route("/api/server/<ident>/power", methods=["POST"])
@login_required
def api_power(ident):
    srv, _ = get_srv(ident, "control")
    act = (request.get_json(silent=True) or {}).get("action")
    sid = srv["id"]
    if act == "start":
        ok, msg = start_server(sid)
    elif act == "stop":
        ok, msg = stop_server(sid)
    elif act == "restart":
        restart_server(sid)
        ok, msg = True, "ok"
    elif act == "kill":
        ok, msg = stop_server(sid, kill=True)
    else:
        return jsonify(ok=False, msg="bad action"), 400
    log_activity("power:" + act, sid)
    return jsonify(ok=ok, msg=msg)


def spath(srv, rel):
    root = os.path.realpath(server_dir(srv))
    p = os.path.realpath(os.path.join(root, (rel or "/").lstrip("/\\")))
    if p != root and not p.startswith(root + os.sep):
        abort(403)
    return p


@app.route("/api/server/<ident>/files")
@login_required
def api_files(ident):
    srv, _ = get_srv(ident, "files")
    p = spath(srv, request.args.get("path", "/"))
    if not os.path.isdir(p):
        abort(404)
    out = []
    for n in sorted(os.listdir(p), key=lambda s: s.lower()):
        fp = os.path.join(p, n)
        try:
            st = os.stat(fp)
        except OSError:
            continue
        out.append(dict(name=n, dir=os.path.isdir(fp), size=st.st_size,
                        modified=datetime.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")))
    out.sort(key=lambda e: (not e["dir"], e["name"].lower()))
    return jsonify(files=out)


@app.route("/api/server/<ident>/files/read")
@login_required
def api_file_read(ident):
    srv, _ = get_srv(ident, "files")
    p = spath(srv, request.args.get("path"))
    if not os.path.isfile(p):
        abort(404)
    if os.path.getsize(p) > 5 * 1024 * 1024:
        return jsonify(error="File too large to edit (5MB max)."), 413
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        return jsonify(content=f.read())


@app.route("/api/server/<ident>/files/write", methods=["POST"])
@login_required
def api_file_write(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    p = spath(srv, d["path"])
    check_quota(srv, len(d.get("content", "")))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="") as f:
        f.write(d.get("content", ""))
    DISK_CACHE.pop(srv["id"], None)
    log_activity("file:write", srv["id"])
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/mkdir", methods=["POST"])
@login_required
def api_mkdir(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    os.makedirs(spath(srv, d["path"].rstrip("/") + "/" + d["name"]), exist_ok=True)
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/rename", methods=["POST"])
@login_required
def api_rename(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    a = spath(srv, d["path"].rstrip("/") + "/" + d["from"])
    b = spath(srv, d["path"].rstrip("/") + "/" + d["to"])
    os.rename(a, b)
    log_activity("file:rename", srv["id"])
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/delete", methods=["POST"])
@login_required
def api_delete(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    for n in d["names"]:
        p = spath(srv, d["path"].rstrip("/") + "/" + n)
        if p == os.path.realpath(server_dir(srv)):
            continue
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    DISK_CACHE.pop(srv["id"], None)
    log_activity("file:delete", srv["id"])
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/upload", methods=["POST"])
@login_required
def api_upload(ident):
    srv, _ = get_srv(ident, "files")
    check_quota(srv, request.content_length or 0)
    base = spath(srv, request.form.get("path", "/"))
    for f in request.files.getlist("files"):
        name = os.path.basename(f.filename)
        if name:
            f.save(os.path.join(base, name))
    DISK_CACHE.pop(srv["id"], None)
    log_activity("file:upload", srv["id"])
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/download")
@login_required
def api_download(ident):
    srv, _ = get_srv(ident, "files")
    p = spath(srv, request.args.get("path"))
    if not os.path.isfile(p):
        abort(404)
    return send_file(p, as_attachment=True)


@app.route("/api/server/<ident>/files/decompress", methods=["POST"])
@login_required
def api_decompress(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    p = spath(srv, d["path"].rstrip("/") + "/" + d["name"])
    dest = spath(srv, d["path"])
    with zipfile.ZipFile(p) as z:
        for m in z.namelist():
            t = os.path.realpath(os.path.join(dest, m))
            if not t.startswith(os.path.realpath(dest)):
                abort(403)
        z.extractall(dest)
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/compress", methods=["POST"])
@login_required
def api_compress(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    base = spath(srv, d["path"])
    out = os.path.join(base, "archive-%s.zip" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n in d["names"]:
            fp = spath(srv, d["path"].rstrip("/") + "/" + n)
            if os.path.isdir(fp):
                for dp, dn, fn in os.walk(fp):
                    for f in fn:
                        full = os.path.join(dp, f)
                        z.write(full, os.path.relpath(full, base))
            else:
                z.write(fp, n)
    return jsonify(ok=True)


# Public client API (Bearer token) -----------------------------------------------------------
@app.route("/api/client")
@login_required
def api_client_list():
    return jsonify(data=[dict(identifier=s["short"], uuid=s["uuid"], name=s["name"], node=s["node_name"],
                              address="%s:%s" % (s["fqdn"], s["port"]), suspended=bool(s["suspended"]))
                         for s in visible_servers(current_user())])


@app.route("/api/client/servers/<ident>/resources")
@login_required
def api_client_resources(ident):
    srv, _ = get_srv(ident)
    return jsonify(resources(srv))


# ----------------------------------------------------------------------------------------------
# ADMIN
# ----------------------------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_index():
    st = dict(users=q("select count(*) c from users", one=True)["c"],
              servers=q("select count(*) c from servers", one=True)["c"],
              nodes=q("select count(*) c from nodes", one=True)["c"],
              eggs=q("select count(*) c from eggs", one=True)["c"])
    running = sum(1 for p in PROCS.values() if p.state in ("running", "starting"))
    sysinfo = dict(python=sys.version.split()[0], platform=sys.platform, psutil=bool(psutil), docker=USE_DOCKER)
    return render_template("a_index.html", st=st, running=running, sysinfo=sysinfo, sysstats=system_stats(), nav="index")


@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def admin_users():
    if request.method == "POST":
        f = request.form
        try:
            x("insert into users(uuid,username,email,first_name,last_name,password,root_admin,created)"
              " values(?,?,?,?,?,?,?,?)",
              (str(uuid.uuid4()), f["username"].strip(), f["email"].strip().lower(), f["first_name"], f["last_name"],
               generate_password_hash(f["password"]), 1 if f.get("root_admin") else 0, now()))
            flash("User created.", "success")
        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "danger")
        return redirect("/admin/users")
    s = request.args.get("q", "")
    rows = q("select u.*, (select count(*) from servers where owner_id=u.id) sc from users u "
             "where username like ? or email like ? order by id", ("%" + s + "%", "%" + s + "%"))
    return render_template("a_users.html", rows=rows, nav="users", search=s)


@app.route("/admin/users/<int:uid>", methods=["GET", "POST"])
@admin_required
def admin_user(uid):
    u = q("select * from users where id=?", (uid,), one=True) or abort(404)
    if request.method == "POST":
        f = request.form
        if f.get("action") == "delete":
            if u["id"] == current_user()["id"]:
                flash("You cannot delete yourself.", "danger")
            elif q("select 1 from servers where owner_id=?", (uid,)):
                flash("User still owns servers.", "danger")
            else:
                x("delete from users where id=?", (uid,))
                return redirect("/admin/users")
        else:
            x("update users set username=?, email=?, first_name=?, last_name=?, root_admin=? where id=?",
              (f["username"], f["email"].lower(), f["first_name"], f["last_name"], 1 if f.get("root_admin") else 0, uid))
            if f.get("password"):
                x("update users set password=? where id=?", (generate_password_hash(f["password"]), uid))
            flash("User updated.", "success")
        return redirect("/admin/users/%d" % uid)
    svs = q("select * from servers where owner_id=?", (uid,))
    return render_template("a_user.html", u=u, svs=svs, nav="users")


@app.route("/admin/locations", methods=["GET", "POST"])
@admin_required
def admin_locations():
    if request.method == "POST":
        f = request.form
        if f.get("action") == "del":
            if q("select 1 from nodes where location_id=?", (f["id"],)):
                flash("Location has nodes.", "danger")
            else:
                x("delete from locations where id=?", (f["id"],))
        else:
            try:
                x("insert into locations(short,long) values(?,?)", (f["short"], f["long"]))
            except sqlite3.IntegrityError:
                flash("Short code already exists.", "danger")
        return redirect("/admin/locations")
    return render_template("a_locations.html", rows=q("select * from locations"), nav="locations")


@app.route("/admin/nodes", methods=["GET", "POST"])
@admin_required
def admin_nodes():
    if request.method == "POST":
        f = request.form
        x("insert into nodes(name,location_id,fqdn,memory,disk,created) values(?,?,?,?,?,?)",
          (f["name"], f["location_id"], f["fqdn"], int(f["memory"]), int(f["disk"]), now()))
        flash("Node created.", "success")
        return redirect("/admin/nodes")
    rows = q("""select n.*, l.short loc, (select count(*) from servers where node_id=n.id) sc,
                (select coalesce(sum(memory),0) from servers where node_id=n.id) mem_used,
                (select coalesce(sum(disk),0) from servers where node_id=n.id) disk_used
                from nodes n join locations l on l.id=n.location_id""")
    return render_template("a_nodes.html", rows=rows, locs=q("select * from locations"), nav="nodes")


@app.route("/admin/nodes/<int:nid>", methods=["GET", "POST"])
@admin_required
def admin_node(nid):
    n = q("select * from nodes where id=?", (nid,), one=True) or abort(404)
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "save":
            x("update nodes set name=?, fqdn=?, memory=?, disk=? where id=?",
              (f["name"], f["fqdn"], int(f["memory"]), int(f["disk"]), nid))
        elif a == "alloc":
            ip = f.get("ip") or "0.0.0.0"
            for part in f["ports"].replace(" ", "").split(","):
                try:
                    if "-" in part:
                        a1, b1 = map(int, part.split("-"))
                        rng = range(a1, min(b1, a1 + 1000) + 1)
                    else:
                        rng = [int(part)]
                    for pt in rng:
                        try:
                            x("insert into allocations(node_id,ip,port) values(?,?,?)", (nid, ip, pt))
                        except sqlite3.IntegrityError:
                            pass
                except ValueError:
                    flash("Bad port: %s" % part, "danger")
        elif a == "delalloc":
            x("delete from allocations where id=? and server_id is null", (f["id"],))
        elif a == "delete":
            if q("select 1 from servers where node_id=?", (nid,)):
                flash("Node has servers.", "danger")
            else:
                x("delete from allocations where node_id=?", (nid,))
                x("delete from nodes where id=?", (nid,))
                return redirect("/admin/nodes")
        return redirect("/admin/nodes/%d" % nid)
    al = q("""select a.*, s.name sname from allocations a left join servers s on s.id=a.server_id
              where a.node_id=? order by a.port""", (nid,))
    return render_template("a_node.html", n=n, al=al, nav="nodes")


@app.route("/admin/nests", methods=["GET", "POST"])
@admin_required
def admin_nests():
    if request.method == "POST":
        f = request.form
        if f.get("action") == "nest":
            x("insert into nests(name,description) values(?,?)", (f["name"], f.get("description", "")))
        elif f.get("action") == "delnest":
            if q("select 1 from eggs where nest_id=?", (f["id"],)):
                flash("Nest still has eggs.", "danger")
            else:
                x("delete from nests where id=?", (f["id"],))
        return redirect("/admin/nests")
    nests = q("select * from nests")
    eggs = {n["id"]: q("select * from eggs where nest_id=?", (n["id"],)) for n in nests}
    return render_template("a_nests.html", nests=nests, eggs=eggs, nav="nests")


@app.route("/admin/eggs/new", methods=["GET", "POST"])
@app.route("/admin/eggs/<int:eid>", methods=["GET", "POST"])
@admin_required
def admin_egg(eid=None):
    egg = q("select * from eggs where id=?", (eid,), one=True) if eid else None
    if eid and not egg:
        abort(404)
    if request.method == "POST":
        f = request.form
        a = f.get("action", "save")
        if a == "save":
            vals = (f["nest_id"], f["name"], f.get("description", ""), f["docker_image"], f["startup"],
                    f.get("stop_command", "^C"), f.get("done_regex", ""), f.get("install_script", ""))
            if eid:
                x("update eggs set nest_id=?,name=?,description=?,docker_image=?,startup=?,stop_command=?,"
                  "done_regex=?,install_script=? where id=?", vals + (eid,))
            else:
                eid = x("insert into eggs(nest_id,name,description,docker_image,startup,stop_command,done_regex,"
                        "install_script) values(?,?,?,?,?,?,?,?)", vals)
            flash("Egg saved.", "success")
        elif a == "addvar":
            x("insert into egg_variables(egg_id,name,description,env_variable,default_value,user_editable)"
              " values(?,?,?,?,?,?)", (eid, f["name"], f.get("description", ""), f["env_variable"].upper(),
                                       f.get("default_value", ""), 1 if f.get("user_editable") else 0))
        elif a == "delvar":
            x("delete from egg_variables where id=? and egg_id=?", (f["id"], eid))
        elif a == "delete":
            if q("select 1 from servers where egg_id=?", (eid,)):
                flash("Egg is in use by servers.", "danger")
                return redirect("/admin/eggs/%d" % eid)
            x("delete from egg_variables where egg_id=?", (eid,))
            x("delete from eggs where id=?", (eid,))
            return redirect("/admin/nests")
        return redirect("/admin/eggs/%d" % eid)
    vars_ = q("select * from egg_variables where egg_id=?", (eid,)) if eid else []
    return render_template("a_egg.html", egg=egg, vars=vars_, nests=q("select * from nests"), nav="nests")


@app.route("/admin/servers")
@admin_required
def admin_servers():
    rows = [dict(r) for r in q("""select s.*, u.username owner, n.name node, e.name egg, a.port port, a.ip ip
          from servers s join users u on u.id=s.owner_id join nodes n on n.id=s.node_id
          join eggs e on e.id=s.egg_id join allocations a on a.id=s.allocation_id order by s.id""")]
    for r in rows:
        r["state"] = proc_of(r["id"]).state
    return render_template("a_servers.html", rows=rows, nav="servers")


@app.route("/admin/servers/new", methods=["GET", "POST"])
@admin_required
def admin_server_new():
    if request.method == "POST":
        f = request.form
        egg = q("select * from eggs where id=?", (f["egg_id"],), one=True)
        node = f["node_id"]
        port = int(f["port"])
        al = q("select * from allocations where node_id=? and port=?", (node, port), one=True)
        if al and al["server_id"]:
            flash("That port is already assigned to another server.", "danger")
            return redirect("/admin/servers/new")
        aid = al["id"] if al else x("insert into allocations(node_id,ip,port) values(?,?,?)", (node, "0.0.0.0", port))
        uid_ = str(uuid.uuid4())
        sid = x("""insert into servers(uuid,short,name,description,owner_id,node_id,egg_id,allocation_id,memory,cpu,disk,
                   startup,image,backup_limit,created) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (uid_, uid_[:8], f["name"], f.get("description", ""), f["owner_id"], node, egg["id"], aid,
                 int(f["memory"]), int(f["cpu"]), int(f["disk"]), f.get("startup") or egg["startup"],
                 f.get("image") or egg["docker_image"], int(f.get("backup_limit", 3)), now()))
        x("update allocations set server_id=? where id=?", (sid, aid))
        for v in q("select * from egg_variables where egg_id=?", (egg["id"],)):
            val = f.get("var_%d" % v["id"], v["default_value"])
            x("insert into server_variables(server_id,variable_id,value) values(?,?,?)", (sid, v["id"], val))
        os.makedirs(os.path.join(SERVERS_DIR, uid_), exist_ok=True)
        threading.Thread(target=install_server, args=(sid,), daemon=True).start()
        flash("Server created. Installation started.", "success")
        return redirect("/admin/servers/%d" % sid)
    eggs = q("select e.*, n.name nest from eggs e join nests n on n.id=e.nest_id")
    vars_ = {e["id"]: [dict(v) for v in q("select * from egg_variables where egg_id=?", (e["id"],))] for e in eggs}
    return render_template("a_server_new.html", users=q("select * from users"), nodes=q("select * from nodes"),
                           eggs=eggs, vars=vars_, json=json, nav="servers")


@app.route("/admin/servers/<int:sid>", methods=["GET", "POST"])
@admin_required
def admin_server(sid):
    srv = full_server(sid) or abort(404)
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "details":
            x("update servers set name=?, description=?, owner_id=? where id=?",
              (f["name"], f.get("description", ""), f["owner_id"], sid))
        elif a == "build":
            x("update servers set memory=?, cpu=?, disk=?, backup_limit=?, alloc_limit=? where id=?",
              (int(f["memory"]), int(f["cpu"]), int(f["disk"]), int(f["backup_limit"]), int(f.get("alloc_limit", 3)), sid))
        elif a == "startup":
            x("update servers set startup=?, image=? where id=?", (f["startup"], f["image"], sid))
        elif a == "suspend":
            x("update servers set suspended=1 where id=?", (sid,))
            stop_server(sid, kill=True)
        elif a == "unsuspend":
            x("update servers set suspended=0 where id=?", (sid,))
        elif a == "reinstall":
            if proc_of(sid).state == "offline":
                threading.Thread(target=install_server, args=(sid,), daemon=True).start()
        elif a == "delete":
            stop_server(sid, kill=True)
            time.sleep(0.5)
            shutil.rmtree(server_dir(srv), ignore_errors=True)
            for b in q("select * from backups where server_id=?", (sid,)):
                try:
                    os.remove(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip"))
                except OSError:
                    pass
            for t in ("backups", "schedules", "subusers", "server_variables"):
                x("delete from %s where server_id=?" % t, (sid,))
            x("update allocations set server_id=null where server_id=?", (sid,))
            x("delete from servers where id=?", (sid,))
            PROCS.pop(sid, None)
            flash("Server deleted.", "success")
            return redirect("/admin/servers")
        flash("Saved.", "success")
        return redirect("/admin/servers/%d" % sid)
    return render_template("a_server.html", srv=srv, users=q("select * from users"), nav="servers",
                           state=proc_of(sid).state)


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        f = request.form
        set_setting("name", f["name"].strip() or PANEL_NAME)
        if re.match(r"^#[0-9a-fA-F]{6}$", f.get("accent", "")):
            set_setting("accent", f["accent"])
        set_setting("enforce_memory", "1" if f.get("enforce_memory") else "0")
        try:
            set_setting("mem_grace", str(max(0, int(f.get("mem_grace", 30)))))
        except ValueError:
            pass
        flash("Settings saved.", "success")
        return redirect("/admin/settings")
    return render_template("a_settings.html", nav="settings", enforce=get_setting("enforce_memory", "0") == "1",
                           grace=get_setting("mem_grace", "30"), accent=get_setting("accent", "#2f89fc"))


# ----------------------------------------------------------------------------------------------
# TEMPLATES
# ----------------------------------------------------------------------------------------------
@app.route("/api/server/<ident>/console/download")
@login_required
def api_console_download(ident):
    srv, _ = get_srv(ident)
    lines, _n = proc_of(srv["id"]).since(0)
    return Response("\n".join(ANSI_RE.sub("", l) for l in lines), mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=%s-console.log" % srv["short"]})


@app.route("/api/server/<ident>/install", methods=["POST"])
@login_required
def api_install(ident):
    srv, _ = get_srv(ident, "settings")
    act = (request.get_json(silent=True) or {}).get("action")
    pr = proc_of(srv["id"])
    if act == "retry":
        if pr.state not in ("offline",):
            return jsonify(error="Server must be offline."), 400
        threading.Thread(target=install_server, args=(srv["id"],), daemon=True).start()
        log_activity("install:retry", srv["id"])
    elif act == "skip":
        if not current_user()["root_admin"]:
            abort(403)
        x("update servers set installed=1 where id=?", (srv["id"],))
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/transfer", methods=["POST"])
@login_required
def api_transfer(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    dest = spath(srv, d["dest"])
    os.makedirs(dest, exist_ok=True)
    for n in d["names"]:
        src = spath(srv, d["path"].rstrip("/") + "/" + n)
        tgt = os.path.join(dest, os.path.basename(src))
        if os.path.isdir(src) and (dest + os.sep).startswith(src + os.sep):
            return jsonify(error="Cannot copy/move a folder into itself."), 400
        if d["mode"] == "copy":
            if os.path.exists(tgt):
                b, ext = os.path.splitext(tgt)
                tgt = b + "_copy" + ext
            shutil.copytree(src, tgt) if os.path.isdir(src) else shutil.copy2(src, tgt)
        else:
            shutil.move(src, tgt)
    DISK_CACHE.pop(srv["id"], None)
    log_activity("file:" + d["mode"], srv["id"])
    return jsonify(ok=True)


@app.route("/api/server/<ident>/files/pull", methods=["POST"])
@login_required
def api_pull(ident):
    srv, _ = get_srv(ident, "files")
    d = request.get_json(force=True)
    url = d["url"].strip()
    try:
        check_url(url)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    name = re.sub(r"[^\w.\- ]", "_", os.path.basename(urllib.parse.urlparse(url).path) or "download")
    dest = spath(srv, d["path"].rstrip("/") + "/" + name)
    pr = proc_of(srv["id"])

    def work():
        try:
            limit = (srv["disk"] or 0) * 1048576
            cap = (limit - dir_size(server_dir(srv))) if limit else 8 * 1024 ** 3
            req = urllib.request.Request(url, headers={"User-Agent": "PyDactyl"})
            got = 0
            with SAFE_OPENER.open(req, timeout=30) as r, open(dest, "wb") as f:
                while True:
                    b = r.read(65536)
                    if not b:
                        break
                    got += len(b)
                    if got > cap:
                        raise IOError("disk limit exceeded")
                    f.write(b)
            pr.log("[%s Daemon]: Pulled %s (%s)" % (PANEL_NAME, name, human(got)))
        except Exception as e:
            pr.log("[%s Daemon]: Pull of %s failed: %s" % (PANEL_NAME, url, e))
            try:
                os.remove(dest)
            except OSError:
                pass
        DISK_CACHE.pop(srv["id"], None)
    threading.Thread(target=work, daemon=True).start()
    log_activity("file:pull", srv["id"])
    return jsonify(ok=True)


@app.route("/admin/activity")
@admin_required
def admin_activity():
    rows = q("""select a.*, u.username, s.name sname from activity a left join users u on u.id=a.user_id
                left join servers s on s.id=a.server_id order by a.id desc limit 300""")
    return render_template("a_activity.html", rows=rows, nav="activity")


@app.route("/admin/users/<int:uid>/impersonate", methods=["POST"])
@admin_required
def admin_impersonate(uid):
    q("select id from users where id=?", (uid,), one=True) or abort(404)
    session["impersonator"] = current_user()["id"]
    session["uid"] = uid
    return redirect("/")


@app.route("/auth/unimpersonate")
@login_required
def unimpersonate():
    a = session.pop("impersonator", None)
    if a:
        session["uid"] = a
    return redirect("/admin")


@app.route("/admin/settings/backup-db")
@admin_required
def admin_backup_db():
    fd, tmp = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(tmp)
    src.backup(dst)
    dst.close()
    src.close()
    return send_file(tmp, as_attachment=True, download_name="panel-%s.db" % datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))


@app.route("/admin/eggs/<int:eid>/export")
@admin_required
def admin_egg_export(eid):
    e = q("select * from eggs where id=?", (eid,), one=True) or abort(404)
    data = dict(name=e["name"], description=e["description"], docker_image=e["docker_image"], startup=e["startup"],
                stop_command=e["stop_command"], done_regex=e["done_regex"], install_script=e["install_script"],
                variables=[dict(name=v["name"], description=v["description"], env_variable=v["env_variable"],
                                default_value=v["default_value"], user_editable=v["user_editable"])
                           for v in q("select * from egg_variables where egg_id=?", (eid,))])
    return Response(json.dumps(data, indent=2), mimetype="application/json", headers={
        "Content-Disposition": "attachment; filename=egg-%s.json" % re.sub(r"\W+", "-", e["name"])})


@app.route("/admin/eggs/import", methods=["POST"])
@admin_required
def admin_egg_import():
    try:
        d = json.load(request.files["file"])
        eid = x("insert into eggs(nest_id,name,description,docker_image,startup,stop_command,done_regex,install_script)"
                " values(?,?,?,?,?,?,?,?)", (int(request.form["nest_id"]), d["name"], d.get("description", ""),
                                            d["docker_image"], d["startup"], d.get("stop_command", "^C"),
                                            d.get("done_regex", ""), d.get("install_script", "")))
        for v in d.get("variables", []):
            x("insert into egg_variables(egg_id,name,description,env_variable,default_value,user_editable) values(?,?,?,?,?,?)",
              (eid, v["name"], v.get("description", ""), v["env_variable"], v.get("default_value", ""), int(v.get("user_editable", 1))))
        flash("Egg imported.", "success")
        return redirect("/admin/eggs/%d" % eid)
    except Exception as e:
        flash("Invalid egg file: %s" % e, "danger")
        return redirect("/admin/nests")


# ----------------------------------------------------------------------------------------------
# TEMPLATES
# ----------------------------------------------------------------------------------------------
CLIENT_CSS = """
:root{--bg:#1a212a;--nav:#111820;--card:#222c37;--card2:#1b242d;--bd:#2f3c4a;--tx:#d9e2ec;--mut:#8a9bad;
--pri:#2f89fc;--ok:#2ecc71;--warn:#f1a834;--err:#e5484d}
*{box-sizing:border-box}html,body{margin:0}
body{background:var(--bg);color:var(--tx);font:14px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--pri);text-decoration:none}a:hover{text-decoration:underline}
nav.top{background:var(--nav);height:52px;display:flex;align-items:center;padding:0 20px;border-bottom:1px solid #000;gap:18px}
nav.top .brand{font-weight:700;font-size:18px;color:#fff;margin-right:auto}
nav.top a{color:#b6c3d1;display:flex;align-items:center;height:52px;padding:0 6px;border-bottom:2px solid transparent}
nav.top a:hover{color:#fff;text-decoration:none;border-color:var(--pri)}
.wrap{max-width:1180px;margin:20px auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:16px;margin-bottom:16px}
.card h3{margin:0 0 12px;font-size:15px;color:#fff}
.tabs{display:flex;flex-wrap:wrap;gap:2px;background:var(--nav);border-radius:6px 6px 0 0;padding:0 8px;margin-top:8px;overflow:auto}
.tabs a{color:var(--mut);padding:13px 14px;border-bottom:2px solid transparent;white-space:nowrap}
.tabs a:hover{color:#fff;text-decoration:none}.tabs a.on{color:#fff;border-color:var(--pri)}
.btn{display:inline-block;background:var(--pri);color:#fff;border:0;border-radius:4px;padding:7px 14px;cursor:pointer;font-size:13px}
.btn:hover{filter:brightness(1.1);text-decoration:none}.btn.g{background:#374454}.btn.ok{background:#27ae60}
.btn.warn{background:#d68910}.btn.err{background:var(--err)}.btn.sm{padding:3px 9px;font-size:12px}.btn:disabled{opacity:.4}
input,select,textarea{background:#151c24;border:1px solid var(--bd);color:var(--tx);border-radius:4px;padding:8px 10px;font:inherit;width:100%}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--pri)}
label{display:block;margin:10px 0 4px;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
input[type=checkbox]{width:auto}
table{width:100%;border-collapse:collapse}th{text-align:left;color:var(--mut);font-size:12px;text-transform:uppercase;padding:8px}
td{padding:9px 8px;border-top:1px solid var(--bd);vertical-align:middle}
.alert{padding:10px 14px;border-radius:5px;margin-bottom:14px;word-break:break-all}
.alert.danger{background:#4a2227;border:1px solid #7a2f36}.alert.success{background:#1d4430;border:1px solid #2c6b49}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:#6b7a8a;margin-right:6px}
.dot.running{background:var(--ok)}.dot.starting,.dot.stopping,.dot.installing{background:var(--warn)}.dot.offline{background:var(--err)}
.grid{display:grid;gap:14px}.g2{grid-template-columns:1fr 1fr}.g3{grid-template-columns:repeat(3,1fr)}.g4{grid-template-columns:repeat(4,1fr)}
@media(max-width:800px){.g2,.g3,.g4{grid-template-columns:1fr}}
.srow{display:grid;grid-template-columns:2.2fr 1fr 1fr 1fr 1fr;align-items:center;gap:10px;background:var(--card);border:1px solid var(--bd);
border-radius:6px;padding:14px 16px;margin-bottom:8px;color:var(--tx)}.srow:hover{border-color:var(--pri);text-decoration:none}
.srow small{color:var(--mut);display:block}
#term{background:#0e1319;border:1px solid var(--bd);border-radius:6px 6px 0 0;height:440px;overflow:auto;padding:10px;
font:12.5px/1.45 "JetBrains Mono",Consolas,Menlo,monospace;white-space:pre-wrap;word-break:break-all;color:#d0d7de}
#cmd{border-radius:0 0 6px 6px;font-family:Consolas,Menlo,monospace;background:#0b0f14;border-top:0}
.stat{background:var(--card2);border:1px solid var(--bd);border-radius:6px;padding:12px}.stat b{display:block;font-size:20px;color:#fff}
.stat span{color:var(--mut);font-size:12px;text-transform:uppercase}
canvas{width:100%;height:70px;display:block}
.crumbs a{color:var(--pri)}.mono{font-family:Consolas,Menlo,monospace}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.7);display:none;align-items:center;justify-content:center;z-index:9}
.modal.on{display:flex}.modal .box{background:var(--card);border:1px solid var(--bd);border-radius:8px;width:min(1000px,94vw);padding:16px}
.modal textarea{height:60vh;font:13px Consolas,Menlo,monospace;white-space:pre;tab-size:4}
.muted{color:var(--mut)}.right{text-align:right}.pill{background:#374454;border-radius:10px;padding:1px 8px;font-size:12px}
"""

ADMIN_CSS = """
*{box-sizing:border-box}html,body{margin:0}
body{background:#ecf0f5;color:#333;font:14px/1.45 "Source Sans Pro",-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}
a{color:#3c8dbc;text-decoration:none}
header.mh{background:#3c8dbc;height:50px;display:flex;align-items:center;color:#fff;position:fixed;top:0;left:0;right:0;z-index:5}
header.mh .logo{width:230px;background:#367fa9;height:50px;line-height:50px;text-align:center;font-size:20px;font-weight:600}
header.mh .sp{flex:1}header.mh a{color:#fff;padding:0 15px}
aside{background:#222d32;position:fixed;top:50px;bottom:0;width:230px;padding-top:6px;overflow:auto}
aside .hd{color:#4b646f;background:#1a2226;padding:10px 15px;font-size:12px}
aside a{display:block;padding:12px 15px;color:#b8c7ce;border-left:3px solid transparent}
aside a:hover,aside a.on{color:#fff;background:#1e282c;border-left-color:#3c8dbc;text-decoration:none}
main{margin-left:230px;padding:70px 15px 30px}
main h1{font-size:24px;font-weight:400;margin:0 0 4px}main h1 small{font-size:14px;color:#777}
.box{background:#fff;border-top:3px solid #d2d6de;border-radius:3px;margin:15px 0;box-shadow:0 1px 1px rgba(0,0,0,.1)}
.box.pri{border-top-color:#3c8dbc}.box.ok{border-top-color:#00a65a}.box.warn{border-top-color:#f39c12}.box.err{border-top-color:#dd4b39}
.box .bh{padding:10px;border-bottom:1px solid #f4f4f4;font-size:18px;display:flex;align-items:center;justify-content:space-between}
.box .bb{padding:10px}.box .bf{padding:10px;border-top:1px solid #f4f4f4;background:#fff}
.sb{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-top:15px}
.sb div{color:#fff;border-radius:2px;padding:10px;box-shadow:0 1px 1px rgba(0,0,0,.1)}.sb b{font-size:38px;display:block}
table{width:100%;border-collapse:collapse}th{text-align:left;padding:8px;border-bottom:2px solid #f4f4f4}
td{padding:8px;border-top:1px solid #f4f4f4;vertical-align:middle}
input,select,textarea{width:100%;padding:6px 12px;border:1px solid #d2d6de;border-radius:0;font:inherit;background:#fff}
input:focus,select:focus,textarea:focus{border-color:#3c8dbc;outline:0}input[type=checkbox]{width:auto}
label{display:block;font-weight:700;margin:10px 0 3px}.btn{display:inline-block;background:#3c8dbc;color:#fff;border:1px solid #367fa9;
padding:6px 12px;border-radius:3px;cursor:pointer;font-size:14px}.btn:hover{background:#367fa9;text-decoration:none}
.btn.ok{background:#00a65a;border-color:#008d4c}.btn.err{background:#dd4b39;border-color:#d73925}.btn.warn{background:#f39c12;border-color:#e08e0b}
.btn.sm{padding:1px 8px;font-size:12px}.alert{padding:12px 15px;margin:10px 0;border-radius:3px;color:#fff}
.alert.danger{background:#dd4b39}.alert.success{background:#00a65a}
.lbl{display:inline-block;padding:.2em .6em;font-size:75%;font-weight:700;color:#fff;border-radius:.25em;background:#777}
.lbl.g{background:#00a65a}.lbl.r{background:#dd4b39}.lbl.y{background:#f39c12}.lbl.b{background:#3c8dbc}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:15px}.g3{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}
@media(max-width:900px){aside{display:none}main{margin-left:0}.g2,.g3,.sb{grid-template-columns:1fr}}
textarea.code{font-family:Consolas,Menlo,monospace;font-size:12px;height:260px}
"""

T = {}

T["error.html"] = """<!doctype html><title>{{code}}</title><style>body{background:#1a212a;color:#d9e2ec;font:16px sans-serif;
display:flex;height:100vh;align-items:center;justify-content:center;text-align:center}h1{font-size:90px;margin:0;color:#2f89fc}</style>
<div><h1>{{code}}</h1><p>{{msg}}</p><a style="color:#2f89fc" href="/">Return to dashboard</a></div>"""

T["login.html"] = """<!doctype html><html><head><meta charset=utf-8><title>{{panel_name}}</title>
<meta name=viewport content="width=device-width,initial-scale=1"><style>""" + CLIENT_CSS + """
body{display:flex;align-items:center;justify-content:center;min-height:100vh}.box{width:400px;background:var(--card);padding:30px;
border-radius:8px;border:1px solid var(--bd)}h1{text-align:center;margin:0 0 4px;color:#fff}p.s{text-align:center;color:var(--mut);margin-top:0}
</style></head><body><form class=box method=post>{{csrf_input}}
<h1>{{panel_name}}</h1><p class=s>{{ {'setup':'Create the first administrator','2fa':'Enter your authentication code'}.get(mode,'Sign in to continue') }}</p>
{% for c,m in get_flashed_messages(with_categories=true) %}<div class="alert {{c}}">{{m}}</div>{% endfor %}
{% if mode=='setup' %}<label>Username</label><input name=username required><label>Email</label><input name=email type=email required>
<label>First name</label><input name=first_name><label>Last name</label><input name=last_name>
<label>Password (min 8)</label><input name=password type=password required minlength=8>
{% elif mode=='2fa' %}<label>6-digit code</label><input name=code required autofocus inputmode=numeric autocomplete=one-time-code>{% else %}<label>Username or Email</label><input name=username required autofocus><label>Password</label>
<input name=password type=password required>{% endif %}
<br><button class=btn style="width:100%;padding:10px">{{ 'Create account' if mode=='setup' else ('Verify' if mode=='2fa' else 'Login') }}</button></form></body></html>"""

T["client_base.html"] = """<!doctype html><html><head><meta charset=utf-8><title>{% block title %}{{panel_name}}{% endblock %}</title>
<meta name=viewport content="width=device-width,initial-scale=1"><style>""" + CLIENT_CSS + """</style><style>:root{--pri:{{accent}}}</style></head><body>
<nav class=top><a class=brand href="/">{{panel_name}}</a>
{% if user.root_admin %}<a href="/admin">Admin</a>{% endif %}<a href="/">Servers</a><a href="/account">{{user.username}}</a><a href="/auth/logout">Logout</a></nav>
<div class=wrap>
{% if impersonating %}<div class="alert danger">You are impersonating {{user.username}}. <a href="/auth/unimpersonate">Return to admin</a></div>{% endif %}
{% for c,m in get_flashed_messages(with_categories=true) %}<div class="alert {{c}}">{{m}}</div>{% endfor %}
{% block body %}{% endblock %}
<p class=muted style="text-align:center;margin-top:30px">{{panel_name}} v{{version}} &copy; {{now_year}}</p></div>
<script>
const CSRF="{{csrf_token}}";
async function api(url,body,method){const r=await fetch(url,{method:method||(body?'POST':'GET'),headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
body:body?JSON.stringify(body):undefined});let j={};try{j=await r.json()}catch(e){}if(!r.ok)throw new Error(j.error||r.statusText);return j}
function human(n){const u=['B','KB','MB','GB','TB'];let i=0;n=+n||0;while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(1):n.toFixed(0))+' '+u[i]}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
</script>{% block js %}{% endblock %}</body></html>"""

T["dash.html"] = """{% extends 'client_base.html' %}{% block body %}
<div style="display:flex;justify-content:space-between;align-items:center"><h2 style="color:#fff">{{ 'All servers' if show_all else 'Your servers' }}</h2>
{% if user.root_admin %}<a class="btn g" href="/?all={{ 0 if show_all else 1 }}">{{ 'Show mine' if show_all else 'Show all (admin)' }}</a>{% endif %}</div>
<input id=srch placeholder="Search servers..." style="margin-bottom:10px">{% for s in servers %}<a class=srow href="/server/{{s.short}}" data-id="{{s.short}}">
<div><span class="dot offline"></span><b>{{s.name}}</b>{% if s.suspended %} <span class=pill>suspended</span>{% endif %}
<small>{{s.fqdn}}:{{s.port}} &middot; {{s.egg_name}}</small></div>
<div><small>CPU</small><span class=cpu>&mdash;</span></div><div><small>Memory</small><span class=mem>&mdash;</span></div>
<div><small>Disk</small><span class=disk>&mdash;</span></div><div><small>State</small><span class=st>offline</span></div></a>
{% else %}<div class=card>No servers are associated with your account.</div>{% endfor %}{% endblock %}
{% block js %}<script>
async function tick(){try{const r=await fetch('/api/servers/resources{{ "?all=1" if show_all else "" }}');const j=await r.json();
for(const id in j){const row=document.querySelector('[data-id="'+id+'"]');if(!row)continue;const s=j[id];
row.querySelector('.dot').className='dot '+s.state;row.querySelector('.st').textContent=s.state;
row.querySelector('.cpu').textContent=s.cpu+'%';row.querySelector('.mem').textContent=human(s.mem)+(s.mem_limit?' / '+human(s.mem_limit):'');
row.querySelector('.disk').textContent=human(s.disk)+(s.disk_limit?' / '+human(s.disk_limit):'')}}catch(e){}}
tick();setInterval(tick,3000);
document.getElementById('srch').oninput=e=>{const v=e.target.value.toLowerCase();document.querySelectorAll('.srow').forEach(r=>r.style.display=r.textContent.toLowerCase().includes(v)?'':'none')}</script>{% endblock %}"""

T["server_base.html"] = """{% extends 'client_base.html' %}{% block title %}{{srv.name}} | {{panel_name}}{% endblock %}{% block body %}
<div style="display:flex;justify-content:space-between;align-items:end"><div><h2 style="margin:0;color:#fff">{{srv.name}}</h2>
<span class=muted>{{srv.fqdn}}:{{srv.port}}{% if srv.description %} &middot; {{srv.description}}{% endif %}</span></div>
{% if srv.suspended %}<span class="pill" style="background:#7a2f36">Suspended</span>{% endif %}</div>
<div class=tabs>{% set T=[('console','Console','/'),('files','Files','/files'),('schedules','Schedules','/schedules'),
('users','Users','/users'),('backups','Backups','/backups'),('network','Network','/network'),('startup','Startup','/startup'),
('settings','Settings','/settings'),('activity','Activity','/activity')] %}
{% for k,l,p in T %}{% if (k in perms or k in ['console','network','activity']) and (k!='users' or 'owner' in perms) %}
<a class="{{'on' if tab==k}}" href="/server/{{srv.short}}{{p if k!='console' else ''}}">{{l}}</a>{% endif %}{% endfor %}</div>
<div style="height:16px"></div>{% block sbody %}{% endblock %}{% endblock %}"""

T["console.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class="grid" style="grid-template-columns:2.2fr 1fr">
<div><div id=banner class="alert danger" style="display:none"></div>
<div style="display:flex;gap:6px;margin-bottom:6px"><button class="btn g sm" onclick="term.innerHTML=''">Clear</button>
<a class="btn g sm" href="/api/server/{{srv.short}}/console/download">Download log</a></div><div id=term></div><input id=cmd class=mono placeholder="Type a command and press Enter..." {{'disabled' if 'control' not in perms}}></div>
<div class=grid style="align-content:start">
<div class=card style="margin:0"><h3><span id=dot class="dot offline"></span><span id=state>offline</span></h3>
<div class=muted style="margin-bottom:8px">Address: <span class=mono>{{srv.fqdn}}:{{srv.port}}</span><br>Uptime: <span id=up>&mdash;</span></div>
{% if 'control' in perms %}<div style="display:flex;gap:6px;flex-wrap:wrap">
<button class="btn ok" onclick="pw('start')">Start</button><button class="btn warn" onclick="pw('restart')">Restart</button>
<button class="btn g" onclick="pw('stop')">Stop</button><button class="btn err" onclick="pw('kill')">Kill</button></div>{% endif %}</div>
<div class=stat><span>CPU</span><b id=cpu>0%</b><canvas id=cc width=300 height=70></canvas></div>
<div class=stat><span>Memory</span><b id=mem>0 B</b><canvas id=mc width=300 height=70></canvas></div>
<div class=stat><span>Disk</span><b id=disk>0 B</b></div><div class=muted id=hint style="font-size:12px"></div></div></div>{% endblock %}
{% block js %}<script>
const ID="{{srv.short}}",term=document.getElementById('term'),cmd=document.getElementById('cmd');let since=0,hist=[],hi=0;
const cpuH=[],memH=[];
function add(l){const stick=term.scrollTop+term.clientHeight>=term.scrollHeight-30;const d=document.createElement('div');d.textContent=l;
if(l.startsWith('[')&&l.includes('Daemon]'))d.style.color='#f1a834';if(l.startsWith('>'))d.style.color='#2f89fc';term.appendChild(d);
while(term.childNodes.length>1500)term.removeChild(term.firstChild);if(stick)term.scrollTop=term.scrollHeight}
function draw(id,arr,max,color){const c=document.getElementById(id),x=c.getContext('2d');x.clearRect(0,0,c.width,c.height);
x.strokeStyle=color;x.lineWidth=2;x.beginPath();arr.forEach((v,i)=>{const px=i*(c.width/59),py=c.height-(max?Math.min(v/max,1):0)*(c.height-4)-2;
i?x.lineTo(px,py):x.moveTo(px,py)});x.stroke()}
async function poll(){try{const j=await api('/api/server/'+ID+'/console?since='+since);j.lines.forEach(add);since=j.n;const r=j.res;
document.getElementById('state').textContent=r.state;document.getElementById('dot').className='dot '+r.state;
const bn=document.getElementById('banner');if(r.state==='installing'){bn.style.display='block';bn.className='alert success';bn.textContent='Installing server... watch the console for progress.'}
else if(!r.installed){bn.style.display='block';bn.className='alert danger';bn.innerHTML='Installation did not complete. <button class="btn sm" data-a=retry onclick="inst(this.dataset.a)">Retry install</button>{% if user.root_admin %} <button class="btn sm g" data-a=skip onclick="inst(this.dataset.a)">Mark as installed</button>{% endif %}'}else bn.style.display='none';
document.getElementById('hint').textContent=(r.state==='running'&&r.src==='none')?'CPU/RAM stats unavailable. Run: pip install psutil':'';
document.getElementById('cpu').textContent=r.cpu+'%';document.getElementById('mem').textContent=human(r.mem)+(r.mem_limit?' / '+human(r.mem_limit):'');
document.getElementById('disk').textContent=human(r.disk)+(r.disk_limit?' / '+human(r.disk_limit):'');
const s=r.uptime,h=Math.floor(s/3600),m=Math.floor(s%3600/60);document.getElementById('up').textContent=r.state=='offline'?'\\u2014':h+'h '+m+'m '+(s%60)+'s';
cpuH.push(r.cpu);memH.push(r.mem);if(cpuH.length>60){cpuH.shift();memH.shift()}
draw('cc',cpuH,Math.max(100,...cpuH),'#2f89fc');draw('mc',memH,Math.max(r.mem_limit||1,...memH),'#2ecc71')}catch(e){}}
async function inst(a){try{await api('/api/server/'+ID+'/install',{action:a})}catch(e){alert(e.message)}}
async function pw(a){try{const j=await api('/api/server/'+ID+'/power',{action:a});if(!j.ok)add('[Panel]: '+j.msg)}catch(e){add('[Panel]: '+e.message)}}
cmd.addEventListener('keydown',async e=>{if(e.key==='Enter'&&cmd.value.trim()){const v=cmd.value;hist.unshift(v);hi=-1;cmd.value='';
await api('/api/server/'+ID+'/command',{command:v})}else if(e.key==='ArrowUp'){hi=Math.min(hi+1,hist.length-1);cmd.value=hist[hi]||''}
else if(e.key==='ArrowDown'){hi=Math.max(hi-1,-1);cmd.value=hi<0?'':hist[hi]}});
poll();setInterval(poll,1000)</script>{% endblock %}"""

T["files.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class=card><div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap"><div class=crumbs id=crumbs></div>
<div style="display:flex;gap:6px"><button class="btn g sm" onclick="mk(1)">New file</button><button class="btn g sm" onclick="mk(0)">New folder</button>
<label class="btn sm" style="margin:0;text-transform:none;color:#fff">Upload<input type=file id=up multiple hidden></label>
<button class="btn g sm" onclick="zipSel()">Archive</button><button class="btn g sm" onclick="xfer('copy')">Copy to...</button><button class="btn g sm" onclick="xfer('move')">Move to...</button><button class="btn g sm" onclick="pull()">Pull URL</button><button class="btn err sm" onclick="delSel()">Delete selected</button></div></div>
<input id=flt placeholder="Filter files..." style="margin-top:10px"><table style="margin-top:10px"><thead><tr><th style="width:24px"><input type=checkbox id=all></th><th>Name</th><th>Size</th><th>Modified</th><th></th></tr></thead>
<tbody id=rows></tbody></table></div>
<div class=modal id=ed><div class=box><div style="display:flex;justify-content:space-between;margin-bottom:8px"><b id=edname class=mono></b>
<span><button class="btn ok sm" onclick="save()">Save (Ctrl+S)</button> <button class="btn g sm" onclick="closeEd()">Close</button></span></div>
<textarea id=edta spellcheck=false></textarea></div></div>{% endblock %}
{% block js %}<script>
const ID="{{srv.short}}";let path='/',cur=null;
function join(a,b){return (a.endsWith('/')?a:a+'/')+b}
async function load(p){path=p||path;const j=await api('/api/server/'+ID+'/files?path='+encodeURIComponent(path));
let c='<a href="#" onclick="load(\\'/\\');return false">home</a>',acc='';path.split('/').filter(Boolean).forEach(s=>{acc+='/'+s;const t=acc;
c+=' / <a href="#" data-p="'+esc(t)+'" class=cr>'+esc(s)+'</a>'});document.getElementById('crumbs').innerHTML=c;
document.querySelectorAll('.cr').forEach(a=>a.onclick=e=>{e.preventDefault();load(a.dataset.p)});
let h='';if(path!=='/')h+='<tr><td></td><td colspan=4><a href="#" id=upd>&larr; ..</a></td></tr>';
j.files.forEach(f=>{h+='<tr><td><input type=checkbox class=sel value="'+esc(f.name)+'"></td><td>'+(f.dir?'&#128193; ':'&#128196; ')+
'<a href="#" class=nm data-n="'+esc(f.name)+'" data-d="'+(f.dir?1:0)+'">'+esc(f.name)+'</a></td><td>'+(f.dir?'':human(f.size))+'</td><td class=muted>'+f.modified+
'</td><td class=right><a href="#" class=rn data-n="'+esc(f.name)+'">rename</a>'+(f.dir?'':' &middot; <a href="/api/server/'+ID+'/files/download?path='+encodeURIComponent(join(path,f.name))+'">download</a>')+
(f.name.endsWith('.zip')?' &middot; <a href="#" class=uz data-n="'+esc(f.name)+'">unzip</a>':'')+'</td></tr>'});
document.getElementById('rows').innerHTML=h||'<tr><td colspan=5 class=muted>Empty directory</td></tr>';
const u=document.getElementById('upd');if(u)u.onclick=e=>{e.preventDefault();load(path.split('/').slice(0,-1).join('/')||'/')};
document.querySelectorAll('.nm').forEach(a=>a.onclick=e=>{e.preventDefault();a.dataset.d==='1'?load(join(path,a.dataset.n)):openF(a.dataset.n)});
document.querySelectorAll('.rn').forEach(a=>a.onclick=async e=>{e.preventDefault();const n=prompt('New name',a.dataset.n);
if(n){await api('/api/server/'+ID+'/files/rename',{path:path,from:a.dataset.n,to:n});load()}});
document.querySelectorAll('.uz').forEach(a=>a.onclick=async e=>{e.preventDefault();await api('/api/server/'+ID+'/files/decompress',{path:path,name:a.dataset.n});load()})}
function sel(){return [...document.querySelectorAll('.sel:checked')].map(c=>c.value)}
document.getElementById('all').onchange=e=>document.querySelectorAll('.sel').forEach(c=>c.checked=e.target.checked);
async function delSel(){const s=sel();if(s.length&&confirm('Delete '+s.length+' item(s)?')){await api('/api/server/'+ID+'/files/delete',{path:path,names:s});load()}}
async function zipSel(){const s=sel();if(s.length){await api('/api/server/'+ID+'/files/compress',{path:path,names:s});load()}}
async function mk(file){const n=prompt(file?'File name':'Folder name');if(!n)return;
if(file){await api('/api/server/'+ID+'/files/write',{path:join(path,n),content:''});openF(n)}else{await api('/api/server/'+ID+'/files/mkdir',{path:path,name:n});load()}}
async function openF(n){try{const j=await api('/api/server/'+ID+'/files/read?path='+encodeURIComponent(join(path,n)));cur=join(path,n);
document.getElementById('edname').textContent=cur;document.getElementById('edta').value=j.content;document.getElementById('ed').classList.add('on')}catch(e){alert(e.message)}}
async function save(){await api('/api/server/'+ID+'/files/write',{path:cur,content:document.getElementById('edta').value});load()}
function closeEd(){document.getElementById('ed').classList.remove('on')}
document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key==='s'&&document.getElementById('ed').classList.contains('on')){e.preventDefault();save()}});
document.getElementById('edta').addEventListener('keydown',e=>{if(e.key==='Tab'){e.preventDefault();const t=e.target,s=t.selectionStart;
t.value=t.value.slice(0,s)+'    '+t.value.slice(t.selectionEnd);t.selectionStart=t.selectionEnd=s+4}});
document.getElementById('up').onchange=async e=>{const fd=new FormData();fd.append('path',path);[...e.target.files].forEach(f=>fd.append('files',f));
await fetch('/api/server/'+ID+'/files/upload',{method:'POST',headers:{'X-CSRF-Token':CSRF},body:fd});load()};
async function xfer(mode){const s=sel();if(!s.length)return alert('Select files first.');const d=prompt((mode=='copy'?'Copy':'Move')+' to which folder? (e.g. /plugins)',path);
if(d){try{await api('/api/server/'+ID+'/files/transfer',{mode:mode,path:path,names:s,dest:d});load()}catch(e){alert(e.message)}}}
async function pull(){const u=prompt('URL to download into this folder (http/https):');if(u){try{await api('/api/server/'+ID+'/files/pull',{path:path,url:u});alert('Download started. Refresh in a moment; progress is logged in the console.')}catch(e){alert(e.message)}}}
function applyFlt(){const v=document.getElementById('flt').value.toLowerCase();document.querySelectorAll('#rows tr').forEach(r=>{const n=r.querySelector('.nm');if(n)r.style.display=n.textContent.toLowerCase().includes(v)?'':'none'})}
document.getElementById('flt').oninput=applyFlt;new MutationObserver(applyFlt).observe(document.getElementById('rows'),{childList:true});
load('/')</script>{% endblock %}"""

T["schedules.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class=card><h3>Create schedule</h3><form method=post class="grid g4">{{csrf_input}}<input type=hidden name=action value=add>
<div><label>Name</label><input name=name required></div><div><label>Cron (m h dom mon dow)</label><input name=cron value="*/30 * * * *" class=mono></div>
<div><label>Action</label><select name=act><option value=command>Send command</option><option value=power>Power action</option>
<option value=backup>Create backup</option></select></div><div><label>Payload</label><input name=payload placeholder="say hi / start|stop|restart|kill"></div>
<div><button class="btn">Create</button></div></form></div>
<div class=card><table><tr><th>Name</th><th>Cron</th><th>Action</th><th>Payload</th><th>Status</th><th></th></tr>
{% for r in rows %}<tr><td>{{r.name}}</td><td class=mono>{{r.cron}}</td><td>{{r.action}}</td><td class=mono>{{r.payload}}</td>
<td>{{'Active' if r.enabled else 'Paused'}}</td><td class=right><form method=post style="display:inline">{{csrf_input}}<input type=hidden name=id value="{{r.id}}">
<button name=action value=run class="btn sm ok">Run</button> <button name=action value=toggle class="btn sm g">Toggle</button>
<button name=action value=del class="btn sm err">Delete</button></form></td></tr>{% else %}<tr><td colspan=6 class=muted>No schedules.</td></tr>{% endfor %}</table></div>{% endblock %}"""

T["backups.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class=card><form method=post style="display:flex;gap:8px">{{csrf_input}}<input type=hidden name=action value=create>
<input name=name placeholder="Backup name (optional)"><button class="btn" style="white-space:nowrap">Create backup</button></form>
<p class=muted>{{rows|length}} of {{srv.backup_limit}} backups used.</p></div>
<div class=card><table><tr><th>Name</th><th>Size</th><th>Created</th><th></th></tr>{% for b in rows %}<tr><td>{{b.name}}</td><td>{{b.size|human}}</td>
<td class=muted>{{b.created}}</td><td class=right><form method=post style="display:inline">{{csrf_input}}<input type=hidden name=id value="{{b.id}}">
<a class="btn sm g" href="/server/{{srv.short}}/backups/{{b.id}}/download">Download</a>
<button name=action value=restore class="btn sm warn" onclick="return confirm('Restore? This replaces all files.')">Restore</button>
<button name=action value=delete class="btn sm err" onclick="return confirm('Delete backup?')">Delete</button></form></td></tr>
{% else %}<tr><td colspan=4 class=muted>No backups.</td></tr>{% endfor %}</table></div>{% endblock %}"""

T["users.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class=card><h3>Add / update subuser</h3><form method=post>{{csrf_input}}<input type=hidden name=action value=add>
<label>Email of existing user</label><input name=email type=email required>
<label>Permissions</label><div style="display:flex;gap:18px;flex-wrap:wrap">{% for p in ALL_PERMS %}
<label style="text-transform:none;margin:0"><input type=checkbox name="perm_{{p}}" {{'checked' if p in ['control']}}> {{p}}</label>{% endfor %}</div>
<br><button class=btn>Save</button></form></div>
<div class=card><table><tr><th>User</th><th>Permissions</th><th></th></tr>{% for r in rows %}<tr><td>{{r.username}} <span class=muted>({{r.email}})</span></td>
<td>{{ json.loads(r.permissions)|join(', ') or 'view only' }}</td><td class=right><form method=post>{{csrf_input}}<input type=hidden name=id value="{{r.id}}">
<button name=action value=del class="btn sm err">Remove</button></form></td></tr>{% else %}<tr><td colspan=3 class=muted>No subusers.</td></tr>{% endfor %}</table></div>{% endblock %}"""

T["network.html"] = """{% extends 'server_base.html' %}{% block sbody %}<div class=card><h3>Allocations ({{al|length}} / {{srv.alloc_limit}})</h3>
<table><tr><th>Address</th><th>Bind IP</th><th></th></tr>{% for a in al %}<tr><td class=mono>{{srv.fqdn}}:{{a.port}}</td><td>{{a.ip}}</td><td class=right>
{% if a.id==srv.allocation_id %}<span class=pill>Primary</span>{% elif 'settings' in perms %}<form method=post style="display:inline">{{csrf_input}}<input type=hidden name=id value="{{a.id}}">
<button name=action value=primary class="btn sm g">Make primary</button> <button name=action value=del class="btn sm err">Remove</button></form>{% endif %}</td></tr>{% endfor %}</table>
{% if 'settings' in perms %}<form method=post style="margin-top:12px">{{csrf_input}}<button name=action value=add class=btn>Assign additional allocation</button></form>{% endif %}</div>{% endblock %}"""

T["startup.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class=card><h3>Startup command</h3><pre class=mono style="background:#0e1319;padding:12px;border-radius:5px;white-space:pre-wrap">{{command}}</pre>
<span class=muted>Docker image: {{srv.image}}</span></div>
<form method=post class=card>{{csrf_input}}<h3>Variables</h3><div class="grid g2">{% for v in vars %}<div><label>{{v.name}} <span class=mono>{{'{{'}}{{v.env_variable}}{{'}}'}}</span></label>
<input name="var_{{v.id}}" value="{{v.value}}" {{'' if (v.user_editable or user.root_admin) else 'disabled'}}><small class=muted>{{v.description}}</small></div>{% endfor %}</div>
<br><button class=btn>Save variables</button></form>{% endblock %}"""

T["settings.html"] = """{% extends 'server_base.html' %}{% block sbody %}<div class="grid g2">
<form method=post class=card>{{csrf_input}}<input type=hidden name=action value=rename><h3>Server details</h3><label>Name</label><input name=name value="{{srv.name}}">
<label>Description</label><input name=description value="{{srv.description}}"><br><button class=btn>Save</button></form>
<form method=post class=card>{{csrf_input}}<input type=hidden name=action value=options><h3>Automation</h3>
<label style="text-transform:none;font-size:14px"><input type=checkbox name=auto_restart {{'checked' if srv.auto_restart}}> Auto-restart if the server crashes</label>
<label style="text-transform:none;font-size:14px"><input type=checkbox name=autostart {{'checked' if srv.autostart}}> Start automatically when the panel starts</label>
<label>Discord webhook URL (start / stop / crash / install / backup alerts)</label><input name=webhook_url value="{{srv.webhook_url or ''}}" placeholder="https://discord.com/api/webhooks/...">
<br><button class=btn>Save</button></form>
<div class=card><h3>Information</h3><table><tr><td>Identifier</td><td class=mono>{{srv.short}}</td></tr><tr><td>UUID</td><td class=mono>{{srv.uuid}}</td></tr>
<tr><td>Node</td><td>{{srv.node_name}}</td></tr><tr><td>Limits</td><td>{{srv.memory}} MB RAM / {{srv.disk}} MB disk / {{srv.cpu}}% CPU</td></tr></table>
<form method=post style="margin-top:12px">{{csrf_input}}<input type=hidden name=action value=reinstall>
<button class="btn warn" onclick="return confirm('Reinstall this server? Install script will re-run.')">Reinstall server</button></form></div></div>{% endblock %}"""

T["activity.html"] = """{% extends 'server_base.html' %}{% block sbody %}<div class=card><table><tr><th>User</th><th>Event</th><th>IP</th><th>Time (UTC)</th></tr>
{% for r in rows %}<tr><td>{{r.username or 'system'}}</td><td class=mono>{{r.event}}</td><td>{{r.ip}}</td><td class=muted>{{r.created}}</td></tr>
{% else %}<tr><td colspan=4 class=muted>No activity.</td></tr>{% endfor %}</table></div>{% endblock %}"""

T["account.html"] = """{% extends 'client_base.html' %}{% block body %}<h2 style="color:#fff">Account</h2><div class="grid g2">
<div class=card><h3>Update email</h3><form method=post>{{csrf_input}}<input type=hidden name=action value=email><label>New email</label>
<input name=email type=email value="{{user.email}}"><label>Password</label><input name=password type=password><br><button class=btn>Update</button></form></div>
<div class=card><h3>Update password</h3><form method=post>{{csrf_input}}<input type=hidden name=action value=password><label>Current</label>
<input name=current type=password><label>New</label><input name=new type=password><label>Confirm</label><input name=confirm type=password>
<br><button class=btn>Update</button></form></div></div>
<div class=card><h3>API keys</h3><form method=post style="display:flex;gap:8px">{{csrf_input}}<input type=hidden name=action value=key>
<input name=memo placeholder="Description"><button class=btn>Create</button></form>
<p class=muted>Use as <span class=mono>Authorization: Bearer &lt;key&gt;</span> against <span class=mono>/api/client</span>.</p>
<table>{% for k in keys %}<tr><td class=mono>{{k.identifier}}...</td><td>{{k.memo}}</td><td class=muted>last used {{k.last_used or 'never'}}</td>
<td class=right><form method=post>{{csrf_input}}<input type=hidden name=action value=delkey><input type=hidden name=id value="{{k.id}}">
<button class="btn sm err">Delete</button></form></td></tr>{% endfor %}</table></div>
<div class=card><h3>Two-factor authentication</h3>
{% if user.totp_enabled %}<p>2FA is <b style="color:#2ecc71">enabled</b> on your account.</p><form method=post>{{csrf_input}}<input type=hidden name=action value=2fa_disable>
<label>Password</label><input name=password type=password><br><button class="btn err">Disable 2FA</button></form>
{% elif totp_new %}<p>Add this secret to an authenticator app (Google Authenticator, Aegis, Authy...):</p>
<p class=mono style="font-size:17px;word-break:break-all">{{totp_new}}</p><p class=muted>or open: <span class=mono style="word-break:break-all">{{totp_uri}}</span></p>
<form method=post>{{csrf_input}}<input type=hidden name=action value=2fa_confirm><label>Code from your app</label><input name=code inputmode=numeric>
<br><button class="btn ok">Confirm &amp; enable</button></form>
{% else %}<p class=muted>Protect your account with a one-time code at login.</p><form method=post>{{csrf_input}}<input type=hidden name=action value=2fa_begin>
<button class=btn>Set up 2FA</button></form>{% endif %}</div>
<div class=card><h3>Recent activity</h3><table>{% for a in acts %}<tr><td class=mono>{{a.event}}</td><td>{{a.ip}}</td><td class=muted>{{a.created}}</td></tr>{% endfor %}</table></div>{% endblock %}"""

# ---- ADMIN TEMPLATES -------------------------------------------------------------------------
T["admin_base.html"] = """<!doctype html><html><head><meta charset=utf-8><title>{{panel_name}} - Admin</title>
<meta name=viewport content="width=device-width,initial-scale=1"><style>""" + ADMIN_CSS + """</style></head><body>
<header class=mh><div class=logo>{{panel_name}}</div><div class=sp></div><a href="/">Exit Admin</a><a href="/auth/logout">Logout</a></header>
<aside><div class=hd>BASIC ADMINISTRATION</div>
<a class="{{'on' if nav=='index'}}" href="/admin">Overview</a><a class="{{'on' if nav=='settings'}}" href="/admin/settings">Settings</a><a class="{{'on' if nav=='activity'}}" href="/admin/activity">Activity Log</a>
<div class=hd>MANAGEMENT</div><a class="{{'on' if nav=='servers'}}" href="/admin/servers">Servers</a>
<a class="{{'on' if nav=='nodes'}}" href="/admin/nodes">Nodes</a><a class="{{'on' if nav=='locations'}}" href="/admin/locations">Locations</a>
<a class="{{'on' if nav=='users'}}" href="/admin/users">Users</a><div class=hd>SERVICE MANAGEMENT</div>
<a class="{{'on' if nav=='nests'}}" href="/admin/nests">Nests &amp; Eggs</a></aside>
<main>{% for c,m in get_flashed_messages(with_categories=true) %}<div class="alert {{c}}">{{m}}</div>{% endfor %}
{% block body %}{% endblock %}</main>
<script>function ask(m){return confirm(m||'Are you sure?')}</script></body></html>"""

T["a_index.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Administrative Overview <small>A quick glance at your system.</small></h1>
<div class=sb><div style="background:#00c0ef"><b>{{st.servers}}</b>Servers ({{running}} running)</div><div style="background:#00a65a"><b>{{st.users}}</b>Users</div>
<div style="background:#f39c12"><b>{{st.nodes}}</b>Nodes</div><div style="background:#dd4b39"><b>{{st.eggs}}</b>Eggs</div></div>
<div class="box ok"><div class=bh>Host Resources</div><div class=bb>
{% macro bar(l,a,b,t) %}<div style="margin:8px 0"><b>{{l}}</b> <span style="color:#777">{{t}}</span><div style="background:#eee;height:14px;border-radius:2px"><div style="height:14px;border-radius:2px;background:#3c8dbc;width:{{ (100*a/b)|round(0) if b else 0 }}%"></div></div></div>{% endmacro %}
{{ bar('CPU', sysstats.cpu, 100, '%d%%'|format(sysstats.cpu)) }}{{ bar('Memory', sysstats.mem_used, sysstats.mem_total, (sysstats.mem_used|human)+' / '+(sysstats.mem_total|human)) }}
{{ bar('Disk', sysstats.disk_used, sysstats.disk_total, (sysstats.disk_used|human)+' / '+(sysstats.disk_total|human)) }}</div></div>
<div class="box pri"><div class=bh>System Information</div><div class=bb><table><tr><td>Panel version</td><td>{{version}}</td></tr>
<tr><td>Python</td><td>{{sysinfo.python}} ({{sysinfo.platform}})</td></tr><tr><td>psutil stats</td><td>{{'enabled' if sysinfo.psutil else 'not installed (pip install psutil)'}}</td></tr>
<tr><td>Docker mode</td><td>{{'enabled' if sysinfo.docker else 'disabled (processes run directly)'}}</td></tr></table></div></div>{% endblock %}"""

T["a_users.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Users <small>All registered users.</small></h1>
<div class="box pri"><div class=bh>User List<form style="display:flex;gap:4px"><input name=q value="{{search}}" placeholder=Search style="width:200px"><button class="btn sm">Go</button></form></div>
<div class=bb><table><tr><th>ID</th><th>Email</th><th>Username</th><th>Name</th><th>Servers</th><th>Admin</th></tr>{% for u in rows %}
<tr><td>{{u.id}}</td><td><a href="/admin/users/{{u.id}}">{{u.email}}</a></td><td>{{u.username}}</td><td>{{u.first_name}} {{u.last_name}}</td><td>{{u.sc}}</td>
<td>{% if u.root_admin %}<span class="lbl g">Yes</span>{% else %}<span class=lbl>No</span>{% endif %}</td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create User</div><form method=post><div class=bb><div class=g3>{{csrf_input}}
<div><label>Username</label><input name=username required></div><div><label>Email</label><input name=email type=email required></div>
<div><label>Password</label><input name=password type=password required minlength=8></div><div><label>First name</label><input name=first_name required></div>
<div><label>Last name</label><input name=last_name required></div><div><label>Administrator</label><input type=checkbox name=root_admin></div></div></div>
<div class=bf><button class="btn ok">Create User</button></div></form></div>{% endblock %}"""

T["a_user.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{u.username}} <small>{{u.email}}</small></h1>
<div class=g2><div class="box pri"><div class=bh>Identity</div><form method=post><div class=bb>{{csrf_input}}
<label>Username</label><input name=username value="{{u.username}}"><label>Email</label><input name=email value="{{u.email}}">
<label>First name</label><input name=first_name value="{{u.first_name}}"><label>Last name</label><input name=last_name value="{{u.last_name}}">
<label>New password (blank = unchanged)</label><input name=password type=password><label>Administrator</label>
<input type=checkbox name=root_admin {{'checked' if u.root_admin}}></div><div class=bf><button class="btn ok">Save</button></div></form></div>
<div><div class="box warn"><div class=bh>Servers</div><div class=bb><table>{% for s in svs %}<tr><td><a href="/admin/servers/{{s.id}}">{{s.name}}</a></td></tr>
{% else %}<tr><td class=muted>None</td></tr>{% endfor %}</table></div></div>
<div class="box warn"><div class=bh>Support</div><form method=post action="/admin/users/{{u.id}}/impersonate"><div class=bb>{{csrf_input}}
<button class="btn warn">Log in as this user</button></div></form></div><div class="box err"><div class=bh>Delete User</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=delete>
<button class="btn err" onclick="return ask()">Delete</button></div></form></div></div></div>{% endblock %}"""

T["a_locations.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Locations</h1><div class="box pri"><div class=bb><table><tr><th>ID</th><th>Short</th><th>Description</th><th></th></tr>
{% for l in rows %}<tr><td>{{l.id}}</td><td>{{l.short}}</td><td>{{l.long}}</td><td><form method=post>{{csrf_input}}<input type=hidden name=action value=del>
<input type=hidden name=id value="{{l.id}}"><button class="btn sm err" onclick="return ask()">Delete</button></form></td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create Location</div><form method=post><div class=bb>{{csrf_input}}<label>Short code</label><input name=short required>
<label>Description</label><input name=long required></div><div class=bf><button class="btn ok">Create</button></div></form></div>{% endblock %}"""

T["a_nodes.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Nodes</h1><div class="box pri"><div class=bb><table><tr><th>Name</th><th>Location</th><th>FQDN</th>
<th>Memory</th><th>Disk</th><th>Servers</th></tr>{% for n in rows %}<tr><td><a href="/admin/nodes/{{n.id}}">{{n.name}}</a></td><td>{{n.loc}}</td><td>{{n.fqdn}}</td>
<td>{{n.mem_used}} / {{n.memory}} MB</td><td>{{n.disk_used}} / {{n.disk}} MB</td><td>{{n.sc}}</td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create Node</div><form method=post><div class=bb><div class=g2>{{csrf_input}}<div><label>Name</label><input name=name required></div>
<div><label>Location</label><select name=location_id>{% for l in locs %}<option value="{{l.id}}">{{l.short}}</option>{% endfor %}</select></div>
<div><label>FQDN / IP shown to users</label><input name=fqdn value=localhost></div><div><label>Total memory (MB)</label><input name=memory type=number value=8192></div>
<div><label>Total disk (MB)</label><input name=disk type=number value=50000></div></div></div><div class=bf><button class="btn ok">Create</button></div></form></div>{% endblock %}"""

T["a_node.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{n.name}} <small>{{n.fqdn}}</small></h1><div class=g2>
<div class="box pri"><div class=bh>Settings</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=save><label>Name</label>
<input name=name value="{{n.name}}"><label>FQDN</label><input name=fqdn value="{{n.fqdn}}"><label>Memory (MB)</label><input name=memory value="{{n.memory}}">
<label>Disk (MB)</label><input name=disk value="{{n.disk}}"></div><div class=bf><button class="btn ok">Save</button></div></form>
<form method=post><div class=bf>{{csrf_input}}<input type=hidden name=action value=delete><button class="btn err" onclick="return ask()">Delete node</button></div></form></div>
<div class="box ok"><div class=bh>Add Allocations</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=alloc><label>IP to bind</label>
<input name=ip value=0.0.0.0><label>Ports (comma separated, ranges like 25565-25570)</label><input name=ports required></div>
<div class=bf><button class="btn ok">Add</button></div></form></div></div>
<div class="box warn"><div class=bh>Allocations</div><div class=bb><table><tr><th>IP</th><th>Port</th><th>Assigned to</th><th></th></tr>{% for a in al %}
<tr><td>{{a.ip}}</td><td>{{a.port}}</td><td>{{a.sname or '-'}}</td><td>{% if not a.server_id %}<form method=post>{{csrf_input}}<input type=hidden name=action value=delalloc>
<input type=hidden name=id value="{{a.id}}"><button class="btn sm err">Delete</button></form>{% endif %}</td></tr>{% endfor %}</table></div></div>{% endblock %}"""

T["a_nests.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Nests &amp; Eggs <small>Service definitions.</small></h1>
{% for n in nests %}<div class="box pri"><div class=bh>{{n.name}} <span><a class="btn sm" href="/admin/eggs/new?nest={{n.id}}">New egg</a>
<form method=post style="display:inline">{{csrf_input}}<input type=hidden name=action value=delnest><input type=hidden name=id value="{{n.id}}">
<button class="btn sm err" onclick="return ask()">Delete</button></form></span></div><div class=bb><table><tr><th>Name</th><th>Description</th><th>Docker image</th></tr>
{% for e in eggs[n.id] %}<tr><td><a href="/admin/eggs/{{e.id}}">{{e.name}}</a></td><td>{{e.description}}</td><td>{{e.docker_image}}</td></tr>{% endfor %}</table></div></div>{% endfor %}
<div class="box warn"><div class=bh>Import Egg</div><form method=post action="/admin/eggs/import" enctype="multipart/form-data"><div class=bb>{{csrf_input}}
<div class=g2><div><label>Egg JSON file</label><input type=file name=file accept=".json" required></div><div><label>Nest</label><select name=nest_id>{% for n in nests %}<option value="{{n.id}}">{{n.name}}</option>{% endfor %}</select></div></div></div>
<div class=bf><button class="btn ok">Import</button></div></form></div><div class="box ok"><div class=bh>Create Nest</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=nest><label>Name</label><input name=name required>
<label>Description</label><input name=description></div><div class=bf><button class="btn ok">Create</button></div></form></div>{% endblock %}"""

T["a_egg.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{egg.name if egg else 'New Egg'}}</h1>
<form method=post class="box pri"><div class=bh>Configuration</div><div class=bb>{{csrf_input}}<input type=hidden name=action value=save><div class=g2>
<div><label>Nest</label><select name=nest_id>{% for n in nests %}<option value="{{n.id}}" {{'selected' if (egg and egg.nest_id==n.id) or request.args.get('nest')==n.id|string}}>{{n.name}}</option>{% endfor %}</select></div>
<div><label>Name</label><input name=name value="{{egg.name if egg}}" required></div><div><label>Description</label><input name=description value="{{egg.description if egg}}"></div>
<div><label>Docker image (Docker mode)</label><input name=docker_image value="{{egg.docker_image if egg}}" required></div></div>
<label>Startup command (use {{'{{VARIABLE}}'}}; built-in: SERVER_MEMORY, SERVER_IP, SERVER_PORT, PYTHON)</label><input name=startup value="{{egg.startup if egg}}" required>
<div class=g2><div><label>Stop command (or ^C)</label><input name=stop_command value="{{egg.stop_command if egg else '^C'}}"></div>
<div><label>Startup-done regex (optional)</label><input name=done_regex value="{{egg.done_regex if egg}}"></div></div>
<label>Install script (Python, runs in the server directory; env vars available)</label><textarea class=code name=install_script>{{egg.install_script if egg}}</textarea></div>
<div class=bf><button class="btn ok">Save egg</button></div></form>
{% if egg %}<p><a class="btn" href="/admin/eggs/{{egg.id}}/export">Export egg as JSON</a></p><div class="box warn"><div class=bh>Variables</div><div class=bb><table><tr><th>Name</th><th>Env</th><th>Default</th><th>User editable</th><th></th></tr>{% for v in vars %}
<tr><td>{{v.name}}</td><td class=mono>{{v.env_variable}}</td><td>{{v.default_value}}</td><td>{{'Yes' if v.user_editable else 'No'}}</td><td><form method=post>{{csrf_input}}
<input type=hidden name=action value=delvar><input type=hidden name=id value="{{v.id}}"><button class="btn sm err">Delete</button></form></td></tr>{% endfor %}</table>
<form method=post class=g3>{{csrf_input}}<input type=hidden name=action value=addvar><div><label>Name</label><input name=name required></div>
<div><label>Env variable</label><input name=env_variable required></div><div><label>Default</label><input name=default_value></div>
<div><label>Description</label><input name=description></div><div><label>User editable</label><input type=checkbox name=user_editable checked></div>
<div><label>&nbsp;</label><button class="btn ok">Add variable</button></div></form></div></div>
<form method=post class="box err"><div class=bb>{{csrf_input}}<input type=hidden name=action value=delete><button class="btn err" onclick="return ask()">Delete egg</button></div></form>{% endif %}{% endblock %}"""

T["a_servers.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Servers <small>All servers on the system.</small></h1>
<div class="box pri"><div class=bh>Server List <a class="btn sm ok" href="/admin/servers/new">Create New</a></div><div class=bb><table><tr><th>Name</th><th>Owner</th>
<th>Node</th><th>Egg</th><th>Connection</th><th>Status</th></tr>{% for s in rows %}<tr><td><a href="/admin/servers/{{s.id}}">{{s.name}}</a></td><td>{{s.owner}}</td>
<td>{{s.node}}</td><td>{{s.egg}}</td><td>{{s.ip}}:{{s.port}}</td><td>{% if s.suspended %}<span class="lbl y">suspended</span>{% elif s.state=='running' %}<span class="lbl g">running</span>
{% else %}<span class="lbl">{{s.state}}</span>{% endif %}</td></tr>{% endfor %}</table></div></div>{% endblock %}"""

T["a_server_new.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Create Server</h1><form method=post class="box ok"><div class=bb>{{csrf_input}}
<div class=g2><div><label>Server name</label><input name=name required></div><div><label>Description</label><input name=description></div>
<div><label>Owner</label><select name=owner_id>{% for u in users %}<option value="{{u.id}}">{{u.username}} ({{u.email}})</option>{% endfor %}</select></div>
<div><label>Node</label><select name=node_id>{% for n in nodes %}<option value="{{n.id}}">{{n.name}}</option>{% endfor %}</select></div>
<div><label>Port (allocation)</label><input name=port type=number value=25565 required></div><div><label>Egg</label><select name=egg_id id=egg onchange=vars_()>
{% for e in eggs %}<option value="{{e.id}}">{{e.nest}} - {{e.name}}</option>{% endfor %}</select></div>
<div><label>Memory (MB)</label><input name=memory type=number value=1024></div><div><label>Disk (MB)</label><input name=disk type=number value=5000></div>
<div><label>CPU limit (% , 0 = unlimited)</label><input name=cpu type=number value=0></div><div><label>Backup limit</label><input name=backup_limit type=number value=3></div></div>
<label>Startup command override (blank = egg default)</label><input name=startup><h3>Egg variables</h3><div id=vars class=g2></div></div>
<div class=bf><button class="btn ok">Create Server</button></div></form>
<script>const V={{ vars|tojson }};function vars_(){const id=document.getElementById('egg').value;let h='';(V[id]||[]).forEach(v=>{h+='<div><label>'+v.name+' ('+v.env_variable+')</label><input name="var_'+v.id+'" value="'+(v.default_value||'')+'"></div>'});document.getElementById('vars').innerHTML=h}vars_()</script>{% endblock %}"""

T["a_server.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{srv.name}} <small>{{srv.uuid}} &middot; {{state}}</small></h1>
<p><a class="btn sm" href="/server/{{srv.short}}">Open console as client</a></p><div class=g2>
<form method=post class="box pri"><div class=bh>Details</div><div class=bb>{{csrf_input}}<input type=hidden name=action value=details><label>Name</label>
<input name=name value="{{srv.name}}"><label>Description</label><input name=description value="{{srv.description}}"><label>Owner</label><select name=owner_id>
{% for u in users %}<option value="{{u.id}}" {{'selected' if u.id==srv.owner_id}}>{{u.username}}</option>{% endfor %}</select></div><div class=bf><button class="btn ok">Save</button></div></form>
<form method=post class="box warn"><div class=bh>Build configuration</div><div class=bb>{{csrf_input}}<input type=hidden name=action value=build><label>Memory (MB)</label>
<input name=memory value="{{srv.memory}}"><label>Disk (MB)</label><input name=disk value="{{srv.disk}}"><label>CPU %</label><input name=cpu value="{{srv.cpu}}">
<label>Backup limit</label><input name=backup_limit value="{{srv.backup_limit}}"><label>Allocation limit</label><input name=alloc_limit value="{{srv.alloc_limit}}"></div><div class=bf><button class="btn ok">Save</button></div></form>
<form method=post class="box pri"><div class=bh>Startup</div><div class=bb>{{csrf_input}}<input type=hidden name=action value=startup><label>Startup command</label>
<input name=startup value="{{srv.startup}}"><label>Docker image</label><input name=image value="{{srv.image}}"></div><div class=bf><button class="btn ok">Save</button></div></form>
<div class="box err"><div class=bh>Manage</div><div class=bb><form method=post style="display:inline">{{csrf_input}}
<button name=action value="{{'unsuspend' if srv.suspended else 'suspend'}}" class="btn warn">{{'Unsuspend' if srv.suspended else 'Suspend'}}</button>
<button name=action value=reinstall class="btn" onclick="return ask('Re-run install script?')">Reinstall</button>
<button name=action value=delete class="btn err" onclick="return ask('Permanently delete this server and all files?')">Delete</button></form></div></div></div>{% endblock %}"""

T["a_settings.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Settings</h1><form method=post class="box pri"><div class=bb>{{csrf_input}}
<label>Company / panel name</label><input name=name value="{{panel_name}}"><label>Accent color (client area)</label><input name=accent type=color value="{{accent}}" style="height:38px;width:90px">
<label><input type=checkbox name=enforce_memory {{'checked' if enforce}}> Kill servers that exceed their memory limit</label>
<label>Memory grace (%) &mdash; JVMs use more RAM than -Xmx</label><input name=mem_grace type=number value="{{grace}}"></div><div class=bf><button class="btn ok">Save</button></div></form>
<div class="box warn"><div class=bh>Database backup</div><div class=bb><a class=btn href="/admin/settings/backup-db">Download panel.db</a></div></div>{% endblock %}"""

T["a_activity.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Activity Log <small>Latest 300 events.</small></h1><div class="box pri"><div class=bb><table>
<tr><th>Time (UTC)</th><th>User</th><th>Event</th><th>Server</th><th>IP</th></tr>{% for r in rows %}<tr><td>{{r.created}}</td><td>{{r.username or 'system'}}</td><td>{{r.event}}</td>
<td>{{r.sname or '-'}}</td><td>{{r.ip}}</td></tr>{% endfor %}</table></div></div>{% endblock %}"""

app.jinja_loader = DictLoader(T)


# ----------------------------------------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------------------------------------
def shutdown_all():
    for pr in list(PROCS.values()):
        if pr.p and pr.p.poll() is None:
            try:
                kill_tree(pr)
            except Exception:
                pass


if __name__ == "__main__":
    init_db()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    threading.Thread(target=monitor_loop, daemon=True).start()

    def _autostart():
        for r in q("select id from servers where autostart=1 and installed=1 and suspended=0"):
            start_server(r["id"])
            time.sleep(2)
    threading.Thread(target=_autostart, daemon=True).start()
    import atexit
    atexit.register(shutdown_all)
    print("=" * 60)
    print(" %s v%s running on http://%s:%d" % (PANEL_NAME, VERSION, "localhost" if HOST == "0.0.0.0" else HOST, PORT))
    print(" Data directory: %s" % DATA_DIR)
    print(" Docker mode: %s | psutil: %s" % (USE_DOCKER, bool(psutil)))
    print("=" * 60)
    app.run(host=HOST, port=PORT, threaded=True, debug=False)
