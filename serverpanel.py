#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PyDactyl - a single-file, Pterodactyl-style game/app hosting panel.

INSTALL:   pip install flask psutil        (psutil is optional but recommended for CPU/RAM stats)
OTHER MACHINES (nodes):  python panel.py --node --token <token from Admin > Nodes> --port 8081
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
  * v1.1: plans & quotas, self-service servers, public REST API (/api/docs), network in/out metering,
    Virtual Terminal egg (PTY shell, bubblewrap/proot isolation when available), sign-up/login controls, real nodes
  * v2: stats fallback (psutil -> /proc -> docker), Fill v3 Paper installer, auto-restart on crash, autostart,
    Discord webhooks, 2FA (TOTP), login rate limiting, disk quotas, memory enforcement, extra allocations,
    file copy/move/pull-from-URL, egg import/export, impersonation, global activity log, DB backup, accent color
  * v1.1.1: safer ZIP restore/extraction, upload path hardening, browser security headers, responsive admin navigation
"""
import os, sys, re, io, json, time, uuid, shlex, shutil, signal, hashlib, secrets, sqlite3, zipfile, stat
import tempfile, datetime, threading, collections, subprocess, functools, mimetypes
import base64, hmac, struct, socket, ipaddress, urllib.request, urllib.parse, urllib.error, http.client
from flask import (Flask, request, session, redirect, render_template, jsonify, send_file,
                   abort, flash, g, Response, has_request_context)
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
VERSION = "1.1.1"
HOST = os.environ.get("PANEL_HOST", "0.0.0.0")
PORT = int(os.environ.get("PANEL_PORT", "8080"))
BASE = os.path.dirname(os.path.abspath(__file__))
NODE_MODE = "--node" in sys.argv


def _arg(name, default=None):
    if name in sys.argv:
        i = sys.argv.index(name)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return default


NODE_TOKEN = _arg("--token") or os.environ.get("NODE_TOKEN")
DATA_DIR = _arg("--data") or os.environ.get("PANEL_DATA") or os.path.join(BASE, "node_data" if NODE_MODE else "panel_data")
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
# Set PANEL_COOKIE_SECURE=1 when serving the panel over HTTPS (including a trusted reverse proxy).
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("PANEL_COOKIE_SECURE", "0") == "1"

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
CREATE TABLE IF NOT EXISTS plans(id INTEGER PRIMARY KEY, name TEXT UNIQUE, description TEXT, price TEXT,
  max_servers INTEGER DEFAULT 1, max_memory INTEGER DEFAULT 1024, max_cpu INTEGER DEFAULT 100,
  max_disk INTEGER DEFAULT 2048, max_backups INTEGER DEFAULT 1, bandwidth_gb INTEGER DEFAULT 0,
  allowed_eggs TEXT DEFAULT '*', allowed_nodes TEXT DEFAULT '*', can_create INTEGER DEFAULT 1,
  can_playit INTEGER DEFAULT 1, can_api INTEGER DEFAULT 0, can_subusers INTEGER DEFAULT 0,
  can_schedules INTEGER DEFAULT 0, can_backups INTEGER DEFAULT 1, meter INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS traffic(server_id INTEGER, month TEXT, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0,
  PRIMARY KEY(server_id, month));
"""


def conn():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.execute("PRAGMA busy_timeout=30000")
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

VT_INSTALL = r'''
import os
os.makedirs("home", exist_ok=True)
if not os.path.exists("README.txt"):
    open("README.txt", "w").write("Welcome to your private virtual terminal.\nEverything you create here lives in this folder.\n")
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
    ("Terminals", "Interactive shells", [
        dict(name="Virtual Terminal", description="A private shell for one user, kept inside its own folder. No Docker needed.",
             image="ubuntu:22.04", startup="{{TERMINAL}}", stop="exit", done="", install=VT_INSTALL, pty=1,
             vars=[("Shell", "auto, bash, zsh, sh, cmd or powershell.", "VT_SHELL", "auto", 1),
                   ("Isolation", "auto, none, bwrap or proot.", "VT_ISOLATION", "auto", 1),
                   ("proot root filesystem", "Optional path to an extracted rootfs (Termux: proot-distro ubuntu).", "VT_ROOTFS", "", 1),
                   ("Restricted bash", "1 = rbash (blocks cd and absolute command paths) in directory-only mode.", "VT_RESTRICTED", "0", 1),
                   ("Max processes", "Kill the terminal if its process tree grows past this (0 = no limit).", "VT_MAX_PROCS", "128", 0)]),
    ]),
    ("Web", "Websites", [
        dict(name="Static Website", description="Serve a folder with Python's http.server.", image="python:3.12",
             startup="{{PYTHON}} -m http.server {{SERVER_PORT}} --bind {{SERVER_IP}} --directory {{WEB_DIR}}",
             stop="^C", done="", install=STATIC_INSTALL,
             vars=[("Web Directory", "Folder to serve.", "WEB_DIR", "public", 1)]),
    ]),
]


MIGRATIONS = {
    "users": [("totp_secret", "TEXT"), ("totp_enabled", "INTEGER DEFAULT 0"), ("plan_id", "INTEGER"),
              ("plan_expires", "TEXT"), ("disabled", "INTEGER DEFAULT 0"), ("approved", "INTEGER DEFAULT 1"),
              ("overrides", "TEXT")],
    "servers": [("auto_restart", "INTEGER DEFAULT 0"), ("autostart", "INTEGER DEFAULT 0"),
                ("webhook_url", "TEXT"), ("alloc_limit", "INTEGER DEFAULT 3"),
                ("playit_secret", "TEXT"), ("playit_address", "TEXT"), ("playit_auto", "INTEGER DEFAULT 0"),
                ("metered", "INTEGER DEFAULT 0")],
    "nodes": [("is_local", "INTEGER DEFAULT 0"), ("daemon_port", "INTEGER DEFAULT 8081"), ("token", "TEXT"),
              ("scheme", "TEXT DEFAULT 'http'")],
    "eggs": [("pty", "INTEGER DEFAULT 0")],
    "api_keys": [("kind", "TEXT DEFAULT 'client'")],
}


def migrate():
    had_local = "is_local" in {r["name"] for r in q("pragma table_info(nodes)")}
    for t, cols in MIGRATIONS.items():
        have = {r["name"] for r in q("pragma table_info(%s)" % t)}
        for n, d in cols:
            if n not in have:
                x("alter table %s add column %s %s" % (t, n, d))
    if not had_local:
        # upgrading from a version without real nodes: the first node is this machine, the rest are remote daemons
        x("update nodes set is_local=1 where id=(select min(id) from nodes)")
    for n in q("select id from nodes where is_local=0 and (token is null or token='')"):
        x("update nodes set token=? where id=?", (secrets.token_urlsafe(24), n["id"]))


def seed_plans():
    if q("select 1 from plans limit 1"):
        return
    eggs = {e["name"]: e["id"] for e in q("select id,name from eggs")}
    free = [eggs[n] for n in ("Paper", "Vanilla Minecraft", "Python", "Discord Bot (Python)") if n in eggs]
    cols = ("name,description,price,max_servers,max_memory,max_cpu,max_disk,max_backups,bandwidth_gb,allowed_eggs,"
            "can_create,can_playit,can_api,can_subusers,can_schedules,can_backups,meter")
    fid = x("insert into plans(%s) values(%s)" % (cols, ",".join("?" * 17)),
            ("Free", "Minecraft and Python hosting to get started.", "Free", 1, 1024, 100, 2048, 1, 50, json.dumps(free),
             1, 1, 0, 0, 0, 1, 1))
    x("insert into plans(%s) values(%s)" % (cols, ",".join("?" * 17)),
      ("Pro", "More servers, every software, API access.", "", 5, 8192, 400, 20480, 5, 500, "*", 1, 1, 1, 1, 1, 1, 1))
    uid = x("insert into plans(%s) values(%s)" % (cols, ",".join("?" * 17)),
            ("Unlimited", "No limits.", "", 0, 0, 0, 0, 0, 0, "*", 1, 1, 1, 1, 1, 1, 0))
    set_setting("default_plan", str(fid))
    x("update users set plan_id=? where plan_id is null", (uid,))


def init_db(seed=True):
    c = conn()
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.executescript(SCHEMA)
    c.commit()
    c.close()
    migrate()
    if not seed:
        return
    if not q("select 1 from locations limit 1"):
        lid = x("insert into locations(short,long) values('local','This machine')")
        mem = int(psutil.virtual_memory().total / 1048576) if psutil else 8192
        try:
            disk = int(shutil.disk_usage(DATA_DIR).free / 1048576)
        except Exception:
            disk = 50000
        nid = x("insert into nodes(name,location_id,fqdn,memory,disk,created,is_local) values(?,?,?,?,?,?,1)",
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
            eid = x("insert into eggs(nest_id,name,description,docker_image,startup,stop_command,done_regex,install_script,pty)"
                    " values(?,?,?,?,?,?,?,?,?)",
                    (nid, e["name"], e["description"], e["image"], e["startup"], e["stop"], e["done"], e["install"],
                     e.get("pty", 0)))
            for vn, d, env, dv, ue in e["vars"]:
                x("insert into egg_variables(egg_id,name,description,env_variable,default_value,user_editable)"
                  " values(?,?,?,?,?,?)", (eid, vn, d, env, dv, ue))
    seed_plans()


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
        self.master = None
        self.raw = collections.deque()
        self.rawn = 0
        self.rawlen = 0
        self.meter = None
        self.inner_port = None
        self.net_rate = (0, 0)
        self.dnet = (0, 0)
        self.iso = ""
        self.cpu_over = 0
        self.niced = False

    def log(self, line):
        with self.lock:
            self.n += 1
            self.buf.append((self.n, line))

    def since(self, n):
        with self.lock:
            return [l for i, l in self.buf if i > n], self.n

    def rawlog(self, text):
        with self.lock:
            self.rawn += 1
            self.raw.append((self.rawn, text))
            self.rawlen += len(text)
            while self.rawlen > 300000 and len(self.raw) > 1:
                _, t = self.raw.popleft()
                self.rawlen -= len(t)

    def raw_since(self, n):
        with self.lock:
            if not self.raw:
                return "", self.rawn, n > self.rawn
            first = self.raw[0][0]
            reset = n > self.rawn or (0 < n < first - 1)
            base = 0 if (n == 0 or reset) else n
            return "".join(t for i, t in self.raw if i > base), self.rawn, reset

    def write(self, data):
        if self.master is not None:
            os.write(self.master, data)
        else:
            self.p.stdin.write(data)
            self.p.stdin.flush()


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
    return q("""select s.*, a.ip as ip, a.port as port, n.fqdn as fqdn, n.name as node_name, n.is_local as node_local, e.name as egg_name,
                e.stop_command as stop_command, e.done_regex as done_regex, e.install_script as install_script, e.pty as pty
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
    pr = PROCS.get(srv["id"])
    if srv["metered"] and pr and pr.inner_port:
        env["SERVER_IP"] = "127.0.0.1"
        env["SERVER_PORT"] = str(pr.inner_port)
    if "{{TERMINAL}}" in (srv["startup"] or ""):
        env["TERMINAL"], env["VT_ISOLATION_USED"] = terminal_command(srv, env)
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
        if pr.master is not None:
            pr.state = "running"
            _pty_pump(pr)
        else:
            for raw in iter(p.stdout.readline, b""):
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                pr.log(line)
                if rx and pr.state == "starting" and rx.search(line):
                    pr.state = "running"
    except Exception:
        pass
    code = p.wait()
    if pr.master is not None:
        try:
            os.close(pr.master)
        except OSError:
            pass
        pr.master = None
    stop_meter(pr)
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


# ----------------------------------------------------------------------------------------------
# NETWORK METERING PROXY - counts inbound/outbound bytes per server (no Docker needed)
# ----------------------------------------------------------------------------------------------
def free_port():
    sk = socket.socket()
    sk.bind(("127.0.0.1", 0))
    p = sk.getsockname()[1]
    sk.close()
    return p


class Meter:
    """Listens on the server's public port, forwards to the real (internal) port and counts bytes. TCP + UDP."""

    def __init__(self, sid, bind_ip, pub, inner):
        self.sid, self.bind_ip, self.pub, self.inner = sid, bind_ip, pub, inner
        self.rx = self.tx = 0          # rx = bytes from players INTO the server, tx = bytes OUT to players
        self.flushed = (0, 0)
        self.alive = True
        self.lock = threading.Lock()
        self.tcp = self.udp = None

    def add(self, rx=0, tx=0):
        with self.lock:
            self.rx += rx
            self.tx += tx

    def start(self):
        try:
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if os.name != "nt":
                self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.tcp.bind((self.bind_ip, self.pub))
            self.tcp.listen(128)
            self.tcp.settimeout(1.0)
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind((self.bind_ip, self.pub))
            self.udp.settimeout(1.0)
        except OSError:
            self.stop()
            return False
        threading.Thread(target=self._tcp_loop, daemon=True).start()
        threading.Thread(target=self._udp_loop, daemon=True).start()
        return True

    def stop(self):
        self.alive = False
        for sk in (self.tcp, self.udp):
            try:
                sk and sk.close()
            except OSError:
                pass

    def _tcp_loop(self):
        while self.alive:
            try:
                c, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._pipe, args=(c,), daemon=True).start()

    def _pipe(self, c):
        try:
            u = socket.create_connection(("127.0.0.1", self.inner), timeout=10)
        except OSError:
            c.close()
            return
        u.settimeout(None)
        c.settimeout(None)

        def pump(a, b, inbound):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    b.sendall(d)
                    self.add(rx=len(d)) if inbound else self.add(tx=len(d))
            except OSError:
                pass
            finally:
                for sk in (a, b):
                    try:
                        sk.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        t = threading.Thread(target=pump, args=(c, u, True), daemon=True)
        t.start()
        pump(u, c, False)
        t.join(2)
        for sk in (c, u):
            try:
                sk.close()
            except OSError:
                pass

    def _udp_loop(self):
        clients = {}
        last_clean = time.time()
        while self.alive:
            try:
                data, addr = self.udp.recvfrom(65535)
            except socket.timeout:
                data = None
            except OSError:
                break
            if data is not None:
                ent = clients.get(addr)
                if not ent:
                    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    us.connect(("127.0.0.1", self.inner))
                    ent = clients[addr] = [us, time.time()]
                    threading.Thread(target=self._udp_back, args=(us, addr, ent), daemon=True).start()
                ent[1] = time.time()
                try:
                    ent[0].send(data)
                    self.add(rx=len(data))
                except OSError:
                    pass
            if time.time() - last_clean > 10:
                last_clean = time.time()
                for a in [a for a, e in clients.items() if time.time() - e[1] > 90]:
                    try:
                        clients.pop(a)[0].close()
                    except OSError:
                        pass
        for e in clients.values():
            try:
                e[0].close()
            except OSError:
                pass

    def _udp_back(self, us, addr, ent):
        us.settimeout(1.0)
        while self.alive and time.time() - ent[1] < 90:
            try:
                d = us.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.udp.sendto(d, addr)
                self.add(tx=len(d))
            except OSError:
                break


def meter_flush(sid, m):
    with m.lock:
        drx, dtx = m.rx - m.flushed[0], m.tx - m.flushed[1]
        m.flushed = (m.rx, m.tx)
    if drx or dtx:
        x("insert into traffic(server_id,month,rx,tx) values(?,?,?,?) on conflict(server_id,month) do update set "
          "rx=rx+excluded.rx, tx=tx+excluded.tx", (sid, time.strftime("%Y-%m"), drx, dtx))


def stop_meter(pr):
    m = pr.meter
    if m:
        try:
            meter_flush(pr.sid, m)
        except Exception:
            pass
        m.stop()
    pr.meter = None
    pr.inner_port = None


def net_stats(pr, srv):
    m = pr.meter
    rx = tx = 0
    if m:
        rx, tx = m.rx, m.tx
        t = time.time()
        if pr.net_prev is None:
            pr.net_prev = (t, rx, tx)
        elif t - pr.net_prev[0] >= 1.0:
            dt = t - pr.net_prev[0]
            pr.net_rate = (max(0, (rx - pr.net_prev[1]) / dt), max(0, (tx - pr.net_prev[2]) / dt))
            pr.net_prev = (t, rx, tx)
    elif USE_DOCKER and pr.p:
        rx, tx = pr.dnet
    row = q("select rx,tx from traffic where server_id=? and month=?", (srv["id"], time.strftime("%Y-%m")), one=True)
    mrx = (row["rx"] if row else 0) + ((m.rx - m.flushed[0]) if m else 0)
    mtx = (row["tx"] if row else 0) + ((m.tx - m.flushed[1]) if m else 0)
    return dict(metered=bool(m) or bool(USE_DOCKER and pr.p), net_rx=rx, net_tx=tx, net_rx_rate=pr.net_rate[0],
                net_tx_rate=pr.net_rate[1], net_rx_month=mrx, net_tx_month=mtx)


# ----------------------------------------------------------------------------------------------
# VIRTUAL TERMINAL - interactive shell per user, container-like without Docker
# ----------------------------------------------------------------------------------------------
_ISO_CACHE = {}


def _bwrap_works():
    if "bwrap" not in _ISO_CACHE:
        ok = False
        b = shutil.which("bwrap")
        if b:
            try:
                ok = subprocess.call([b, "--unshare-user-try", "--ro-bind", "/", "/", "--dev", "/dev", "true"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10) == 0
            except Exception:
                ok = False
        _ISO_CACHE["bwrap"] = ok
    return _ISO_CACHE["bwrap"]


def _find_rootfs(env):
    r = (env.get("VT_ROOTFS") or "").strip()
    if r:
        return r if os.path.isdir(r) else None
    prefix = os.environ.get("PREFIX", "")
    for name in ("ubuntu", "debian"):
        p = os.path.join(prefix, "var/lib/proot-distro/installed-rootfs", name)
        if prefix and os.path.isdir(p):
            return p
    return None


def terminal_command(srv, env):
    """Return (shell command string, human label of the isolation used)."""
    cwd = server_dir(srv)
    want = (env.get("VT_SHELL") or "auto").strip()
    if os.name == "nt":
        if want.lower() in ("powershell", "pwsh"):
            return "powershell.exe -NoLogo -NoProfile -Command -", "directory-only (Windows)"
        return "cmd.exe /Q", "directory-only (Windows)"
    cands = [want] if want.lower() != "auto" else ["bash", "zsh", "sh"]
    sh = None
    for c in cands:
        p = shutil.which(c) or (c if os.path.isabs(c) and os.path.exists(c) else None)
        if p:
            sh = p
            break
    sh = sh or "/bin/sh"
    shargs = [sh]
    if os.path.basename(sh) == "bash":
        shargs += ["--noprofile", "--norc"]
        if env.get("VT_RESTRICTED") == "1":
            shargs.append("-r")
    iso = (env.get("VT_ISOLATION") or "auto").lower()
    if iso in ("auto", "bwrap") and _bwrap_works():
        a = ["bwrap", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent"]
        for d in ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc"):
            if os.path.islink(d):
                a += ["--symlink", os.readlink(d), d]
            elif os.path.exists(d):
                a += ["--ro-bind", d, d]
        a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", cwd, "/home/container",
              "--chdir", "/home/container", "--setenv", "HOME", "/home/container"] + shargs
        return shlex.join(a), "bubblewrap sandbox"
    root = _find_rootfs(env)
    if iso in ("auto", "proot") and shutil.which("proot") and root:
        a = ["proot", "--kill-on-exit", "-r", root, "-b", "%s:/home/container" % cwd, "-b", "/dev", "-b", "/proc",
             "-w", "/home/container", "/usr/bin/env", "-i", "HOME=/home/container", "TERM=xterm-256color",
             "LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "/bin/bash", "--login"]
        return shlex.join(a), "proot root filesystem"
    return shlex.join(shargs), "directory-only"


def clean_env(cwd, extra):
    """A terminal must not inherit the panel's environment (tokens, keys...)."""
    keep = ("PATH", "LANG", "LC_ALL", "TZ", "PREFIX", "LD_PRELOAD", "LD_LIBRARY_PATH", "ANDROID_ROOT", "ANDROID_DATA",
            "SYSTEMROOT", "COMSPEC", "PATHEXT", "TEMP", "TMP")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(HOME=cwd, USERPROFILE=cwd, TERM="xterm-256color", USER="user", LOGNAME="user", COLORTERM="truecolor",
               PS1=r"\u@terminal:\w\$ ")
    env.setdefault("LANG", "C.UTF-8")
    for k, v in extra.items():
        if k.startswith("VT_") or k in ("SERVER_PORT", "SERVER_IP", "SERVER_MEMORY"):
            env[k] = str(v)
    return env


def _pty_child_setup(slave, srv):
    import fcntl
    import termios
    import resource
    fs = int(srv["disk"] or 0)

    def f():
        try:
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        except Exception:
            pass
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if fs:
                lim = fs * 1048576
                resource.setrlimit(resource.RLIMIT_FSIZE, (lim, lim))
        except Exception:
            pass
    return f


def _pty_pump(pr):
    import codecs
    dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
    while True:
        try:
            data = os.read(pr.master, 8192)
        except OSError:
            break
        if not data:
            break
        pr.rawlog(dec.decode(data))


def pty_resize(pr, cols, rows):
    import fcntl
    import termios
    if pr.master is not None:
        fcntl.ioctl(pr.master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        try:
            os.killpg(os.getpgid(pr.p.pid), signal.SIGWINCH)
        except Exception:
            pass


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
    pr.inner_port = None
    stop_meter(pr)
    if srv["metered"] and not USE_DOCKER:
        inner = free_port()
        m = Meter(sid, srv["ip"] or "0.0.0.0", int(srv["port"]), inner)
        if m.start():
            pr.meter, pr.inner_port = m, inner
            pr.log("[%s Daemon]: Network metering on (public port %s -> internal %s)." % (PANEL_NAME, srv["port"], inner))
        else:
            pr.log("[%s Daemon]: Could not bind port %s for metering - running unmetered." % (PANEL_NAME, srv["port"]))
    cmd = render_startup(srv)
    cwd = server_dir(srv)
    env = dict(os.environ)
    env.update(build_env(srv))
    if srv["pty"]:
        env = clean_env(cwd, build_env(srv))
    pr.iso = env.get("VT_ISOLATION_USED", "")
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
        elif srv["pty"] and os.name == "posix":
            import pty as _pty
            import fcntl
            import termios
            master, slave = _pty.openpty()
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
            p = subprocess.Popen(cmd, shell=True, cwd=cwd, env=env, stdin=slave, stdout=slave, stderr=slave,
                                 close_fds=True, start_new_session=True, preexec_fn=_pty_child_setup(slave, srv))
            os.close(slave)
            pr.master = master
        else:
            kw = {}
            if os.name == "posix":
                kw["start_new_session"] = True
            p = subprocess.Popen(cmd, shell=True, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, bufsize=0, **kw)
    except Exception as e:
        pr.log("[%s Daemon]: Failed to start: %s" % (PANEL_NAME, e))
        stop_meter(pr)
        return False, str(e)
    pr.p = p
    pr.state = "starting"
    pr.started = time.time()
    threading.Thread(target=reader, args=(pr, srv), daemon=True).start()
    notify(srv, "\U0001F7E2 Server is starting.", 0x2ecc71)
    try:
        if srv["playit_auto"] and srv["playit_secret"]:
            playit_start(srv)
    except Exception:
        pass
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
            pr.write((cmd + "\n").encode())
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
        pr.write((text + "\n").encode())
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
                out = subprocess.check_output(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}",
                                               pr.cname], timeout=20, stderr=subprocess.DEVNULL).decode().strip()
                c, m, nio = out.split("|")

                def size(txt):
                    mm = re.match(r"([\d.]+)\s*([kKMGT]?)i?B", txt.strip())
                    return int(float(mm.group(1)) * {"": 1, "K": 1024, "M": 1048576, "G": 1073741824,
                                                     "T": 1099511627776}[mm.group(2).upper()])
                pr.dst = (float(c.strip("%")), size(m.split("/")[0]))
                a, b = nio.split("/")
                pr.dnet = (size(a), size(b))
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
                installed=bool(srv["installed"]), src=src, pty=bool(srv["pty"]), iso=pr.iso,
                **net_stats(pr, srv))


def monitor_loop():
    """Flushes traffic counters; optional enforcement of memory / disk / CPU / terminal process caps."""
    while True:
        time.sleep(5)
        try:
            for sid, pr in list(PROCS.items()):
                if pr.meter:
                    meter_flush(sid, pr.meter)
            em, ed, ec = (get_setting(k, "0") == "1" for k in ("enforce_memory", "enforce_disk", "enforce_cpu"))
            grace = int(get_setting("mem_grace", "30"))
            for sid, pr in list(PROCS.items()):
                if not (pr.p and pr.p.poll() is None and pr.state in ("running", "starting")):
                    continue
                srv = full_server(sid)
                if not srv:
                    continue
                if em and srv["memory"] or ec and srv["cpu"]:
                    r = resources(srv)
                    if em and srv["memory"] and r["mem"] > srv["memory"] * 1048576 * (1 + grace / 100.0):
                        pr.log("[%s Daemon]: Server exceeded its memory limit - killing." % PANEL_NAME)
                        stop_server(sid, kill=True)
                        notify(srv, "\u26A0 Killed: exceeded memory limit.", 0xe5484d)
                        continue
                    if ec and srv["cpu"] and psutil and not pr.niced:
                        pr.cpu_over = pr.cpu_over + 1 if r["cpu"] > srv["cpu"] * 1.25 else 0
                        if pr.cpu_over >= 3:
                            try:
                                root = psutil.Process(pr.p.pid)
                                for pp in [root] + root.children(recursive=True):
                                    pp.nice(10 if os.name != "nt" else psutil.BELOW_NORMAL_PRIORITY_CLASS)
                                pr.niced = True
                                pr.log("[%s Daemon]: CPU limit exceeded - lowering process priority (soft cap)." % PANEL_NAME)
                            except Exception:
                                pass
                if (ed or srv["pty"]) and srv["disk"] and disk_usage(srv) > srv["disk"] * 1048576:
                    pr.log("[%s Daemon]: Disk quota exceeded - stopping. Free some space, then start again." % PANEL_NAME)
                    stop_server(sid, kill=True)
                    continue
                if srv["pty"] and psutil:
                    try:
                        cap = int(build_env(srv).get("VT_MAX_PROCS") or 0)
                        if cap and len(psutil.Process(pr.p.pid).children(recursive=True)) + 1 > cap:
                            pr.log("[%s Daemon]: Too many processes (limit %d) - terminal killed." % (PANEL_NAME, cap))
                            stop_server(sid, kill=True)
                    except Exception:
                        pass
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


def safe_extract_zip(zf, dest, max_bytes=None):
    """Extract regular files only, rejecting traversal, symlink entries and oversized archives."""
    root = os.path.realpath(dest)
    entries = []
    total = 0
    for info in zf.infolist():
        name = (info.filename or "").replace("\\", "/")
        if not name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
            raise ValueError("Archive contains an unsafe path.")
        parts = [part for part in name.split("/") if part not in ("", ".")]
        if not parts:
            continue
        if any(part == ".." for part in parts):
            raise ValueError("Archive contains a path outside the server directory.")
        target = os.path.realpath(os.path.join(root, *parts))
        try:
            inside = os.path.commonpath((root, target)) == root
        except ValueError:
            inside = False
        if not inside:
            raise ValueError("Archive contains a path outside the server directory.")
        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK:
            raise ValueError("Archive contains a symbolic link; extraction was refused.")
        is_dir = info.is_dir() or name.endswith("/")
        if not is_dir:
            total += max(0, int(info.file_size))
            if max_bytes is not None and total > max_bytes:
                raise ValueError("Archive exceeds the available storage limit.")
        entries.append((info, target, is_dir))

    os.makedirs(root, exist_ok=True)
    extracted = 0
    for info, target, is_dir in entries:
        if is_dir:
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(info, "r") as src, open(target, "wb") as out:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                extracted += len(chunk)
                if max_bytes is not None and extracted > max_bytes:
                    raise ValueError("Archive exceeds the available storage limit.")
                out.write(chunk)


def restore_backup(srv, b):
    root = server_dir(srv)
    stage = tempfile.mkdtemp(prefix="pydactyl-restore-", dir=DATA_DIR)
    content = os.path.join(stage, "content")
    os.makedirs(content)
    limit = (srv["disk"] or 0) * 1048576 or None
    try:
        archive = os.path.join(BACKUPS_DIR, b["uuid"] + ".zip")
        with zipfile.ZipFile(archive) as z:
            safe_extract_zip(z, content, limit)
        previous = os.path.join(stage, "previous")
        os.replace(root, previous)
        try:
            os.replace(content, root)
        except Exception:
            os.replace(previous, root)
            raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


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
        command_any(srv, payload)
    elif a == "power":
        if payload in ("start", "stop", "restart", "kill"):
            if payload in ("start", "restart") and power_blocked(srv):
                return
            power_any(srv, payload)
    elif a == "backup":
        backup_create_any(srv, payload or None)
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


_NETPREV = {}


def system_stats():
    d = dict(cpu=0, mem_used=0, mem_total=0, disk_used=0, disk_total=0, net_rx=0, net_tx=0, net_rx_rate=0, net_tx_rate=0)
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
    try:
        if psutil:
            nio = psutil.net_io_counters()
            d["net_rx"], d["net_tx"] = nio.bytes_recv, nio.bytes_sent
            t, prev = time.time(), _NETPREV.get("v")
            if prev and t > prev[0]:
                d["net_rx_rate"] = max(0, (nio.bytes_recv - prev[1]) / (t - prev[0]))
                d["net_tx_rate"] = max(0, (nio.bytes_sent - prev[2]) / (t - prev[0]))
            _NETPREV["v"] = (t, nio.bytes_recv, nio.bytes_sent)
    except Exception:
        pass
    return d


def login_block(u):
    if u["root_admin"]:
        return None
    if u["disabled"]:
        return "This account has been disabled."
    if not u["approved"]:
        return "Your account is waiting for administrator approval."
    if get_setting("allow_login", "1") != "1":
        return get_setting("maintenance_message", "Logins are temporarily disabled.")
    return None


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


def node_token_ok():
    return bool(NODE_TOKEN) and secrets.compare_digest(request.headers.get("X-Node-Token", ""), NODE_TOKEN)


def current_user():
    if hasattr(g, "_u"):
        return g._u
    if NODE_MODE:
        g._u = dict(id=0, username="panel", email="", root_admin=1, totp_enabled=0) if node_token_ok() else None
        return g._u
    u = None
    uid = session.get("uid")
    if uid:
        u = q("select * from users where id=?", (uid,), one=True)
    else:
        h = request.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            k = q("select * from api_keys where token_hash=?", (sha(h[7:].strip()),), one=True)
            if not k:
                g._api_error = (401, "Invalid API key.")
            else:
                u = q("select * from users where id=?", (k["user_id"],), one=True)
                kind = k["kind"] or "client"
                is_app = request.path.startswith("/api/application/")
                if not u or (kind == "application") != is_app:
                    g._api_error = (403, "This API key cannot be used on this endpoint.")
                    u = None
                elif not api_rate_ok(k["id"]):
                    g._api_error = (429, "Rate limit exceeded.")
                    u = None
                elif not u["root_admin"] and (kind == "application" or get_setting("allow_api_keys", "1") != "1"
                                              or not plan_limits(u)["can_api"]):
                    g._api_error = (403, "API access is not included in your plan.")
                    u = None
                else:
                    x("update api_keys set last_used=? where id=?", (now(), k["id"]))
    g._u = u
    return u


API_HITS = collections.defaultdict(list)


def api_rate_ok(kid):
    try:
        lim = int(get_setting("api_rate_limit", "120") or 0)
    except ValueError:
        lim = 120
    if not lim:
        return True
    t = time.time()
    API_HITS[kid] = [v for v in API_HITS[kid] if t - v < 60]
    if len(API_HITS[kid]) >= lim:
        return False
    API_HITS[kid].append(t)
    return True


def check_user():
    """current_user() plus account state: disabled accounts and maintenance mode lock out non-admins."""
    u = current_user()
    if u is None or NODE_MODE or u["root_admin"]:
        return u
    if u["disabled"]:
        g._api_error, g._u = (403, "This account has been disabled."), None
        session.clear()
        return None
    if get_setting("allow_login", "1") != "1":
        g._api_error, g._u = (503, get_setting("maintenance_message", "Logins are temporarily disabled.")), None
        session.clear()
        return None
    return u


def login_required(f):
    @functools.wraps(f)
    def w(*a, **kw):
        if not check_user():
            if request.path.startswith("/api/"):
                code, msg = getattr(g, "_api_error", (401, "Unauthenticated"))
                return jsonify(error=msg), code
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
    if NODE_MODE:
        return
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
    if NODE_MODE:
        # daemon mode: only the panel (holding the node token) may talk to us, and only on API paths
        if not (request.path.startswith("/api/server/") or request.path.startswith("/api/node/")):
            abort(404)
        if not node_token_ok():
            abort(403, "Invalid node token.")
        return
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return
        t = request.headers.get("X-CSRF-Token") or request.form.get("_csrf")
        if not t or not secrets.compare_digest(t, session["csrf"]):
            abort(400, "CSRF token mismatch. Reload the page.")


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


@app.context_processor
def inject():
    return dict(user=current_user(), panel_name=get_setting("name", PANEL_NAME), version=VERSION,
                csrf_input=Markup('<input type="hidden" name="_csrf" value="%s">' % session.get("csrf", "")),
                csrf_token=session.get("csrf", ""), ALL_PERMS=ALL_PERMS, now_year=datetime.datetime.now().year,
                accent=get_setting("accent", "#2f89fc"), impersonating=bool(session.get("impersonator")),
                allow_register=get_setting("allow_register", "0") == "1", motd=get_setting("motd", ""),
                login_off=get_setting("allow_login", "1") != "1", maint_msg=get_setting("maintenance_message", ""),
                allow_user_create=get_setting("allow_user_create", "1") == "1")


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
            block = login_block(u)
            if block:
                flash(block, "danger")
                return render_template("login.html", mode="login")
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
    can_create = bool(u["root_admin"] or (get_setting("allow_user_create", "1") == "1" and plan_limits(u)["can_create"]))
    return render_template("dash.html", servers=visible_servers(u, show_all), show_all=show_all, can_create=can_create)


@app.route("/api/servers/resources")
@login_required
def api_all_resources():
    u = current_user()
    srvs = visible_servers(u, request.args.get("all") == "1")
    res = resources_many(srvs)
    return jsonify({s["short"]: res[s["id"]] for s in srvs})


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
        elif a == "key" and not (u["root_admin"] or (get_setting("allow_api_keys", "1") == "1" and plan_limits(u)["can_api"])):
            flash("API access is not included in your plan.", "danger")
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
    return render_template("account.html", keys=keys, acts=acts, totp_new=tn, totp_uri=uri, meters=usage_meters(u),
                           plan=plan_limits(u), can_api=bool(u["root_admin"] or (get_setting("allow_api_keys", "1") == "1"
                                                                                 and plan_limits(u)["can_api"])))


# ----------------------------------------------------------------------------------------------
# CLIENT: SERVER PAGES
# ----------------------------------------------------------------------------------------------
def spage(tpl, ident, perm=None, tab="", **kw):
    srv, perms = get_srv(ident, perm)
    return render_template(tpl, srv=srv, perms=perms, tab=tab, **kw)


@app.route("/server/<ident>")
@login_required
def server_console(ident):
    srv, perms = get_srv(ident)
    return render_template("terminal.html" if srv["pty"] else "console.html", srv=srv, perms=perms, tab="console")


@app.route("/server/<ident>/files")
@login_required
def server_files(ident):
    return spage("files.html", ident, "files", "files")


@app.route("/server/<ident>/schedules", methods=["GET", "POST"])
@login_required
def server_schedules(ident):
    srv, perms = get_srv(ident, "schedules")
    if not feature_allowed(srv, "can_schedules"):
        abort(403, "Your plan does not include schedules.")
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
    if not feature_allowed(srv, "can_backups"):
        abort(403, "Your plan does not include backups.")
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "create":
            ok, msg = backup_create_any(srv, f.get("name") or None)
            flash("Backup created." if ok else msg, "success" if ok else "danger")
            log_activity("backup:create", srv["id"])
            if ok:
                notify(srv, "\U0001F4BE Backup created.")
        else:
            b = q("select * from backups where id=? and server_id=?", (f.get("id"), srv["id"]), one=True)
            if b and a == "delete":
                backup_delete_any(srv, b)
                x("delete from backups where id=?", (b["id"],))
            elif b and a == "restore":
                if state_any(srv) != "offline":
                    flash("Stop the server before restoring a backup.", "danger")
                else:
                    ok, msg = backup_restore_any(srv, b)
                    flash("Backup restored." if ok else msg, "success" if ok else "danger")
                    log_activity("backup:restore", srv["id"])
        return redirect("/server/%s/backups" % ident)
    return render_template("backups.html", srv=srv, perms=perms, tab="backups",
                           rows=q("select * from backups where server_id=? order by id desc", (srv["id"],)))


@app.route("/server/<ident>/backups/<int:bid>/download")
@login_required
def backup_download(ident, bid):
    srv, _ = get_srv(ident, "backups")
    b = q("select * from backups where id=? and server_id=?", (bid, srv["id"]), one=True) or abort(404)
    fname = re.sub(r"[^\w.-]+", "_", b["name"]) + ".zip"
    if srv["node_local"]:
        return send_file(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip"), as_attachment=True, download_name=fname)
    node = node_row(srv["node_id"])
    try:
        c, r = node_http(node, "GET", "/api/node/backup/download?uuid=" + urllib.parse.quote(b["uuid"]), timeout=120)
    except Exception as e:
        abort(400, "Node unreachable: %s" % e)
    if r.status != 200:
        c.close()
        abort(404, "Backup file not found on the node.")

    def gen():
        try:
            while True:
                chunk = r.read(65536)
                if not chunk:
                    break
                yield chunk
        finally:
            c.close()
    resp = Response(gen(), mimetype="application/zip")
    resp.headers["Content-Disposition"] = 'attachment; filename="%s"' % fname
    return resp


@app.route("/server/<ident>/users", methods=["GET", "POST"])
@login_required
def server_users(ident):
    srv, perms = get_srv(ident, "owner")
    if not feature_allowed(srv, "can_subusers"):
        abort(403, "Your plan does not include additional users.")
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
            if state_any(srv) != "offline":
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
            if state_any(srv) != "offline":
                flash("Stop the server before reinstalling.", "danger")
            else:
                threading.Thread(target=install_any, args=(srv,), daemon=True).start()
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
    if act in ("start", "restart"):
        blocked = power_blocked(srv)
        if blocked:
            return jsonify(ok=False, msg=blocked)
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
    rel = request.form.get("path", "/")
    base = spath(srv, rel)
    if not os.path.isdir(base):
        abort(404)
    for f in request.files.getlist("files"):
        name = (f.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
        if name in ("", ".", ".."):
            continue
        target = os.path.join(base, name)
        if os.path.islink(target):
            abort(403, "Refusing to overwrite a symbolic link.")
        if os.path.isdir(target):
            abort(400, "A folder already exists with that name.")
        f.save(target)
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
    lim = (srv["disk"] or 0) * 1048576
    remaining = max(0, lim - dir_size(server_dir(srv))) if lim else None
    try:
        with zipfile.ZipFile(p) as z:
            safe_extract_zip(z, dest, remaining)
    except (ValueError, zipfile.BadZipFile, OSError) as e:
        abort(400, "Archive could not be safely extracted: %s" % e)
    DISK_CACHE.pop(srv["id"], None)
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
            uid = x("insert into users(uuid,username,email,first_name,last_name,password,root_admin,created,plan_id)"
                    " values(?,?,?,?,?,?,?,?,?)",
                    (str(uuid.uuid4()), f["username"].strip(), f["email"].strip().lower(), f["first_name"], f["last_name"],
                     generate_password_hash(f["password"]), 1 if f.get("root_admin") else 0, now(),
                     int(f["plan_id"]) if f.get("plan_id") else default_plan_id()))
            flash("User created.", "success")
        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "danger")
        return redirect("/admin/users")
    s_ = request.args.get("q", "")
    rows = q("select u.*, p.name plan, (select count(*) from servers where owner_id=u.id) sc from users u "
             "left join plans p on p.id=u.plan_id where username like ? or email like ? order by id",
             ("%" + s_ + "%", "%" + s_ + "%"))
    return render_template("a_users.html", rows=rows, nav="users", search=s_, plans=q("select * from plans"))


OVERRIDE_KEYS = ("max_servers", "max_memory", "max_cpu", "max_disk", "max_backups", "bandwidth_gb")


@app.route("/admin/users/<int:uid>", methods=["GET", "POST"])
@admin_required
def admin_user(uid):
    u = q("select * from users where id=?", (uid,), one=True) or abort(404)
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "delete":
            if u["id"] == current_user()["id"]:
                flash("You cannot delete yourself.", "danger")
            elif q("select 1 from servers where owner_id=?", (uid,)):
                flash("User still owns servers.", "danger")
            else:
                x("delete from users where id=?", (uid,))
                return redirect("/admin/users")
        elif a == "approve":
            x("update users set approved=1 where id=?", (uid,))
            flash("User approved.", "success")
        else:
            ov = {k: int(f["ov_" + k]) for k in OVERRIDE_KEYS if f.get("ov_" + k, "").strip() != ""}
            x("update users set username=?, email=?, first_name=?, last_name=?, root_admin=?, plan_id=?, plan_expires=?,"
              " disabled=?, approved=?, overrides=? where id=?",
              (f["username"], f["email"].lower(), f["first_name"], f["last_name"], 1 if f.get("root_admin") else 0,
               int(f["plan_id"]) if f.get("plan_id") else None, f.get("plan_expires") or None,
               1 if f.get("disabled") else 0, 1 if f.get("approved") else 0, json.dumps(ov), uid))
            if f.get("password"):
                x("update users set password=? where id=?", (generate_password_hash(f["password"]), uid))
            flash("User updated.", "success")
        return redirect("/admin/users/%d" % uid)
    svs = q("select * from servers where owner_id=?", (uid,))
    try:
        ov = json.loads(u["overrides"] or "{}")
    except ValueError:
        ov = {}
    return render_template("a_user.html", u=u, svs=svs, nav="users", plans=q("select * from plans"), ov=ov,
                           usage=user_alloc(uid), lim=plan_limits(u))


def parse_ids(f, prefix, all_key):
    if f.get(all_key):
        return "*"
    return json.dumps([int(k[len(prefix):]) for k in f if k.startswith(prefix)])


@app.route("/admin/plans", methods=["GET", "POST"])
@admin_required
def admin_plans():
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "create":
            try:
                pid = x("insert into plans(name,description) values(?,?)", (f["name"].strip(), f.get("description", "")))
                return redirect("/admin/plans/%d" % pid)
            except sqlite3.IntegrityError:
                flash("A plan with that name exists.", "danger")
        elif a == "default":
            set_setting("default_plan", f["id"])
            flash("Default plan changed.", "success")
        elif a == "delete":
            if q("select 1 from users where plan_id=?", (f["id"],)) or get_setting("default_plan") == f["id"]:
                flash("That plan is in use (or is the default plan).", "danger")
            else:
                x("delete from plans where id=?", (f["id"],))
        return redirect("/admin/plans")
    rows = q("select p.*, (select count(*) from users where plan_id=p.id) uc from plans p order by id")
    return render_template("a_plans.html", rows=rows, default=get_setting("default_plan"), nav="plans")


@app.route("/admin/plans/<int:pid>", methods=["GET", "POST"])
@admin_required
def admin_plan(pid):
    p = q("select * from plans where id=?", (pid,), one=True) or abort(404)
    if request.method == "POST":
        f = request.form
        ints = {k: int(f.get(k) or 0) for k in ("max_servers", "max_memory", "max_cpu", "max_disk", "max_backups", "bandwidth_gb")}
        flags = {k: 1 if f.get(k) else 0 for k in ("can_create", "can_playit", "can_api", "can_subusers", "can_schedules",
                                                  "can_backups", "meter")}
        vals = dict(ints, **flags)
        vals.update(name=f["name"].strip(), description=f.get("description", ""), price=f.get("price", ""),
                    allowed_eggs=parse_ids(f, "egg_", "all_eggs"), allowed_nodes=parse_ids(f, "node_", "all_nodes"))
        try:
            x("update plans set %s where id=?" % ",".join(k + "=?" for k in vals), list(vals.values()) + [pid])
            flash("Plan saved.", "success")
        except sqlite3.IntegrityError:
            flash("A plan with that name exists.", "danger")
        return redirect("/admin/plans/%d" % pid)
    eggs = q("select e.id, e.name, n.name nest from eggs e join nests n on n.id=e.nest_id order by n.name, e.name")
    ae = p["allowed_eggs"] or "*"
    an = p["allowed_nodes"] or "*"
    return render_template("a_plan.html", p=p, eggs=eggs, nodes=q("select * from nodes"), nav="plans",
                           all_eggs=(ae == "*"), sel_eggs=([] if ae == "*" else json.loads(ae)),
                           all_nodes=(an == "*"), sel_nodes=([] if an == "*" else json.loads(an)))


@app.route("/admin/api", methods=["GET", "POST"])
@admin_required
def admin_api():
    if request.method == "POST":
        f = request.form
        if f.get("action") == "create":
            tok = "ptla_" + secrets.token_urlsafe(32)
            x("insert into api_keys(user_id,identifier,token_hash,memo,created,kind) values(?,?,?,?,?,'application')",
              (current_user()["id"], tok[:16], sha(tok), f.get("memo", ""), now()))
            flash("Application key created. Copy it now, it will not be shown again: " + tok, "success")
        elif f.get("action") == "delete":
            x("delete from api_keys where id=?", (f["id"],))
        return redirect("/admin/api")
    keys = q("select k.*, u.username from api_keys k join users u on u.id=k.user_id order by k.id desc")
    return render_template("a_api.html", keys=keys, nav="api")


@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    checks = ("allow_login", "allow_register", "registration_approval", "allow_user_create", "allow_api_keys",
              "enforce_memory", "enforce_disk", "enforce_cpu")
    if request.method == "POST":
        f = request.form
        set_setting("name", f["name"].strip() or PANEL_NAME)
        if re.match(r"^#[0-9a-fA-F]{6}$", f.get("accent", "")):
            set_setting("accent", f["accent"])
        for k in checks:
            set_setting(k, "1" if f.get(k) else "0")
        for k in ("motd", "maintenance_message", "user_port_range", "playit_cmd", "playit_url"):
            set_setting(k, f.get(k, "").strip())
        for k, d in (("mem_grace", 30), ("api_rate_limit", 120)):
            try:
                set_setting(k, str(max(0, int(f.get(k, d)))))
            except ValueError:
                pass
        if f.get("default_plan"):
            set_setting("default_plan", f["default_plan"])
        flash("Settings saved.", "success")
        return redirect("/admin/settings")
    v = {k: get_setting(k, "1" if k in ("allow_login", "allow_user_create", "allow_api_keys") else "0") == "1" for k in checks}
    return render_template("a_settings.html", nav="settings", v=v, plans=q("select * from plans"),
                           default_plan=get_setting("default_plan"), accent=get_setting("accent", "#2f89fc"),
                           grace=get_setting("mem_grace", "30"), rate=get_setting("api_rate_limit", "120"),
                           motd=get_setting("motd", ""), maint=get_setting("maintenance_message", ""),
                           ports=get_setting("user_port_range", "25565-25600"), playit_cmd=get_setting("playit_cmd", ""),
                           playit_url=get_setting("playit_url", ""))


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
        x("insert into nodes(name,location_id,fqdn,memory,disk,created,is_local,daemon_port,token,scheme)"
          " values(?,?,?,?,?,?,?,?,?,?)",
          (f["name"], f["location_id"], f["fqdn"], int(f["memory"]), int(f["disk"]), now(),
           1 if f.get("is_local") else 0, int(f.get("daemon_port") or 8081), secrets.token_urlsafe(24),
           f.get("scheme", "http")))
        flash("Node created. Open it to get the daemon setup command.", "success")
        return redirect("/admin/nodes")
    rows = [dict(r) for r in q("""select n.*, l.short loc, (select count(*) from servers where node_id=n.id) sc,
                (select coalesce(sum(memory),0) from servers where node_id=n.id) mem_used,
                (select coalesce(sum(disk),0) from servers where node_id=n.id) disk_used
                from nodes n join locations l on l.id=n.location_id""")]
    for r in rows:
        st = NODE_STATUS.get(r["id"])
        r["status"] = "local" if r["is_local"] else ("online" if st and st["ok"] else ("offline" if st else "unknown"))
    return render_template("a_nodes.html", rows=rows, locs=q("select * from locations"), nav="nodes")


@app.route("/admin/nodes/<int:nid>", methods=["GET", "POST"])
@admin_required
def admin_node(nid):
    n = q("select * from nodes where id=?", (nid,), one=True) or abort(404)
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "save":
            x("update nodes set name=?, fqdn=?, memory=?, disk=?, daemon_port=?, scheme=?, is_local=? where id=?",
              (f["name"], f["fqdn"], int(f["memory"]), int(f["disk"]), int(f.get("daemon_port") or 8081),
               f.get("scheme", "http"), 1 if f.get("is_local") else 0, nid))
            for k in [k for k in SYNCED if k[0] == nid]:
                SYNCED.pop(k, None)
            NODE_DOWN.pop(nid, None)
            flash("Node saved.", "success")
        elif a == "regen":
            x("update nodes set token=? where id=?", (secrets.token_urlsafe(24), nid))
            NODE_DOWN.pop(nid, None)
            flash("New token generated. Restart the daemon with the new token.", "success")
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
    info = err = None
    if not n["is_local"]:
        st, j = node_json(n, "GET", "/api/node/ping", timeout=4)
        NODE_STATUS[nid] = dict(ok=(st == 200 and bool(j.get("ok"))), t=time.time())
        if st == 200:
            info = j
        else:
            err = j.get("error", "HTTP %s" % st)
    cmd = "python panel.py --node --token %s --port %s" % (n["token"], n["daemon_port"])
    if n["scheme"] == "https":
        cmd += " --cert fullchain.pem --key privkey.pem"
    return render_template("a_node.html", n=n, al=al, info=info, err=err, cmd=cmd, nav="nodes")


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
            x("update eggs set pty=? where id=?", (1 if f.get("pty") else 0, eid))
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
    res = resources_many([full_server(r["id"]) for r in rows])
    for r in rows:
        r["state"] = res[r["id"]]["state"]
    return render_template("a_servers.html", rows=rows, nav="servers")


@app.route("/admin/servers/new", methods=["GET", "POST"])
@admin_required
def admin_server_new():
    if request.method == "POST":
        f = request.form
        egg = q("select * from eggs where id=?", (f["egg_id"],), one=True)
        node = f["node_id"]
        port = int(f["port"])
        nrow = node_row(node)
        used = q("select coalesce(sum(memory),0) m, coalesce(sum(disk),0) d from servers where node_id=?", (node,), one=True)
        if used["m"] + int(f["memory"]) > nrow["memory"] or used["d"] + int(f["disk"]) > nrow["disk"]:
            flash("Not enough free capacity on node %s (memory %d/%d MB used, disk %d/%d MB used). Raise the node's "
                  "limits or lower this server's." % (nrow["name"], used["m"], nrow["memory"], used["d"], nrow["disk"]), "danger")
            return redirect("/admin/servers/new")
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
        if node_row(node)["is_local"]:
            os.makedirs(os.path.join(SERVERS_DIR, uid_), exist_ok=True)
        threading.Thread(target=install_any, args=(full_server(sid),), daemon=True).start()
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
            x("update servers set memory=?, cpu=?, disk=?, backup_limit=?, alloc_limit=?, metered=? where id=?",
              (int(f["memory"]), int(f["cpu"]), int(f["disk"]), int(f["backup_limit"]), int(f.get("alloc_limit", 3)),
               1 if f.get("metered") else 0, sid))
        elif a == "startup":
            x("update servers set startup=?, image=? where id=?", (f["startup"], f["image"], sid))
        elif a == "suspend":
            x("update servers set suspended=1 where id=?", (sid,))
            power_any(srv, "kill")
        elif a == "unsuspend":
            x("update servers set suspended=0 where id=?", (sid,))
        elif a == "reinstall":
            if state_any(srv) == "offline":
                threading.Thread(target=install_any, args=(srv,), daemon=True).start()
        elif a == "delete":
            if not delete_any(srv):
                flash("The node was unreachable - its files were left on the node and can be removed by hand.", "danger")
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
                           state=state_any(srv))


# ----------------------------------------------------------------------------------------------
# TEMPLATES
# ----------------------------------------------------------------------------------------------
# ----------------------------------------------------------------------------------------------
# MULTI-NODE: daemon client, spec sync, transparent proxy, dispatch helpers
# ----------------------------------------------------------------------------------------------
NODE_STATUS = {}
NODE_DOWN = {}
SYNCED = {}


def node_row(nid):
    return q("select * from nodes where id=?", (nid,), one=True)


def node_http(node, method, path, body=None, headers=None, timeout=30):
    """Open a request to a node daemon. Returns (connection, response); caller closes the connection."""
    if time.time() - NODE_DOWN.get(node["id"], 0) < 4:
        raise ConnectionError("node was unreachable a moment ago")
    cls = http.client.HTTPSConnection if (node["scheme"] or "http") == "https" else http.client.HTTPConnection
    c = cls(node["fqdn"], int(node["daemon_port"] or 8081), timeout=timeout)
    h = {"X-Node-Token": node["token"] or ""}
    h.update(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    try:
        c.request(method, path, body=body, headers=h)
        return c, c.getresponse()
    except Exception:
        c.close()
        NODE_DOWN[node["id"]] = time.time()
        raise


def node_json(node, method, path, body=None, timeout=30):
    try:
        c, r = node_http(node, method, path, body, timeout=timeout)
        try:
            data = r.read()
        finally:
            c.close()
        try:
            return r.status, json.loads(data.decode() or "{}")
        except ValueError:
            return r.status, {"error": data.decode("utf-8", "replace")[:200]}
    except Exception as e:
        return 0, {"error": "Node unreachable: %s" % e}


def build_spec(sid):
    sv = q("select * from servers where id=?", (sid,), one=True)
    if not sv:
        return None
    node = dict(node_row(sv["node_id"]))
    node.pop("token", None)
    node["is_local"] = 1
    return dict(
        server=dict(sv), node=node, egg=dict(q("select * from eggs where id=?", (sv["egg_id"],), one=True)),
        allocations=[dict(r) for r in q("select * from allocations where server_id=? or id=?", (sid, sv["allocation_id"]))],
        variables=[dict(r) for r in q("select * from egg_variables where egg_id=?", (sv["egg_id"],))],
        server_variables=[dict(r) for r in q("select * from server_variables where server_id=?", (sid,))],
        settings=dict(enforce_memory=get_setting("enforce_memory", "0"), mem_grace=get_setting("mem_grace", "30"),
                      playit_cmd=get_setting("playit_cmd", ""), playit_url=get_setting("playit_url", "")))


def ensure_synced(srv, force=False):
    """Push the server's definition to its node daemon when it changed (cheap: hash compare)."""
    node = node_row(srv["node_id"])
    spec = build_spec(srv["id"])
    if not node or not spec:
        return False
    h = hashlib.sha1(json.dumps(spec, sort_keys=True, default=str).encode()).hexdigest()
    key = (node["id"], srv["id"])
    if not force and SYNCED.get(key) == h:
        return True
    st, _ = node_json(node, "POST", "/api/node/sync", spec, timeout=8)
    if st == 200:
        SYNCED[key] = h
        return True
    return False


def srv_call(srv, method, sub, body=None, timeout=30):
    node = node_row(srv["node_id"])
    if not ensure_synced(srv):
        return 0, {"error": "Node '%s' is unreachable." % node["name"]}
    return node_json(node, method, "/api/server/%s/%s" % (srv["short"], sub), body, timeout)


def offline_res(s):
    return dict(state="offline", cpu=0, mem=0, mem_limit=(s["memory"] or 0) * 1048576, disk=0,
                disk_limit=(s["disk"] or 0) * 1048576, uptime=0, installed=bool(s["installed"]), src="none",
                node_offline=True)


def resources_many(srvs):
    out = {}
    by_node = collections.defaultdict(list)
    for s in srvs:
        if s["node_local"]:
            out[s["id"]] = resources(s)
        else:
            by_node[s["node_id"]].append(s)
    for nid, lst in by_node.items():
        node = node_row(nid)
        synced = all([ensure_synced(s) for s in lst])
        st, j = node_json(node, "POST", "/api/node/resources", {"ids": [s["id"] for s in lst]}, timeout=6) if synced else (0, {})
        for s in lst:
            r = j.get(str(s["id"])) if st == 200 else None
            if r is None:
                r = offline_res(s)
            elif r.get("installed") and not s["installed"]:
                x("update servers set installed=1 where id=?", (s["id"],))
            out[s["id"]] = r
    return out


def res_any(srv):
    return resources_many([srv])[srv["id"]]


def state_any(srv):
    return res_any(srv)["state"]


def power_any(srv, action):
    if srv["node_local"]:
        sid = srv["id"]
        if action == "start":
            return start_server(sid)
        if action == "stop":
            return stop_server(sid)
        if action == "restart":
            restart_server(sid)
            return True, "ok"
        if action == "kill":
            return stop_server(sid, kill=True)
        return False, "bad action"
    st, j = srv_call(srv, "POST", "power", {"action": action})
    return (st == 200 and bool(j.get("ok"))), (j.get("msg") or j.get("error") or "")


def command_any(srv, text):
    if srv["node_local"]:
        return send_command(srv["id"], text)
    st, j = srv_call(srv, "POST", "command", {"command": text})
    return st == 200 and bool(j.get("ok"))


def install_any(srv):
    if srv["node_local"]:
        return install_server(srv["id"])
    return srv_call(srv, "POST", "install", {"action": "retry"})


def playit_stop_any(srv):
    if srv["node_local"]:
        return playit_stop(srv["id"])
    st, j = srv_call(srv, "POST", "playit/stop", {})
    return st == 200, j.get("msg", "")


def delete_any(srv):
    if srv["node_local"]:
        stop_server(srv["id"], kill=True)
        playit_stop(srv["id"])
        time.sleep(0.5)
        shutil.rmtree(server_dir(srv), ignore_errors=True)
        for b in q("select * from backups where server_id=?", (srv["id"],)):
            try:
                os.remove(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip"))
            except OSError:
                pass
        return True
    node = node_row(srv["node_id"])
    if not ensure_synced(srv):
        return False
    st, _ = node_json(node, "POST", "/api/node/delete", {"id": srv["id"]}, timeout=60)
    return st == 200


def backup_create_any(srv, name=None):
    if srv["node_local"]:
        return create_backup(srv, name)
    cnt = q("select count(*) c from backups where server_id=?", (srv["id"],), one=True)["c"]
    if srv["backup_limit"] is not None and cnt >= srv["backup_limit"]:
        return False, "Backup limit reached (%d)." % srv["backup_limit"]
    name = name or "Backup at " + now()
    node = node_row(srv["node_id"])
    if not ensure_synced(srv):
        return False, "Node is unreachable."
    st, j = node_json(node, "POST", "/api/node/backup/create", {"id": srv["id"], "name": name}, timeout=900)
    if st == 200 and j.get("ok"):
        x("insert into backups(server_id,uuid,name,size,created) values(?,?,?,?,?)",
          (srv["id"], j["uuid"], name, j.get("size", 0), now()))
        return True, j["uuid"]
    return False, j.get("error", "Backup failed.")


def backup_restore_any(srv, b):
    if srv["node_local"]:
        try:
            restore_backup(srv, b)
            DISK_CACHE.pop(srv["id"], None)
            return True, "ok"
        except (OSError, ValueError, zipfile.BadZipFile) as e:
            return False, "Backup restore failed: %s" % e
    node = node_row(srv["node_id"])
    st, j = node_json(node, "POST", "/api/node/backup/restore", {"id": srv["id"], "uuid": b["uuid"]}, timeout=900)
    return (st == 200 and bool(j.get("ok"))), j.get("error", "Restore failed.")


def backup_delete_any(srv, b):
    if srv["node_local"]:
        try:
            os.remove(os.path.join(BACKUPS_DIR, b["uuid"] + ".zip"))
        except OSError:
            pass
        return
    node_json(node_row(srv["node_id"]), "POST", "/api/node/backup/delete", {"uuid": b["uuid"]}, timeout=30)


def perm_for(sub, method):
    if sub.startswith("files"):
        return "files"
    if sub in ("command", "power", "stdin") or sub.startswith("term/"):
        return "control"
    if sub == "playit/status":
        return None
    if sub.startswith("install") or sub.startswith("playit"):
        return "settings"
    return None


@app.before_request
def remote_proxy():
    """For servers on a remote node, forward every /api/server/<id>/... call to that node's daemon."""
    if NODE_MODE:
        return None
    m = re.match(r"^/api/(?:server|client/servers)/([^/]+)/(.+)$", request.path)
    if not m:
        return None
    u = check_user()
    if not u:
        code, msg = getattr(g, "_api_error", (401, "Unauthenticated"))
        return jsonify(error=msg), code
    row = q("select node_id from servers where short=? or uuid=?", (m.group(1), m.group(1)), one=True)
    if not row:
        return None
    node = node_row(row["node_id"])
    if not node or node["is_local"]:
        return None
    srv, _perms = get_srv(m.group(1), perm_for(m.group(2), request.method))
    sub = m.group(2)
    if sub.startswith("playit") and not feature_allowed(srv, "can_playit"):
        return jsonify(error="Your plan does not include playit.gg."), 403
    if sub == "power" and request.method == "POST":
        if (request.get_json(silent=True) or {}).get("action") in ("start", "restart"):
            msg = power_blocked(srv)
            if msg:
                return jsonify(ok=False, msg=msg)
    return proxy_to_node(node, srv, sub)


def proxy_to_node(node, srv, sub):
    ensure_synced(srv)
    path = "/api/server/%s/%s" % (srv["short"], sub) + ("?" + request.query_string.decode() if request.query_string else "")
    hdrs = {}
    body = None
    retryable = True
    if request.mimetype == "multipart/form-data":
        hdrs["Content-Type"] = request.headers["Content-Type"]
        hdrs["Content-Length"] = str(request.content_length or 0)
        body = request.stream
        retryable = False
    elif request.method != "GET":
        hdrs["Content-Type"] = request.headers.get("Content-Type", "application/json")
        body = request.get_data()
    try:
        c, r = node_http(node, request.method, path, body, hdrs, timeout=120)
        if r.status == 404 and retryable:
            r.read()
            c.close()
            ensure_synced(srv, force=True)
            c, r = node_http(node, request.method, path, body, hdrs, timeout=120)
    except Exception as e:
        return jsonify(error="Node '%s' is unreachable: %s" % (node["name"], e)), 502
    ctype = r.getheader("Content-Type", "application/json")
    if ctype.startswith("application/json"):
        data = r.read()
        c.close()
        proxy_side_effects(srv, sub, r.status, data)
        resp = Response(data, status=r.status, content_type=ctype)
    else:
        def gen():
            try:
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    yield chunk
            finally:
                c.close()
        resp = Response(gen(), status=r.status, content_type=ctype)
        for k in ("Content-Disposition", "Content-Length"):
            if r.getheader(k):
                resp.headers[k] = r.getheader(k)
    if request.method != "GET" and r.status < 400:
        act = (request.get_json(silent=True) or {}).get("action", "") if request.mimetype != "multipart/form-data" else ""
        log_activity("%s%s" % (sub.split("/")[0] + (":" + act if act else ""), "" if not sub.startswith("files/") else ":" + sub[6:]), srv["id"])
    return resp


def proxy_side_effects(srv, sub, status, data):
    """Mirror a few daemon-side facts back into the panel database."""
    try:
        j = json.loads(data.decode() or "{}")
    except ValueError:
        return
    if status != 200:
        return
    if sub == "console" and j.get("res", {}).get("installed") and not srv["installed"]:
        x("update servers set installed=1 where id=?", (srv["id"],))
    elif sub == "playit/status" and j.get("address") and j["address"] != srv["playit_address"]:
        x("update servers set playit_address=? where id=?", (j["address"], srv["id"]))
    elif sub == "install" and request.method == "POST" and (request.get_json(silent=True) or {}).get("action") == "skip":
        x("update servers set installed=1 where id=?", (srv["id"],))


def node_monitor_loop():
    while True:
        try:
            for n in q("select * from nodes where is_local=0"):
                st, j = node_json(n, "GET", "/api/node/ping", timeout=4)
                NODE_STATUS[n["id"]] = dict(ok=(st == 200 and bool(j.get("ok"))), t=time.time())
                if st == 200:
                    pend = [full_server(r["id"]) for r in q("select id from servers where node_id=? and installed=0", (n["id"],))]
                    if pend:
                        resources_many(pend)
        except Exception as e:
            print("node monitor error:", e)
        time.sleep(10)


# ---- daemon-side endpoints (only active with --node) -----------------------------------------
def node_only(f):
    @functools.wraps(f)
    def w(*a, **kw):
        if not NODE_MODE:
            abort(404)
        if not current_user():
            abort(403)
        return f(*a, **kw)
    return w


@app.route("/api/node/ping")
@node_only
def node_ping():
    return jsonify(ok=True, version=VERSION, stats=system_stats(), psutil=bool(psutil), docker=USE_DOCKER,
                   platform=sys.platform, python=sys.version.split()[0], servers=len(PROCS))


@app.route("/api/node/sync", methods=["POST"])
@node_only
def node_sync():
    d = request.get_json(force=True)
    c = conn()
    try:
        def cols(t):
            return {r["name"] for r in c.execute("pragma table_info(%s)" % t)}

        def upsert(t, row, keep=()):
            allowed = cols(t)
            row = {k: v for k, v in row.items() if k in allowed}
            if c.execute("select 1 from %s where id=?" % t, (row["id"],)).fetchone():
                upd = [k for k in row if k != "id" and k not in keep]
                if upd:
                    c.execute("update %s set %s where id=?" % (t, ",".join(k + "=?" for k in upd)),
                              [row[k] for k in upd] + [row["id"]])
            else:
                c.execute("insert into %s(%s) values(%s)" % (t, ",".join(row), ",".join("?" * len(row))), list(row.values()))
        node = d["node"]
        node["is_local"] = 1
        upsert("nodes", node)
        egg = d["egg"]
        upsert("eggs", egg)
        c.execute("delete from egg_variables where egg_id=?", (egg["id"],))
        for v in d["variables"]:
            upsert("egg_variables", v)
        sid = d["server"]["id"]
        c.execute("update allocations set server_id=null where server_id=?", (sid,))
        for a in d["allocations"]:
            c.execute("delete from allocations where node_id=? and ip=? and port=? and id!=?", (a["node_id"], a["ip"], a["port"], a["id"]))
            upsert("allocations", a)
        upsert("servers", d["server"], keep=("installed", "playit_address"))
        c.execute("delete from server_variables where server_id=?", (sid,))
        for sv in d["server_variables"]:
            c.execute("insert or replace into server_variables(server_id,variable_id,value) values(?,?,?)",
                      (sv["server_id"], sv["variable_id"], sv["value"]))
        for k, v in (d.get("settings") or {}).items():
            c.execute("insert or replace into settings(key,value) values(?,?)", (k, str(v)))
        c.commit()
    finally:
        c.close()
    os.makedirs(os.path.join(SERVERS_DIR, d["server"]["uuid"]), exist_ok=True)
    DISK_CACHE.pop(sid, None)
    PLAYIT_CACHE.pop(sid, None)
    return jsonify(ok=True)


@app.route("/api/node/resources", methods=["POST"])
@node_only
def node_resources():
    out = {}
    for sid in (request.get_json(force=True).get("ids") or []):
        sv = full_server(int(sid))
        if sv:
            out[str(sid)] = resources(sv)
    return jsonify(out)


@app.route("/api/node/delete", methods=["POST"])
@node_only
def node_delete():
    sid = int(request.get_json(force=True)["id"])
    srv = full_server(sid)
    if srv:
        stop_server(sid, kill=True)
        playit_stop(sid)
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
    return jsonify(ok=True)


@app.route("/api/node/backup/create", methods=["POST"])
@node_only
def node_backup_create():
    d = request.get_json(force=True)
    srv = full_server(int(d["id"])) or abort(404)
    ok, res = create_backup(srv, d.get("name"))
    if not ok:
        return jsonify(ok=False, error=res)
    return jsonify(ok=True, uuid=res, size=os.path.getsize(os.path.join(BACKUPS_DIR, res + ".zip")))


@app.route("/api/node/backup/restore", methods=["POST"])
@node_only
def node_backup_restore():
    d = request.get_json(force=True)
    srv = full_server(int(d["id"])) or abort(404)
    if proc_of(srv["id"]).state != "offline":
        return jsonify(ok=False, error="Stop the server before restoring a backup.")
    b = q("select * from backups where uuid=? and server_id=?", (d["uuid"], srv["id"]), one=True)
    if not b:
        return jsonify(ok=False, error="Backup not found on the node.")
    try:
        restore_backup(srv, b)
        DISK_CACHE.pop(srv["id"], None)
        return jsonify(ok=True)
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        return jsonify(ok=False, error="Backup restore failed: %s" % e), 400


@app.route("/api/node/backup/delete", methods=["POST"])
@node_only
def node_backup_delete():
    u = request.get_json(force=True)["uuid"]
    if not re.match(r"^[0-9a-f-]{36}$", u):
        abort(400)
    try:
        os.remove(os.path.join(BACKUPS_DIR, u + ".zip"))
    except OSError:
        pass
    x("delete from backups where uuid=?", (u,))
    return jsonify(ok=True)


@app.route("/api/node/backup/download")
@node_only
def node_backup_download():
    u = request.args.get("uuid", "")
    if not re.match(r"^[0-9a-f-]{36}$", u):
        abort(400)
    p = os.path.join(BACKUPS_DIR, u + ".zip")
    if not os.path.exists(p):
        abort(404)
    return send_file(p, as_attachment=True)


# ----------------------------------------------------------------------------------------------
# PLAYIT.GG: managed tunnel agent + public address lookup (runs wherever the server runs)
# ----------------------------------------------------------------------------------------------
PLAYIT = {}
PLAYIT_CACHE = {}
BIN_DIR = os.path.join(DATA_DIR, "bin")
PLAYIT_BASE = "https://github.com/playit-cloud/playit-agent/releases/latest/download/"
PLAYIT_STYLES = ["secret-stdout", "secret", "path-stdout", "path", "env"]


def playit_asset():
    import platform
    m = platform.machine().lower()
    if os.name == "nt":
        return "playit-windows-x86_64.exe"
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "aarch64", "arm64": "aarch64", "armv7l": "armv7",
            "armv8l": "armv7", "i686": "i686", "i386": "i686"}.get(m)
    return ("playit-linux-" + arch) if (sys.platform.startswith("linux") and arch) else None


def playit_binary(log):
    p = os.environ.get("PLAYIT_BIN")
    if p and os.path.exists(p):
        return p
    asset = playit_asset()
    if not asset:
        raise RuntimeError("No playit build for this platform. Download playit manually and set PLAYIT_BIN=/path/to/playit")
    os.makedirs(BIN_DIR, exist_ok=True)
    dest = os.path.join(BIN_DIR, asset)
    if os.path.exists(dest) and os.path.getsize(dest) > 1000000:
        return dest
    url = get_setting("playit_url", "").strip() or PLAYIT_BASE + asset
    log("Downloading the playit agent from %s ..." % url)
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "PyDactyl"})
    with urllib.request.urlopen(req, timeout=90) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f)
    os.replace(tmp, dest)
    if os.name != "nt":
        os.chmod(dest, 0o755)
    log("Downloaded %s." % human(os.path.getsize(dest)))
    return dest


def _playit_cmd(style, binp, secret, sfile):
    return {"secret-stdout": [binp, "--secret", secret, "--stdout"], "secret": [binp, "--secret", secret],
            "path-stdout": [binp, "--secret-path", sfile, "--stdout"], "path": [binp, "--secret-path", sfile],
            "env": [binp]}[style]


def _playit_run(sid, secret, ent):
    def log(m):
        ent["buf"].append(m.replace(secret, "***") if secret else m)
    try:
        binp = playit_binary(log)
        cwd = os.path.join(DATA_DIR, "playit", str(sid))
        os.makedirs(cwd, exist_ok=True)
        sfile = os.path.join(cwd, "secret.txt")
        with open(sfile, "w") as f:
            f.write(secret)
        if os.name != "nt":
            os.chmod(sfile, 0o600)
        env = dict(os.environ)
        env["SECRET_KEY"] = secret
        env["SECRET_KEY_FILE"] = sfile
        custom = get_setting("playit_cmd", "").strip()
        tries = []
        if custom:
            c = custom.replace("{bin}", binp).replace("{secret_file}", sfile).replace("{secret}", secret)
            tries.append(("custom", shlex.split(c, posix=(os.name != "nt"))))
        else:
            saved = get_setting("playit_style", "")
            order = ([saved] if saved in PLAYIT_STYLES else []) + [t for t in PLAYIT_STYLES if t != saved]
            tries = [(t, _playit_cmd(t, binp, secret, sfile)) for t in order]
        for style, cmd in tries:
            if ent["stopping"]:
                return
            log("Starting agent (%s)..." % style)
            kw = {"creationflags": 0x08000000} if os.name == "nt" else {"start_new_session": True}
            p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, **kw)
            ent["p"] = p

            def pump(pp=p):
                for raw in iter(pp.stdout.readline, b""):
                    line = ANSI_RE.sub("", raw.decode("utf-8", "replace").rstrip())
                    if line.strip():
                        log(line)
            threading.Thread(target=pump, daemon=True).start()
            time.sleep(6)
            if p.poll() is None:
                if style != "custom":
                    set_setting("playit_style", style)
                log("Agent is running. Tunnels appear below once connected.")
                return
            log("That launch style exited with code %s; trying another..." % p.returncode)
        ent["err"] = "The playit agent would not start. See the log above, or set a custom command in Admin > Settings."
    except Exception as e:
        ent["err"] = "playit: %s" % e
        log("ERROR: %s" % e)
    finally:
        ent["busy"] = False


def playit_start(srv):
    sid = srv["id"]
    secret = (srv["playit_secret"] or "").strip()
    if not secret:
        return False, "Save your playit secret key first."
    ent = PLAYIT.get(sid)
    if ent and (ent.get("busy") or (ent["p"] and ent["p"].poll() is None)):
        return True, "The agent is already running."
    ent = PLAYIT[sid] = dict(p=None, buf=collections.deque(maxlen=300), busy=True, stopping=False, err=None)
    threading.Thread(target=_playit_run, args=(sid, secret, ent), daemon=True).start()
    return True, "Starting the playit agent (the first start downloads it)..."


def playit_stop(sid):
    ent = PLAYIT.get(sid)
    if not ent:
        return True, "The agent is not running."
    ent["stopping"] = True
    p = ent.get("p")
    if p and p.poll() is None:
        try:
            p.terminate()
            p.wait(timeout=5)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
        ent["buf"].append("[panel] agent stopped")
    return True, "Agent stopped."


def playit_api(secret, path, body=None, timeout=15):
    last = {"status": "error", "data": "no response"}
    for prefix in ("/v1", ""):
        req = urllib.request.Request("https://api.playit.gg" + prefix + path, data=json.dumps(body or {}).encode(),
                                     method="POST", headers={"Authorization": "Agent-Key " + secret,
                                                             "Content-Type": "application/json", "User-Agent": "PyDactyl"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                j = json.loads(raw)
            except ValueError:
                j = {"status": "error", "data": "HTTP %s %s" % (e.code, raw[:120])}
            if e.code == 404:
                last = j
                continue
            return j
        except Exception as e:
            last = {"status": "error", "data": str(e)}
    return last


def playit_tunnels(secret):
    j = playit_api(secret, "/agents/rundata")
    if isinstance(j, dict) and j.get("status") == "success":
        return list((j.get("data") or {}).get("tunnels") or []), None
    d = j.get("data") if isinstance(j, dict) else None
    return [], "playit API: %s" % (json.dumps(d)[:200] if d is not None else "unexpected response")


def tunnel_addr(t):
    if t.get("display_address"):
        return t["display_address"]
    port = t.get("port_start") or (t.get("port") or {}).get("from")
    if t.get("assigned_srv"):
        return t["assigned_srv"]
    dom = t.get("custom_domain") or t.get("assigned_domain")
    if dom:
        return "%s:%s" % (dom, port) if port else dom
    return None


def playit_status(srv):
    sid = srv["id"]
    secret = (srv["playit_secret"] or "").strip()
    ent = PLAYIT.get(sid)
    out = dict(configured=bool(secret), running=bool(ent and ent["p"] and ent["p"].poll() is None),
               starting=bool(ent and ent.get("busy")), logs=list(ent["buf"])[-60:] if ent else [],
               address=srv["playit_address"], tunnels=[], error=(ent or {}).get("err"), api_error=None, port=srv["port"])
    if not secret:
        return out
    c = PLAYIT_CACHE.get(sid)
    if c and time.time() - c[0] < 10:
        tunnels, err = c[1], c[2]
    else:
        tunnels, err = playit_tunnels(secret)
        PLAYIT_CACHE[sid] = (time.time(), tunnels, err)
    out["api_error"] = err
    rows = [dict(name=t.get("name") or t.get("tunnel_type") or "tunnel", address=tunnel_addr(t),
                 local="%s:%s" % (t.get("local_ip") or "127.0.0.1", t.get("local_port")),
                 proto=t.get("port_type") or t.get("proto") or "", matched=(t.get("local_port") == srv["port"]),
                 disabled=bool(t.get("disabled"))) for t in tunnels]
    match = [r for r in rows if r["matched"] and r["address"]]
    pick = match[0] if match else (rows[0] if len(rows) == 1 and rows[0]["address"] else None)
    if pick:
        out["address"] = pick["address"]
        if pick["address"] != srv["playit_address"]:
            x("update servers set playit_address=? where id=?", (pick["address"], sid))
    out["tunnels"] = rows
    return out


def mc_ping(host, port, timeout=2.5):
    def varint(n):
        o = b""
        while True:
            b = n & 0x7F
            n >>= 7
            o += bytes([b | (0x80 if n else 0)])
            if not n:
                return o
    sk = socket.create_connection((host, port), timeout)
    try:
        sk.settimeout(timeout)
        hs = b"\x00" + varint(765) + varint(len(host)) + host.encode() + struct.pack(">H", port) + varint(1)
        sk.sendall(varint(len(hs)) + hs + b"\x01\x00")

        def rv():
            n = sh = 0
            while True:
                b = sk.recv(1)[0]
                n |= (b & 0x7F) << sh
                sh += 7
                if not b & 0x80:
                    return n
        rv()
        rv()
        ln = rv()
        data = b""
        while len(data) < ln:
            ch = sk.recv(ln - len(data))
            if not ch:
                break
            data += ch
        return json.loads(data.decode("utf-8", "replace"))
    finally:
        sk.close()


@app.route("/api/server/<ident>/mcstatus")
@login_required
def api_mcstatus(ident):
    srv, _ = get_srv(ident)
    host = "127.0.0.1" if srv["ip"] in ("0.0.0.0", "", None) else srv["ip"]
    try:
        d = mc_ping(host, int(srv["port"]))
        pl = d.get("players") or {}
        return jsonify(online=True, players_online=pl.get("online", 0), players_max=pl.get("max", 0),
                       version=(d.get("version") or {}).get("name", ""))
    except Exception as e:
        return jsonify(online=False, error=str(e))


@app.route("/api/server/<ident>/playit/status")
@login_required
def api_playit_status(ident):
    srv, _ = get_srv(ident)
    if not feature_allowed(srv, "can_playit"):
        abort(403, "Your plan does not include playit.gg.")
    return jsonify(playit_status(srv))


@app.route("/api/server/<ident>/playit/<action>", methods=["POST"])
@login_required
def api_playit_action(ident, action):
    srv, _ = get_srv(ident, "settings")
    if not feature_allowed(srv, "can_playit"):
        abort(403, "Your plan does not include playit.gg.")
    if action == "start":
        ok, msg = playit_start(srv)
    elif action == "stop":
        ok, msg = playit_stop(srv["id"])
    else:
        abort(404)
    return jsonify(ok=ok, msg=msg)


@app.route("/server/<ident>/playit", methods=["GET", "POST"])
@login_required
def server_playit(ident):
    srv, perms = get_srv(ident, "settings")
    if not feature_allowed(srv, "can_playit"):
        abort(403, "Your plan does not include playit.gg.")
    if request.method == "POST":
        f = request.form
        a = f.get("action")
        if a == "save":
            sets = ["playit_auto=?", "playit_address=?"]
            args = [1 if f.get("auto") else 0, f.get("address", "").strip() or None]
            if f.get("secret", "").strip():
                sets.append("playit_secret=?")
                args.append(f["secret"].strip())
            x("update servers set %s where id=?" % ",".join(sets), tuple(args) + (srv["id"],))
            flash("playit settings saved.", "success")
        elif a == "clear":
            x("update servers set playit_secret=null, playit_address=null, playit_auto=0 where id=?", (srv["id"],))
            playit_stop_any(full_server(srv["id"]))
            flash("playit key removed.", "success")
        log_activity("playit:" + (a or ""), srv["id"])
        return redirect("/server/%s/playit" % ident)
    return render_template("playit.html", srv=srv, perms=perms, tab="playit")


@app.route("/auth/register", methods=["GET", "POST"])
def register():
    if get_setting("allow_register", "0") != "1":
        abort(404)
    if not q("select 1 from users limit 1"):
        return redirect("/auth/setup")
    if request.method == "POST":
        if rate_limited():
            abort(429, "Too many attempts. Try again in a few minutes.")
        f = request.form
        if len(f["password"]) < 8:
            flash("Password must be at least 8 characters.", "danger")
        else:
            try:
                uid = x("insert into users(uuid,username,email,first_name,last_name,password,root_admin,created)"
                        " values(?,?,?,?,?,?,0,?)", (str(uuid.uuid4()), f["username"].strip(), f["email"].strip().lower(),
                                                    f.get("first_name", ""), f.get("last_name", ""),
                                                    generate_password_hash(f["password"]), now()))
                pending = get_setting("registration_approval", "0") == "1"
                x("update users set plan_id=?, approved=? where id=?", (default_plan_id(), 0 if pending else 1, uid))
                if pending:
                    flash("Account created. An administrator must approve it before you can sign in.", "success")
                    return redirect("/auth/login")
                return finish_login(q("select * from users where id=?", (uid,), one=True))
            except sqlite3.IntegrityError:
                note_fail()
                flash("That username or email is already registered.", "danger")
    return render_template("login.html", mode="register")


# ----------------------------------------------------------------------------------------------
# PLANS, QUOTAS, SELF-SERVICE SERVERS
# ----------------------------------------------------------------------------------------------
LIMIT_KEYS = ("max_servers", "max_memory", "max_cpu", "max_disk", "max_backups", "bandwidth_gb")
FEATURE_KEYS = ("can_create", "can_playit", "can_api", "can_subusers", "can_schedules", "can_backups")
BW_USAGE = {}


def default_plan_id():
    v = get_setting("default_plan")
    p = q("select id from plans where id=?", (v,), one=True) if v else None
    if p:
        return p["id"]
    p = q("select id from plans order by id limit 1", one=True)
    return p["id"] if p else None


def plan_limits(u):
    full = dict(plan_name="Admin", description="", allowed_eggs="*", allowed_nodes="*", meter=0)
    full.update({k: 0 for k in LIMIT_KEYS})
    full.update({k: 1 for k in FEATURE_KEYS})
    if u["root_admin"]:
        return full
    pid = u["plan_id"]
    if pid and u["plan_expires"] and u["plan_expires"] < now()[:10]:
        pid = None
    p = q("select * from plans where id=?", (pid or default_plan_id(),), one=True)
    if not p:
        return full
    d = dict(p)
    d["plan_name"] = p["name"]
    try:
        ov = json.loads(u["overrides"] or "{}")
    except ValueError:
        ov = {}
    for k in LIMIT_KEYS:
        if k in ov:
            d[k] = int(ov[k])
    return d


def ids_of(v):
    return "*" if (v or "*") == "*" else json.loads(v)


def egg_allowed(lim, egg_id):
    a = ids_of(lim["allowed_eggs"])
    return a == "*" or egg_id in a


def feature_allowed(srv, feat):
    if NODE_MODE or feat not in FEATURE_KEYS:
        return True
    cu = current_user() if has_request_context() else None
    if cu and cu["root_admin"]:
        return True
    owner = q("select * from users where id=?", (srv["owner_id"],), one=True)
    return bool(owner and (owner["root_admin"] or plan_limits(owner)[feat]))


app.jinja_env.globals["can"] = lambda srv, feat: feature_allowed(srv, feat)


def power_blocked(srv):
    if NODE_MODE:
        return None
    cu = current_user() if has_request_context() else None
    if cu and cu["root_admin"]:
        return None
    owner = q("select * from users where id=?", (srv["owner_id"],), one=True)
    if not owner or owner["root_admin"]:
        return None
    if owner["disabled"]:
        return "The owner's account is disabled."
    cap = (plan_limits(owner)["bandwidth_gb"] or 0) * 1073741824
    c = BW_USAGE.get(owner["id"])
    if cap and c and c[1] >= cap:
        return "The monthly bandwidth quota has been reached."
    return None


def user_alloc(uid):
    return q("select count(*) c, coalesce(sum(memory),0) m, coalesce(sum(cpu),0) cpu, coalesce(sum(disk),0) d "
             "from servers where owner_id=?", (uid,), one=True)


def quota_error(u, lim, egg_id, mem, cpu, disk):
    if u["root_admin"]:
        return None
    if not lim["can_create"]:
        return "Your plan does not allow creating servers."
    if not egg_allowed(lim, egg_id):
        return "Your plan does not include that software."
    a = user_alloc(u["id"])
    if lim["max_servers"] and a["c"] >= lim["max_servers"]:
        return "You have reached your server limit (%d)." % lim["max_servers"]
    for label, used, add, cap, unit in (("RAM", a["m"], mem, lim["max_memory"], " MB"), ("CPU", a["cpu"], cpu, lim["max_cpu"], "%"),
                                       ("storage", a["d"], disk, lim["max_disk"], " MB")):
        if cap and used + add > cap:
            return "Not enough %s left on your plan (%d%s remaining)." % (label, max(0, cap - used), unit)
    return None


def _meter(label, used, cap, fmt):
    pct = min(100, int(used * 100 / cap)) if cap else 0
    return dict(label=label, used=fmt(used), cap=(fmt(cap) if cap else "unlimited"), pct=pct, hot=pct >= 90)


def usage_meters(u):
    lim = plan_limits(u)
    a = user_alloc(u["id"])
    srvs = [full_server(r["id"]) for r in q("select id from servers where owner_id=?", (u["id"],))]
    res = resources_many(srvs) if srvs else {}
    live_mem = sum(r["mem"] for r in res.values())
    live_cpu = sum(r["cpu"] for r in res.values())
    live_disk = sum(r["disk"] for r in res.values())
    bw = sum(r.get("net_rx_month", 0) + r.get("net_tx_month", 0) for r in res.values())
    BW_USAGE[u["id"]] = (time.time(), bw)

    def mb(v):
        return "%d MB" % v

    def pc(v):
        return "%d%%" % v
    return [_meter("Servers", a["c"], lim["max_servers"], str),
            _meter("RAM allocated", a["m"], lim["max_memory"], mb),
            _meter("CPU allocated", a["cpu"], lim["max_cpu"], pc),
            _meter("Storage allocated", a["d"], lim["max_disk"], mb),
            _meter("RAM in use now", live_mem, (lim["max_memory"] or 0) * 1048576, human),
            _meter("CPU in use now", live_cpu, lim["max_cpu"], pc),
            _meter("Storage in use", live_disk, (lim["max_disk"] or 0) * 1048576, human),
            _meter("Bandwidth this month (in + out)", bw, (lim["bandwidth_gb"] or 0) * 1073741824, human)]


def plan_enforcer_loop():
    """Every minute: cut off servers of accounts that used up their monthly bandwidth."""
    while True:
        time.sleep(60)
        try:
            for u in q("select * from users where root_admin=0"):
                cap = (plan_limits(u)["bandwidth_gb"] or 0) * 1073741824
                if not cap:
                    BW_USAGE.pop(u["id"], None)
                    continue
                srvs = [full_server(r["id"]) for r in q("select id from servers where owner_id=?", (u["id"],))]
                if not srvs:
                    continue
                res = resources_many(srvs)
                used = sum(r.get("net_rx_month", 0) + r.get("net_tx_month", 0) for r in res.values())
                BW_USAGE[u["id"]] = (time.time(), used)
                if used >= cap:
                    for sv in srvs:
                        if res[sv["id"]]["state"] in ("running", "starting"):
                            power_any(sv, "kill")
                            notify(sv, "\u26A0 Stopped: monthly bandwidth quota reached.", 0xe5484d)
        except Exception as e:
            print("plan enforcer error:", e)


def auto_allocation(n):
    rng = get_setting("user_port_range", "25565-25600") or "25565-25600"
    try:
        a, b = [int(v) for v in rng.split("-")]
    except ValueError:
        a, b = 25565, 25600
    for pt in range(a, b + 1):
        if not q("select 1 from allocations where node_id=? and port=?", (n["id"], pt), one=True):
            aid = x("insert into allocations(node_id,ip,port) values(?,?,?)", (n["id"], "0.0.0.0", pt))
            return q("select * from allocations where id=?", (aid,), one=True)
    return None


def create_server(owner_id, name, egg_id, memory, cpu, disk, node_id=None, port=None, description="", startup=None,
                  variables=None, backup_limit=3, metered=0, alloc_limit=3, allowed_nodes="*"):
    egg = q("select * from eggs where id=?", (egg_id,), one=True)
    if not egg:
        return None, "Unknown egg."
    if not q("select 1 from users where id=?", (owner_id,), one=True):
        return None, "Unknown owner."
    nodes = [node_row(node_id)] if node_id else list(q("select * from nodes order by id"))
    chosen = alloc = None
    for n in nodes:
        if not n or (allowed_nodes != "*" and n["id"] not in allowed_nodes):
            continue
        used = q("select coalesce(sum(memory),0) m, coalesce(sum(disk),0) d from servers where node_id=?", (n["id"],), one=True)
        if used["m"] + memory > n["memory"] or used["d"] + disk > n["disk"]:
            continue
        if port:
            al = q("select * from allocations where node_id=? and port=?", (n["id"], int(port)), one=True)
            if al and al["server_id"]:
                continue
            if not al:
                aid = x("insert into allocations(node_id,ip,port) values(?,?,?)", (n["id"], "0.0.0.0", int(port)))
                al = q("select * from allocations where id=?", (aid,), one=True)
        else:
            al = q("select * from allocations where node_id=? and server_id is null order by port limit 1",
                   (n["id"],), one=True) or auto_allocation(n)
        if al:
            chosen, alloc = n, al
            break
    if not chosen:
        return None, "No node has free capacity or ports for this server right now."
    uid_ = str(uuid.uuid4())
    sid = x("insert into servers(uuid,short,name,description,owner_id,node_id,egg_id,allocation_id,memory,cpu,disk,startup,"
            "image,backup_limit,alloc_limit,metered,created) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uid_, uid_[:8], name, description or "", owner_id, chosen["id"], egg_id, alloc["id"], memory, cpu, disk,
             startup or egg["startup"], egg["docker_image"], backup_limit, alloc_limit, metered, now()))
    x("update allocations set server_id=? where id=?", (sid, alloc["id"]))
    variables = variables or {}
    for v in q("select * from egg_variables where egg_id=?", (egg_id,)):
        x("insert into server_variables(server_id,variable_id,value) values(?,?,?)",
          (sid, v["id"], variables.get(v["env_variable"], v["default_value"])))
    if chosen["is_local"]:
        os.makedirs(os.path.join(SERVERS_DIR, uid_), exist_ok=True)
    threading.Thread(target=install_any, args=(full_server(sid),), daemon=True).start()
    return sid, None


def remove_server(srv):
    ok = delete_any(srv)
    sid = srv["id"]
    for t in ("backups", "schedules", "subusers", "server_variables", "traffic"):
        x("delete from %s where server_id=?" % t, (sid,))
    x("update allocations set server_id=null where server_id=?", (sid,))
    x("delete from servers where id=?", (sid,))
    PROCS.pop(sid, None)
    return ok


@app.route("/servers/new", methods=["GET", "POST"])
@login_required
def user_new_server():
    u = current_user()
    lim = plan_limits(u)
    if not u["root_admin"] and (get_setting("allow_user_create", "1") != "1" or not lim["can_create"]):
        abort(403, "Creating servers is not available for your account.")
    eggs = [e for e in q("select e.*, n.name nest from eggs e join nests n on n.id=e.nest_id order by n.name, e.name")
            if u["root_admin"] or egg_allowed(lim, e["id"])]
    var_map = {e["id"]: [dict(v) for v in q("select * from egg_variables where egg_id=?%s" % ("" if u["root_admin"] else " and user_editable=1"),
                                            (e["id"],))] for e in eggs}
    a = user_alloc(u["id"])

    def left(cap, used):
        return max(0, cap - used) if cap else None
    rem = dict(m=left(lim["max_memory"], a["m"]), cpu=left(lim["max_cpu"], a["cpu"]), d=left(lim["max_disk"], a["d"]),
               c=left(lim["max_servers"], a["c"]))
    if request.method == "POST":
        f = request.form
        try:
            egg_id, mem, disk = int(f["egg_id"]), int(f["memory"]), int(f["disk"])
            cpu = int(f.get("cpu") or 0)
        except (ValueError, KeyError):
            flash("Please enter valid numbers.", "danger")
            return redirect("/servers/new")
        if lim["max_cpu"] and cpu <= 0:
            cpu = min(100, rem["cpu"] or 100)
        if mem < 64 or disk < 10:
            flash("Minimum is 64 MB RAM and 10 MB storage.", "danger")
            return redirect("/servers/new")
        err = quota_error(u, lim, egg_id, mem, cpu, disk)
        if err:
            flash(err, "danger")
            return redirect("/servers/new")
        variables = {v["env_variable"]: f["var_%d" % v["id"]] for v in var_map.get(egg_id, []) if ("var_%d" % v["id"]) in f}
        sid, err = create_server(u["id"], (f.get("name") or "My server").strip()[:60], egg_id, mem, cpu, disk,
                                 variables=variables, backup_limit=((lim["max_backups"] or 10) if lim["can_backups"] else 0),
                                 metered=1 if (lim["meter"] or lim["bandwidth_gb"]) else 0,
                                 allowed_nodes=ids_of(lim["allowed_nodes"]))
        if err:
            flash(err, "danger")
            return redirect("/servers/new")
        log_activity("server:create", sid)
        flash("Server created. It is installing now - watch the console.", "success")
        return redirect("/server/%s" % full_server(sid)["short"])
    return render_template("new_server.html", eggs=eggs, var_map=var_map, rem=rem, lim=lim)


@app.route("/server/<ident>/delete", methods=["POST"])
@login_required
def server_delete_self(ident):
    srv, _ = get_srv(ident, "owner")
    u = current_user()
    if not u["root_admin"] and get_setting("allow_user_create", "1") != "1":
        abort(403, "Deleting servers is disabled.")
    remove_server(srv)
    flash("Server deleted.", "success")
    return redirect("/")


# ----------------------------------------------------------------------------------------------
# TERMINAL + STATS ENDPOINTS (run on whichever machine hosts the server; proxied for remote nodes)
# ----------------------------------------------------------------------------------------------
@app.route("/api/server/<ident>/term")
@login_required
def api_term(ident):
    srv, _ = get_srv(ident)
    pr = proc_of(srv["id"])
    d, n, reset = pr.raw_since(int(request.args.get("since", 0)))
    return jsonify(d=d, n=n, reset=reset, state=pr.state)


@app.route("/api/server/<ident>/stdin", methods=["POST"])
@login_required
def api_stdin(ident):
    srv, _ = get_srv(ident, "control")
    data = (request.get_json(silent=True) or {}).get("data", "")
    pr = proc_of(srv["id"])
    if not pr.p or pr.p.poll() is not None:
        return jsonify(ok=False)
    try:
        pr.write(data[:16384].encode("utf-8"))
        return jsonify(ok=True)
    except Exception:
        return jsonify(ok=False)


@app.route("/api/server/<ident>/term/resize", methods=["POST"])
@login_required
def api_term_resize(ident):
    srv, _ = get_srv(ident, "control")
    d = request.get_json(silent=True) or {}
    try:
        pty_resize(proc_of(srv["id"]), max(10, min(500, int(d.get("cols", 80)))), max(5, min(200, int(d.get("rows", 24)))))
    except Exception:
        pass
    return jsonify(ok=True)


@app.route("/api/server/<ident>/stats")
@login_required
def api_stats(ident):
    srv, _ = get_srv(ident)
    return jsonify(resources(srv))


# ----------------------------------------------------------------------------------------------
# PUBLIC REST API  (/api/client for users, /api/application for administrators)
# ----------------------------------------------------------------------------------------------
def api_admin(f):
    @functools.wraps(f)
    def w(*a, **kw):
        u = check_user()
        if not u:
            code, msg = getattr(g, "_api_error", (401, "Unauthenticated"))
            return jsonify(error=msg), code
        if not u["root_admin"]:
            return jsonify(error="Administrator access required."), 403
        return f(*a, **kw)
    return w


def user_json(r):
    return dict(id=r["id"], uuid=r["uuid"], username=r["username"], email=r["email"], first_name=r["first_name"],
                last_name=r["last_name"], root_admin=bool(r["root_admin"]), plan_id=r["plan_id"],
                plan_expires=r["plan_expires"], disabled=bool(r["disabled"]), approved=bool(r["approved"]), created=r["created"])


def server_json(s):
    return dict(id=s["id"], identifier=s["short"], uuid=s["uuid"], name=s["name"], description=s["description"],
                owner_id=s["owner_id"], node_id=s["node_id"], node=s["node_name"], egg_id=s["egg_id"], egg=s["egg_name"],
                address="%s:%s" % (s["fqdn"], s["port"]), playit_address=s["playit_address"],
                limits=dict(memory=s["memory"], cpu=s["cpu"], disk=s["disk"]), suspended=bool(s["suspended"]),
                installed=bool(s["installed"]), metered=bool(s["metered"]), created=s["created"])


def plan_json(lim):
    return {k: lim[k] for k in ("plan_name",) + LIMIT_KEYS + FEATURE_KEYS + ("allowed_eggs", "allowed_nodes")}


@app.route("/api/client/account")
@login_required
def api_client_account():
    u = current_user()
    return jsonify(user=user_json(u), plan=plan_json(plan_limits(u)), usage={m["label"]: "%s / %s" % (m["used"], m["cap"]) for m in usage_meters(u)})


@app.route("/api/client/servers/<ident>")
@login_required
def api_client_server(ident):
    srv, perms = get_srv(ident)
    return jsonify(data=server_json(srv), resources=res_any(srv), permissions=perms)


@app.route("/api/client/servers/<ident>/<path:rest>", methods=["GET", "POST", "PUT", "DELETE"])
@login_required
def api_client_alias(ident, rest):
    # remote servers are forwarded by remote_proxy(); for local servers dispatch to the matching /api/server route
    adapter = app.url_map.bind_to_environ(request.environ)
    try:
        endpoint, args = adapter.match("/api/server/%s/%s" % (ident, rest), method=request.method)
    except Exception:
        abort(404)
    return app.make_response(app.view_functions[endpoint](**args))


@app.route("/api/application/users", methods=["GET", "POST"])
@api_admin
def api_app_users():
    if request.method == "GET":
        return jsonify(data=[user_json(r) for r in q("select * from users order by id")])
    d = request.get_json(force=True)
    try:
        if len(d["password"]) < 8:
            return jsonify(error="Password must be at least 8 characters."), 400
        uid = x("insert into users(uuid,username,email,first_name,last_name,password,root_admin,created,plan_id)"
                " values(?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), d["username"].strip(), d["email"].strip().lower(), d.get("first_name", ""),
                 d.get("last_name", ""), generate_password_hash(d["password"]), 1 if d.get("root_admin") else 0, now(),
                 d.get("plan_id") or default_plan_id()))
    except (sqlite3.IntegrityError, KeyError) as e:
        return jsonify(error="Invalid or duplicate user: %s" % e), 400
    return jsonify(data=user_json(q("select * from users where id=?", (uid,), one=True))), 201


@app.route("/api/application/users/<int:uid>", methods=["GET", "PATCH", "DELETE"])
@api_admin
def api_app_user(uid):
    u = q("select * from users where id=?", (uid,), one=True) or abort(404)
    if request.method == "GET":
        return jsonify(data=user_json(u))
    if request.method == "DELETE":
        if q("select 1 from servers where owner_id=?", (uid,)):
            return jsonify(error="User still owns servers."), 409
        x("delete from users where id=?", (uid,))
        return "", 204
    d = request.get_json(force=True)
    sets, vals = [], []
    for k in ("username", "email", "first_name", "last_name", "plan_id", "plan_expires"):
        if k in d:
            sets.append(k + "=?")
            vals.append(d[k].lower() if k == "email" and d[k] else d[k])
    for k in ("root_admin", "disabled", "approved"):
        if k in d:
            sets.append(k + "=?")
            vals.append(1 if d[k] else 0)
    if d.get("password"):
        sets.append("password=?")
        vals.append(generate_password_hash(d["password"]))
    if isinstance(d.get("overrides"), dict):
        sets.append("overrides=?")
        vals.append(json.dumps({k: int(v) for k, v in d["overrides"].items() if k in LIMIT_KEYS}))
    if sets:
        try:
            x("update users set %s where id=?" % ",".join(sets), vals + [uid])
        except sqlite3.IntegrityError:
            return jsonify(error="Username or email already in use."), 409
    return jsonify(data=user_json(q("select * from users where id=?", (uid,), one=True)))


@app.route("/api/application/servers", methods=["GET", "POST"])
@api_admin
def api_app_servers():
    if request.method == "GET":
        return jsonify(data=[server_json(full_server(r["id"])) for r in q("select id from servers order by id")])
    d = request.get_json(force=True)
    try:
        sid, err = create_server(int(d["owner_id"]), d["name"], int(d["egg_id"]), int(d.get("memory", 1024)),
                                 int(d.get("cpu", 0)), int(d.get("disk", 5000)), node_id=d.get("node_id"), port=d.get("port"),
                                 description=d.get("description", ""), startup=d.get("startup"), variables=d.get("variables"),
                                 backup_limit=int(d.get("backup_limit", 3)), metered=1 if d.get("metered") else 0)
    except (KeyError, ValueError) as e:
        return jsonify(error="Bad request: %s" % e), 400
    if err:
        return jsonify(error=err), 422
    return jsonify(data=server_json(full_server(sid))), 201


@app.route("/api/application/servers/<int:sid>", methods=["GET", "DELETE"])
@api_admin
def api_app_server(sid):
    srv = full_server(sid) or abort(404)
    if request.method == "DELETE":
        remove_server(srv)
        return "", 204
    return jsonify(data=server_json(srv), resources=res_any(srv))


@app.route("/api/application/servers/<int:sid>/<action>", methods=["POST"])
@api_admin
def api_app_server_action(sid, action):
    srv = full_server(sid) or abort(404)
    d = request.get_json(silent=True) or {}
    if action == "suspend":
        x("update servers set suspended=1 where id=?", (sid,))
        power_any(srv, "kill")
    elif action == "unsuspend":
        x("update servers set suspended=0 where id=?", (sid,))
    elif action == "power":
        ok, msg = power_any(srv, d.get("action", ""))
        return jsonify(ok=ok, message=msg)
    elif action == "command":
        return jsonify(ok=command_any(srv, d.get("command", "")))
    elif action == "reinstall":
        threading.Thread(target=install_any, args=(srv,), daemon=True).start()
    else:
        abort(404)
    return jsonify(ok=True)


@app.route("/api/application/nodes")
@api_admin
def api_app_nodes():
    return jsonify(data=[dict(id=n["id"], name=n["name"], fqdn=n["fqdn"], memory=n["memory"], disk=n["disk"],
                              mode="local" if n["is_local"] else "daemon", daemon_port=n["daemon_port"],
                              online=(True if n["is_local"] else bool(NODE_STATUS.get(n["id"], {}).get("ok"))))
                         for n in q("select * from nodes order by id")])


@app.route("/api/application/eggs")
@api_admin
def api_app_eggs():
    return jsonify(data=[dict(id=e["id"], name=e["name"], nest=e["nest"], description=e["description"], terminal=bool(e["pty"]))
                         for e in q("select e.*, n.name nest from eggs e join nests n on n.id=e.nest_id order by e.id")])


@app.route("/api/application/plans")
@api_admin
def api_app_plans():
    return jsonify(data=[dict(r) for r in q("select * from plans order by id")])


@app.route("/api/application/stats")
@api_admin
def api_app_stats():
    return jsonify(users=q("select count(*) c from users", one=True)["c"], servers=q("select count(*) c from servers", one=True)["c"],
                   nodes=q("select count(*) c from nodes", one=True)["c"], system=system_stats())


@app.route("/api/docs")
def api_docs():
    return render_template("api_docs.html")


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
.card{background:var(--card);border:1px solid var(--bd);border-radius:6px;padding:16px;margin-bottom:16px;overflow-x:auto}
.card h3{margin:0 0 12px;font-size:15px;color:#fff}
.tabs{display:flex;flex-wrap:wrap;gap:2px;background:var(--nav);border-radius:6px 6px 0 0;padding:0 8px;margin-top:8px;overflow:auto}
.tabs a{color:var(--mut);padding:13px 14px;border-bottom:2px solid transparent;white-space:nowrap}
.tabs a:hover{color:#fff;text-decoration:none}.tabs a.on{color:#fff;border-color:var(--pri)}
.btn{display:inline-block;background:var(--pri);color:#fff;border:0;border-radius:4px;padding:7px 14px;cursor:pointer;font-size:13px}
.btn:hover{filter:brightness(1.1);text-decoration:none}.btn.g{background:#374454}.btn.ok{background:#27ae60}
.btn.warn{background:#d68910}.btn.err{background:var(--err)}.btn.sm{padding:3px 9px;font-size:12px}.btn:disabled{opacity:.4}
input,select,textarea{background:#151c24;border:1px solid var(--bd);color:var(--tx);border-radius:4px;padding:8px 10px;font:inherit;width:100%}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--pri)}
:focus-visible{outline:2px solid var(--pri);outline-offset:2px}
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
.console-grid{grid-template-columns:minmax(0,2.2fr) minmax(260px,1fr)}
@media(max-width:800px){
 nav.top{height:auto;min-height:52px;padding:0 12px;gap:8px;flex-wrap:wrap}
 nav.top .brand{width:100%;height:42px;margin-right:0}
 nav.top a{height:40px;padding:0 4px}
 .srow{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;padding:12px}
 .srow>div:first-child{grid-column:1/-1;min-width:0;overflow-wrap:anywhere}
 .console-grid{grid-template-columns:1fr!important}
 #term{height:55vh;min-height:300px}
}
@media(max-width:480px){.wrap{padding:0 10px}.card{padding:12px}.srow{font-size:13px}}
"""

ADMIN_CSS = """
*{box-sizing:border-box}html,body{margin:0}
body{background:#ecf0f5;color:#333;font:14px/1.45 "Source Sans Pro",-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}
a{color:#3c8dbc;text-decoration:none}
header.mh{background:#3c8dbc;height:50px;display:flex;align-items:center;color:#fff;position:fixed;top:0;left:0;right:0;z-index:5}
header.mh .logo{width:230px;background:#367fa9;height:50px;line-height:50px;text-align:center;font-size:20px;font-weight:600}
header.mh .sp{flex:1}header.mh a{color:#fff;padding:0 15px}
.navtoggle{display:none;background:transparent;border:0;color:#fff;font-size:20px;height:50px;padding:0 14px;cursor:pointer}
aside{background:#222d32;position:fixed;top:50px;bottom:0;width:230px;padding-top:6px;overflow:auto;z-index:6}
aside .hd{color:#4b646f;background:#1a2226;padding:10px 15px;font-size:12px}
aside a{display:block;padding:12px 15px;color:#b8c7ce;border-left:3px solid transparent}
aside a:hover,aside a.on{color:#fff;background:#1e282c;border-left-color:#3c8dbc;text-decoration:none}
main{margin-left:230px;padding:70px 15px 30px}
main h1{font-size:24px;font-weight:400;margin:0 0 4px}main h1 small{font-size:14px;color:#777}
.box{background:#fff;border-top:3px solid #d2d6de;border-radius:3px;margin:15px 0;box-shadow:0 1px 1px rgba(0,0,0,.1)}
.box.pri{border-top-color:#3c8dbc}.box.ok{border-top-color:#00a65a}.box.warn{border-top-color:#f39c12}.box.err{border-top-color:#dd4b39}
.box .bh{padding:10px;border-bottom:1px solid #f4f4f4;font-size:18px;display:flex;align-items:center;justify-content:space-between}
.box .bb{padding:10px;overflow-x:auto}.box .bf{padding:10px;border-top:1px solid #f4f4f4;background:#fff}
.sb{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-top:15px}
.sb div{color:#fff;border-radius:2px;padding:10px;box-shadow:0 1px 1px rgba(0,0,0,.1)}.sb b{font-size:38px;display:block}
table{width:100%;border-collapse:collapse}th{text-align:left;padding:8px;border-bottom:2px solid #f4f4f4}
td{padding:8px;border-top:1px solid #f4f4f4;vertical-align:middle}
input,select,textarea{width:100%;padding:6px 12px;border:1px solid #d2d6de;border-radius:0;font:inherit;background:#fff}
input:focus,select:focus,textarea:focus{border-color:#3c8dbc;outline:0}input[type=checkbox]{width:auto}
:focus-visible{outline:2px solid #3c8dbc;outline-offset:2px}
label{display:block;font-weight:700;margin:10px 0 3px}.btn{display:inline-block;background:#3c8dbc;color:#fff;border:1px solid #367fa9;
padding:6px 12px;border-radius:3px;cursor:pointer;font-size:14px}.btn:hover{background:#367fa9;text-decoration:none}
.btn.ok{background:#00a65a;border-color:#008d4c}.btn.err{background:#dd4b39;border-color:#d73925}.btn.warn{background:#f39c12;border-color:#e08e0b}
.btn.sm{padding:1px 8px;font-size:12px}.alert{padding:12px 15px;margin:10px 0;border-radius:3px;color:#fff}
.alert.danger{background:#dd4b39}.alert.success{background:#00a65a}
.lbl{display:inline-block;padding:.2em .6em;font-size:75%;font-weight:700;color:#fff;border-radius:.25em;background:#777}
.lbl.g{background:#00a65a}.lbl.r{background:#dd4b39}.lbl.y{background:#f39c12}.lbl.b{background:#3c8dbc}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:15px}.g3{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}
@media(max-width:900px){
 aside{display:block;transform:translateX(-100%);transition:transform .18s ease}
 body.nav-open aside{transform:translateX(0)}
 main{margin-left:0}.g2,.g3,.sb{grid-template-columns:1fr}
 .navtoggle{display:block}header.mh .logo{width:auto;min-width:0;padding:0 10px;font-size:17px}
}
@media(prefers-reduced-motion:reduce){aside{transition:none}}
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
<h1>{{panel_name}}</h1>{% if login_off and mode=='login' %}<div class="alert danger" style="margin-top:10px">{{maint_msg or 'Logins are temporarily disabled.'}} (administrators can still sign in)</div>{% endif %}<p class=s>{{ {'setup':'Create the first administrator','2fa':'Enter your authentication code','register':'Create your account'}.get(mode,'Sign in to continue') }}</p>
{% for c,m in get_flashed_messages(with_categories=true) %}<div class="alert {{c}}">{{m}}</div>{% endfor %}
{% if mode=='setup' or mode=='register' %}<label>Username</label><input name=username required><label>Email</label><input name=email type=email required>
<label>First name</label><input name=first_name><label>Last name</label><input name=last_name>
<label>Password (min 8)</label><input name=password type=password required minlength=8>
{% elif mode=='2fa' %}<label>6-digit code</label><input name=code required autofocus inputmode=numeric autocomplete=one-time-code>{% else %}<label>Username or Email</label><input name=username required autofocus><label>Password</label>
<input name=password type=password required>{% endif %}
<br><button class=btn style="width:100%;padding:10px">{{ 'Create account' if mode in ['setup','register'] else ('Verify' if mode=='2fa' else 'Login') }}</button>
{% if mode=='login' and allow_register %}<p class=s style="margin-top:14px"><a href="/auth/register">Create an account</a></p>{% elif mode=='register' %}<p class=s style="margin-top:14px"><a href="/auth/login">Back to login</a></p>{% endif %}</form></body></html>"""

T["client_base.html"] = """<!doctype html><html><head><meta charset=utf-8><title>{% block title %}{{panel_name}}{% endblock %}</title>
<meta name=viewport content="width=device-width,initial-scale=1"><style>""" + CLIENT_CSS + """</style><style>:root{--pri:{{accent}}}</style></head><body>
<nav class=top><a class=brand href="/">{{panel_name}}</a>
{% if user.root_admin %}<a href="/admin">Admin</a>{% endif %}<a href="/">Servers</a><a href="/api/docs">API</a><a href="/account">{{user.username}}</a><a href="/auth/logout">Logout</a></nav>
<div class=wrap>
{% if impersonating %}<div class="alert danger">You are impersonating {{user.username}}. <a href="/auth/unimpersonate">Return to admin</a></div>{% endif %}
{% if motd and request.path=='/' %}<div class="alert success">{{motd}}</div>{% endif %}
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
<div style="display:flex;justify-content:space-between;align-items:center"><h2 style="color:#fff">{{ 'All servers' if show_all else 'Your servers' }}</h2>{% if can_create %}<a class="btn ok" href="/servers/new">+ Create server</a>{% endif %}
{% if user.root_admin %}<a class="btn g" href="/?all={{ 0 if show_all else 1 }}">{{ 'Show mine' if show_all else 'Show all (admin)' }}</a>{% endif %}</div>
<input id=srch placeholder="Search servers..." style="margin-bottom:10px">{% for s in servers %}<a class=srow href="/server/{{s.short}}" data-id="{{s.short}}">
<div><span class="dot offline"></span><b>{{s.name}}</b>{% if s.suspended %} <span class=pill>suspended</span>{% endif %}
<small>{{s.fqdn}}:{{s.port}} &middot; {{s.egg_name}}{% if s.playit_address %} &middot; playit: {{s.playit_address}}{% endif %}</small></div>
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
('playit','Playit','/playit'),('settings','Settings','/settings'),('activity','Activity','/activity')] %}
{% for k,l,p in T %}{% if (k in perms or k in ['console','network','activity'] or (k=='playit' and 'settings' in perms)) and (k!='users' or 'owner' in perms) and can(srv, {'backups':'can_backups','schedules':'can_schedules','users':'can_subusers','playit':'can_playit'}.get(k,'x')) %}
<a class="{{'on' if tab==k}}" href="/server/{{srv.short}}{{p if k!='console' else ''}}">{{l}}</a>{% endif %}{% endfor %}</div>
<div style="height:16px"></div>{% block sbody %}{% endblock %}{% endblock %}"""

T["console.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class="grid console-grid">
<div><div id=banner class="alert danger" style="display:none"></div>
<div style="display:flex;gap:6px;margin-bottom:6px"><button class="btn g sm" onclick="term.innerHTML=''">Clear</button>
<a class="btn g sm" href="/api/server/{{srv.short}}/console/download">Download log</a></div><div id=term></div><input id=cmd class=mono placeholder="Type a command and press Enter..." {{'disabled' if 'control' not in perms}}></div>
<div class=grid style="align-content:start">
<div class=card style="margin:0"><h3><span id=dot class="dot offline"></span><span id=state>offline</span></h3>
<div class=muted style="margin-bottom:8px">Address: <span class=mono>{{srv.fqdn}}:{{srv.port}}</span><br>Uptime: <span id=up>&mdash;</span>{% if 'minecraft' in srv.egg_name.lower() or 'paper' in srv.egg_name.lower() %}<br>Players: <span id=mcp>&mdash;</span>{% endif %}
{% if srv.playit_secret or srv.playit_address %}<br>playit.gg: <span id=padr class=mono>{{srv.playit_address or '...'}}</span> <a href="#" onclick="cp();return false">copy</a>{% endif %}</div>
{% if 'control' in perms %}<div style="display:flex;gap:6px;flex-wrap:wrap">
<button class="btn ok" onclick="pw('start')">Start</button><button class="btn warn" onclick="pw('restart')">Restart</button>
<button class="btn g" onclick="pw('stop')">Stop</button><button class="btn err" onclick="pw('kill')">Kill</button></div>{% endif %}</div>
<div class=stat><span>CPU</span><b id=cpu>0%</b><canvas id=cc width=300 height=70></canvas></div>
<div class=stat><span>Memory</span><b id=mem>0 B</b><canvas id=mc width=300 height=70></canvas></div>
<div class=stat><span>Disk</span><b id=disk>0 B</b></div><div class=stat><span>Network</span><b id=net style="font-size:15px">-</b><div class=muted id=netm style="font-size:12px"></div></div><div class=muted id=hint style="font-size:12px"></div></div></div>{% endblock %}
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
document.getElementById('net').textContent=r.metered?(human(r.net_rx_rate||0)+'/s in, '+human(r.net_tx_rate||0)+'/s out'):'not metered';
document.getElementById('netm').textContent=(r.net_rx_month||r.net_tx_month)?('This month: '+human(r.net_rx_month||0)+' in / '+human(r.net_tx_month||0)+' out'):'';
const s=r.uptime,h=Math.floor(s/3600),m=Math.floor(s%3600/60);document.getElementById('up').textContent=r.state=='offline'?'\\u2014':h+'h '+m+'m '+(s%60)+'s';
cpuH.push(r.cpu);memH.push(r.mem);if(cpuH.length>60){cpuH.shift();memH.shift()}
draw('cc',cpuH,Math.max(100,...cpuH),'#2f89fc');draw('mc',memH,Math.max(r.mem_limit||1,...memH),'#2ecc71')}catch(e){const b2=document.getElementById('banner');b2.style.display='block';b2.className='alert danger';b2.textContent=e.message}}
async function inst(a){try{await api('/api/server/'+ID+'/install',{action:a})}catch(e){alert(e.message)}}
async function pw(a){try{const j=await api('/api/server/'+ID+'/power',{action:a});if(!j.ok)add('[Panel]: '+j.msg)}catch(e){add('[Panel]: '+e.message)}}
cmd.addEventListener('keydown',async e=>{if(e.key==='Enter'&&cmd.value.trim()){const v=cmd.value;hist.unshift(v);hi=-1;cmd.value='';
await api('/api/server/'+ID+'/command',{command:v})}else if(e.key==='ArrowUp'){hi=Math.min(hi+1,hist.length-1);cmd.value=hist[hi]||''}
else if(e.key==='ArrowDown'){hi=Math.max(hi-1,-1);cmd.value=hi<0?'':hist[hi]}});
function cp(){navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('padr').textContent)}
const HASPL={{ 'true' if srv.playit_secret else 'false' }},ISMC={{ 'true' if ('minecraft' in srv.egg_name.lower() or 'paper' in srv.egg_name.lower()) else 'false' }};
async function slow(){if(HASPL){try{const j=await api('/api/server/'+ID+'/playit/status');if(j.address)document.getElementById('padr').textContent=j.address}catch(e){}}
if(ISMC&&document.getElementById('state').textContent==='running'){try{const j=await api('/api/server/'+ID+'/mcstatus');document.getElementById('mcp').textContent=j.online?(j.players_online+'/'+j.players_max+(j.version?' - '+j.version:'')):'not responding yet'}catch(e){}}}
slow();setInterval(slow,12000);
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
<button class="btn warn" onclick="return confirm('Reinstall this server? Install script will re-run.')">Reinstall server</button></form>{% if 'owner' in perms and (user.root_admin or allow_user_create) %}<form method=post action="/server/{{srv.short}}/delete" style="margin-top:8px">{{csrf_input}}<button class="btn err" onclick="return confirm('Permanently delete this server and ALL its files?')">Delete server</button></form>{% endif %}</div></div>{% endblock %}"""

T["activity.html"] = """{% extends 'server_base.html' %}{% block sbody %}<div class=card><table><tr><th>User</th><th>Event</th><th>IP</th><th>Time (UTC)</th></tr>
{% for r in rows %}<tr><td>{{r.username or 'system'}}</td><td class=mono>{{r.event}}</td><td>{{r.ip}}</td><td class=muted>{{r.created}}</td></tr>
{% else %}<tr><td colspan=4 class=muted>No activity.</td></tr>{% endfor %}</table></div>{% endblock %}"""

T["account.html"] = """{% extends 'client_base.html' %}{% block body %}<h2 style="color:#fff">Account</h2>
<div class=card><h3>Your plan: {{plan.plan_name}}</h3>{% if plan.description %}<p class=muted>{{plan.description}}</p>{% endif %}
{% for m in meters %}<div style="margin:10px 0"><div style="display:flex;justify-content:space-between"><span>{{m.label}}</span><span class=muted>{{m.used}} / {{m.cap}}</span></div>
<div style="background:#151c24;height:8px;border-radius:4px"><div style="height:8px;border-radius:4px;background:{{'#e5484d' if m.hot else 'var(--pri)'}};width:{{m.pct}}%"></div></div></div>{% endfor %}</div>
<div class="grid g2">
<div class=card><h3>Update email</h3><form method=post>{{csrf_input}}<input type=hidden name=action value=email><label>New email</label>
<input name=email type=email value="{{user.email}}"><label>Password</label><input name=password type=password><br><button class=btn>Update</button></form></div>
<div class=card><h3>Update password</h3><form method=post>{{csrf_input}}<input type=hidden name=action value=password><label>Current</label>
<input name=current type=password><label>New</label><input name=new type=password><label>Confirm</label><input name=confirm type=password>
<br><button class=btn>Update</button></form></div></div>
{% if not can_api %}<div class=card><h3>API keys</h3><p class=muted>API access is not included in your plan.</p></div>{% else %}<div class=card><h3>API keys</h3>
<p class=muted>See the <a href="/api/docs">API documentation</a>.</p><form method=post style="display:flex;gap:8px">{{csrf_input}}<input type=hidden name=action value=key>
<input name=memo placeholder="Description"><button class=btn>Create</button></form>
<p class=muted>Use as <span class=mono>Authorization: Bearer &lt;key&gt;</span> against <span class=mono>/api/client</span>.</p>
<table>{% for k in keys %}<tr><td class=mono>{{k.identifier}}...</td><td>{{k.memo}}</td><td class=muted>last used {{k.last_used or 'never'}}</td>
<td class=right><form method=post>{{csrf_input}}<input type=hidden name=action value=delkey><input type=hidden name=id value="{{k.id}}">
<button class="btn sm err">Delete</button></form></td></tr>{% endfor %}</table></div>
{% endif %}<div class=card><h3>Two-factor authentication</h3>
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
<header class=mh><button class=navtoggle id=navtoggle type=button aria-label="Toggle admin navigation" aria-expanded=false onclick="document.body.classList.toggle('nav-open');this.setAttribute('aria-expanded',document.body.classList.contains('nav-open'))">&#9776;</button><div class=logo>{{panel_name}}</div><div class=sp></div><a href="/">Exit Admin</a><a href="/auth/logout">Logout</a></header>
<aside><div class=hd>BASIC ADMINISTRATION</div>
<a class="{{'on' if nav=='index'}}" href="/admin">Overview</a><a class="{{'on' if nav=='settings'}}" href="/admin/settings">Settings</a><a class="{{'on' if nav=='activity'}}" href="/admin/activity">Activity Log</a><a class="{{'on' if nav=='api'}}" href="/admin/api">API Keys</a>
<div class=hd>MANAGEMENT</div><a class="{{'on' if nav=='servers'}}" href="/admin/servers">Servers</a>
<a class="{{'on' if nav=='nodes'}}" href="/admin/nodes">Nodes</a><a class="{{'on' if nav=='locations'}}" href="/admin/locations">Locations</a>
<a class="{{'on' if nav=='users'}}" href="/admin/users">Users</a><a class="{{'on' if nav=='plans'}}" href="/admin/plans">Plans</a><div class=hd>SERVICE MANAGEMENT</div>
<a class="{{'on' if nav=='nests'}}" href="/admin/nests">Nests &amp; Eggs</a></aside>
<main>{% for c,m in get_flashed_messages(with_categories=true) %}<div class="alert {{c}}">{{m}}</div>{% endfor %}
{% block body %}{% endblock %}</main>
<script>function ask(m){return confirm(m||'Are you sure?')}document.querySelectorAll('aside a').forEach(a=>a.addEventListener('click',()=>{document.body.classList.remove('nav-open');const b=document.getElementById('navtoggle');if(b)b.setAttribute('aria-expanded','false')}))</script></body></html>"""

T["a_index.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Administrative Overview <small>A quick glance at your system.</small></h1>
<div class=sb><div style="background:#00c0ef"><b>{{st.servers}}</b>Servers ({{running}} running)</div><div style="background:#00a65a"><b>{{st.users}}</b>Users</div>
<div style="background:#f39c12"><b>{{st.nodes}}</b>Nodes</div><div style="background:#dd4b39"><b>{{st.eggs}}</b>Eggs</div></div>
<div class="box ok"><div class=bh>Host Resources</div><div class=bb>
{% macro bar(l,a,b,t) %}<div style="margin:8px 0"><b>{{l}}</b> <span style="color:#777">{{t}}</span><div style="background:#eee;height:14px;border-radius:2px"><div style="height:14px;border-radius:2px;background:#3c8dbc;width:{{ (100*a/b)|round(0) if b else 0 }}%"></div></div></div>{% endmacro %}
{{ bar('CPU', sysstats.cpu, 100, '%d%%'|format(sysstats.cpu)) }}{{ bar('Memory', sysstats.mem_used, sysstats.mem_total, (sysstats.mem_used|human)+' / '+(sysstats.mem_total|human)) }}
{{ bar('Disk', sysstats.disk_used, sysstats.disk_total, (sysstats.disk_used|human)+' / '+(sysstats.disk_total|human)) }}<p style="margin-top:10px"><b>Network</b> (since boot): {{sysstats.net_rx|human}} in / {{sysstats.net_tx|human}} out &middot; now {{sysstats.net_rx_rate|human}}/s in, {{sysstats.net_tx_rate|human}}/s out</p></div></div>
<div class="box pri"><div class=bh>System Information</div><div class=bb><table><tr><td>Panel version</td><td>{{version}}</td></tr>
<tr><td>Python</td><td>{{sysinfo.python}} ({{sysinfo.platform}})</td></tr><tr><td>psutil stats</td><td>{{'enabled' if sysinfo.psutil else 'not installed (pip install psutil)'}}</td></tr>
<tr><td>Docker mode</td><td>{{'enabled' if sysinfo.docker else 'disabled (processes run directly)'}}</td></tr></table></div></div>{% endblock %}"""

T["a_locations.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Locations</h1><div class="box pri"><div class=bb><table><tr><th>ID</th><th>Short</th><th>Description</th><th></th></tr>
{% for l in rows %}<tr><td>{{l.id}}</td><td>{{l.short}}</td><td>{{l.long}}</td><td><form method=post>{{csrf_input}}<input type=hidden name=action value=del>
<input type=hidden name=id value="{{l.id}}"><button class="btn sm err" onclick="return ask()">Delete</button></form></td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create Location</div><form method=post><div class=bb>{{csrf_input}}<label>Short code</label><input name=short required>
<label>Description</label><input name=long required></div><div class=bf><button class="btn ok">Create</button></div></form></div>{% endblock %}"""

T["a_nodes.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Nodes <small>Machines that run servers.</small></h1>
<div class="box pri"><div class=bb><table><tr><th>Name</th><th>Location</th><th>Address</th><th>Mode</th><th>Status</th><th>Memory</th><th>Disk</th><th>Servers</th></tr>
{% for n in rows %}<tr><td><a href="/admin/nodes/{{n.id}}">{{n.name}}</a></td><td>{{n.loc}}</td><td>{{n.fqdn}}{% if not n.is_local %}:{{n.daemon_port}}{% endif %}</td>
<td>{{ 'This machine' if n.is_local else 'Daemon' }}</td><td>{% if n.status in ['local','online'] %}<span class="lbl g">{{n.status}}</span>{% elif n.status=='offline' %}<span class="lbl r">offline</span>{% else %}<span class="lbl">unknown</span>{% endif %}</td>
<td>{{n.mem_used}} / {{n.memory}} MB</td><td>{{n.disk_used}} / {{n.disk}} MB</td><td>{{n.sc}}</td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create Node</div><form method=post><div class=bb><div class=g2>{{csrf_input}}<div><label>Name</label><input name=name required></div>
<div><label>Location</label><select name=location_id>{% for l in locs %}<option value="{{l.id}}">{{l.short}}</option>{% endfor %}</select></div>
<div><label>FQDN / IP of the machine (shown to players)</label><input name=fqdn value=localhost></div><div><label>Daemon port</label><input name=daemon_port type=number value=8081></div>
<div><label>Total memory (MB)</label><input name=memory type=number value=8192></div><div><label>Total disk (MB)</label><input name=disk type=number value=50000></div>
<div><label>Daemon connection</label><select name=scheme><option value=http>http</option><option value=https>https</option></select></div>
<div><label>Run servers on the panel machine itself (no daemon)</label><input type=checkbox name=is_local></div></div>
<p>To host servers on <b>another machine</b>, leave the last box unticked: after creating the node, open it for the one-line command that starts the daemon on that machine.</p></div>
<div class=bf><button class="btn ok">Create</button></div></form></div>{% endblock %}"""

T["a_node.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{n.name}} <small>{{n.fqdn}}</small></h1><div class=g2>
<div class="box pri"><div class=bh>Settings</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=save><label>Name</label>
<input name=name value="{{n.name}}"><label>FQDN / IP</label><input name=fqdn value="{{n.fqdn}}"><label>Memory (MB)</label><input name=memory value="{{n.memory}}">
<label>Disk (MB)</label><input name=disk value="{{n.disk}}"><label>Daemon port</label><input name=daemon_port value="{{n.daemon_port}}">
<label>Daemon connection</label><select name=scheme><option value=http {{'selected' if n.scheme!='https'}}>http</option><option value=https {{'selected' if n.scheme=='https'}}>https</option></select>
<label><input type=checkbox name=is_local {{'checked' if n.is_local}}> Run servers on the panel machine itself (no daemon)</label></div>
<div class=bf><button class="btn ok">Save</button></div></form>
<form method=post><div class=bf>{{csrf_input}}<input type=hidden name=action value=delete><button class="btn err" onclick="return ask()">Delete node</button></div></form></div>
<div><div class="box {{'ok' if n.is_local or info else 'err'}}"><div class=bh>{{ 'Local node' if n.is_local else 'Daemon' }}</div><div class=bb>
{% if n.is_local %}<p>Servers on this node run directly on the machine hosting the panel.</p>
{% else %}{% if info %}<p><span class="lbl g">online</span> &nbsp; v{{info.version}} &middot; {{info.platform}} &middot; python {{info.python}} &middot; psutil {{'yes' if info.psutil else 'no'}}</p>
<p>CPU {{info.stats.cpu|round(0)}}% &middot; RAM {{info.stats.mem_used|human}} / {{info.stats.mem_total|human}} &middot; Disk {{info.stats.disk_used|human}} / {{info.stats.disk_total|human}}</p><p>Network: {{info.stats.net_rx|human}} in / {{info.stats.net_tx|human}} out since boot &middot; now {{info.stats.net_rx_rate|human}}/s in, {{info.stats.net_tx_rate|human}}/s out</p>
{% else %}<p><span class="lbl r">offline</span> {{err}}</p>{% endif %}
<p><b>Start the daemon on that machine</b> (copy <code>panel.py</code> there, install <code>pip install flask psutil</code>, then run):</p>
<pre style="background:#222;color:#0f0;padding:10px;word-break:break-all;white-space:pre-wrap">{{cmd}}</pre>
<p>Open TCP port <b>{{n.daemon_port}}</b> to the panel machine only, and the server ports (see Allocations) to your players.</p>
<form method=post>{{csrf_input}}<input type=hidden name=action value=regen><button class="btn warn" onclick="return ask('Generate a new token? The daemon must be restarted with it.')">Regenerate token</button></form>{% endif %}</div></div>
<div class="box ok"><div class=bh>Add Allocations</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=alloc><label>IP to bind</label>
<input name=ip value=0.0.0.0><label>Ports (comma separated, ranges like 25565-25570)</label><input name=ports required></div>
<div class=bf><button class="btn ok">Add</button></div></form></div></div></div>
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
<label><input type=checkbox name=pty {{'checked' if egg and egg.pty}}> Interactive terminal (PTY) - used by the Virtual Terminal egg</label><label>Install script (Python, runs in the server directory; env vars available)</label><textarea class=code name=install_script>{{egg.install_script if egg}}</textarea></div>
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
<label>Backup limit</label><input name=backup_limit value="{{srv.backup_limit}}"><label>Allocation limit</label><input name=alloc_limit value="{{srv.alloc_limit}}"><label><input type=checkbox name=metered {{'checked' if srv.metered}}> Meter network traffic (needed for bandwidth stats and limits; the app must use the SERVER_PORT variable)</label></div><div class=bf><button class="btn ok">Save</button></div></form>
<form method=post class="box pri"><div class=bh>Startup</div><div class=bb>{{csrf_input}}<input type=hidden name=action value=startup><label>Startup command</label>
<input name=startup value="{{srv.startup}}"><label>Docker image</label><input name=image value="{{srv.image}}"></div><div class=bf><button class="btn ok">Save</button></div></form>
<div class="box err"><div class=bh>Manage</div><div class=bb><form method=post style="display:inline">{{csrf_input}}
<button name=action value="{{'unsuspend' if srv.suspended else 'suspend'}}" class="btn warn">{{'Unsuspend' if srv.suspended else 'Suspend'}}</button>
<button name=action value=reinstall class="btn" onclick="return ask('Re-run install script?')">Reinstall</button>
<button name=action value=delete class="btn err" onclick="return ask('Permanently delete this server and all files?')">Delete</button></form></div></div></div>{% endblock %}"""

T["a_activity.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Activity Log <small>Latest 300 events.</small></h1><div class="box pri"><div class=bb><table>
<tr><th>Time (UTC)</th><th>User</th><th>Event</th><th>Server</th><th>IP</th></tr>{% for r in rows %}<tr><td>{{r.created}}</td><td>{{r.username or 'system'}}</td><td>{{r.event}}</td>
<td>{{r.sname or '-'}}</td><td>{{r.ip}}</td></tr>{% endfor %}</table></div></div>{% endblock %}"""

T["playit.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class="grid g2"><div class=card><h3>Connect to playit.gg</h3>
<p class=muted>playit.gg gives your server a public address with no port forwarding. Players connect to that address instead of your IP.</p>
<ol class=muted style="padding-left:18px"><li>Open <a href="https://playit.gg/account/agents" target=_blank rel=noopener>playit.gg/account/agents</a>, create an agent and copy its <b>secret key</b>.</li>
<li>Paste it below and save.</li><li>On playit.gg add a tunnel (Minecraft Java for Minecraft, or a custom TCP/UDP one) pointing to <span class=mono>127.0.0.1:{{srv.port}}</span>.</li>
<li>Press <b>Start agent</b>. The public address shows up on the right.</li></ol>
<form method=post>{{csrf_input}}<input type=hidden name=action value=save>
<label>Agent secret key {% if srv.playit_secret %}(saved: ****{{srv.playit_secret[-4:]}}){% endif %}</label><input name=secret type=password autocomplete=off placeholder="{{'leave blank to keep the saved key' if srv.playit_secret else 'paste your secret key'}}">
<label>Public address (filled in automatically; edit to override)</label><input name=address value="{{srv.playit_address or ''}}" placeholder="name.joinmc.link or xyz.gl.at.ply.gg:12345">
<label style="text-transform:none;font-size:14px"><input type=checkbox name=auto {{'checked' if srv.playit_auto}}> Start the agent automatically when the server starts</label>
<br><button class=btn>Save</button> {% if srv.playit_secret %}<button name=action value=clear class="btn err" onclick="return confirm('Remove the key and stop the agent?')">Remove key</button>{% endif %}</form></div>
<div class=card><h3>Your public address</h3><div class=mono id=addr style="font-size:22px;word-break:break-all;margin:6px 0">...</div>
<button class="btn g sm" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('addr').textContent)">Copy</button>
<span class=pill id=run style="margin-left:8px">...</span>
{% if srv.playit_secret %}<div style="margin-top:12px;display:flex;gap:6px"><button class="btn ok sm" onclick="ag('start')">Start agent</button><button class="btn g sm" onclick="ag('stop')">Stop agent</button></div>{% endif %}
<div id=err class=muted style="margin-top:10px;color:#e5484d"></div>
<h3 style="margin-top:16px">Tunnels on your playit account</h3><table><tr><th>Name</th><th>Address</th><th>Points to</th><th>Proto</th><th></th></tr><tbody id=tb></tbody></table></div></div>
<div class=card><h3>Agent log</h3><pre id=log class=mono style="background:#0e1319;padding:10px;border-radius:5px;max-height:260px;overflow:auto;white-space:pre-wrap">(not started)</pre></div>{% endblock %}
{% block js %}<script>
const ID="{{srv.short}}";
async function st(){try{const j=await api('/api/server/'+ID+'/playit/status');
document.getElementById('addr').textContent=j.address||'(not detected yet)';
document.getElementById('run').textContent=j.running?'agent running':(j.starting?'agent starting...':'agent stopped');
let h='';(j.tunnels||[]).forEach(t=>{h+='<tr><td>'+esc(t.name)+'</td><td class=mono>'+esc(t.address||'-')+'</td><td class=mono>'+esc(t.local)+'</td><td>'+esc(t.proto)+'</td><td>'+(t.matched?'<span class=pill>this server</span>':'')+'</td></tr>'});
document.getElementById('tb').innerHTML=h||'<tr><td colspan=5 class=muted>No tunnels found yet.</td></tr>';
document.getElementById('err').textContent=[j.error,j.api_error].filter(Boolean).join(' | ');
if(j.logs&&j.logs.length){const l=document.getElementById('log');l.textContent=j.logs.join(String.fromCharCode(10));l.scrollTop=l.scrollHeight}}catch(e){document.getElementById('err').textContent=e.message}}
async function ag(a){try{const j=await api('/api/server/'+ID+'/playit/'+a,{});alert(j.msg||'ok');st()}catch(e){alert(e.message)}}
st();setInterval(st,4000)</script>{% endblock %}"""

T["terminal.html"] = """{% extends 'server_base.html' %}{% block sbody %}
<div class=card style="padding:12px"><div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px">
<div><span id=dot class="dot offline"></span><b id=state>offline</b> <span class=pill id=iso style="margin-left:8px">isolation: -</span></div>
{% if 'control' in perms %}<div style="display:flex;gap:6px"><button class="btn ok sm" onclick="pw('start')">Start terminal</button><button class="btn warn sm" onclick="pw('restart')">Restart</button>
<button class="btn g sm" onclick="pw('stop')">Exit</button><button class="btn err sm" onclick="pw('kill')">Kill</button></div>{% endif %}</div>
<div id=banner class="alert danger" style="display:none"></div>
<div id=xt style="height:min(60vh,640px);min-height:320px;background:#0e1319;border-radius:6px;padding:6px"></div>
<div id=fb style="display:none"><pre id=fbout class=mono style="background:#0e1319;height:440px;overflow:auto;margin:0;padding:8px;white-space:pre-wrap"></pre>
<input id=fbin class=mono placeholder="Simple mode (xterm.js could not load): type a command and press Enter"></div></div>
<div class="grid g4"><div class=stat><span>CPU</span><b id=cpu>0%</b></div><div class=stat><span>Memory</span><b id=mem>0 B</b></div>
<div class=stat><span>Disk</span><b id=disk>0 B</b></div><div class=stat><span>Network</span><b id=net>-</b></div></div>{% endblock %}
{% block js %}<link rel=stylesheet href="https://cdnjs.cloudflare.com/ajax/libs/xterm/5.3.0/xterm.min.css">
<script src="https://cdnjs.cloudflare.com/ajax/libs/xterm/5.3.0/xterm.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/xterm-addon-fit/0.8.0/xterm-addon-fit.min.js"></script><script>
const ID="{{srv.short}}";let since=0,term=null,fit=null,pend='',tmr=null;
const ESC=new RegExp(String.fromCharCode(27)+'\\[[0-9;?]*[A-Za-z]','g');
async function flush(){const d=pend;pend='';tmr=null;if(d){try{await api('/api/server/'+ID+'/stdin',{data:d})}catch(e){}}}
if(typeof Terminal!=='undefined'){term=new Terminal({cursorBlink:true,fontSize:14,fontFamily:'Consolas,Menlo,monospace',theme:{background:'#0e1319'}});
if(typeof FitAddon!=='undefined'){fit=new FitAddon.FitAddon();term.loadAddon(fit)}
term.open(document.getElementById('xt'));if(fit)fit.fit();
term.onData(d=>{pend+=d;if(!tmr)tmr=setTimeout(flush,15)});
term.onResize(z=>{api('/api/server/'+ID+'/term/resize',{cols:z.cols,rows:z.rows}).catch(()=>{})});
window.addEventListener('resize',()=>{if(fit)fit.fit()})}
else{document.getElementById('xt').style.display='none';document.getElementById('fb').style.display='block';
document.getElementById('fbin').addEventListener('keydown',e=>{if(e.key==='Enter'){pend+=e.target.value+String.fromCharCode(10);e.target.value='';flush()}})}
async function poll(){try{const j=await api('/api/server/'+ID+'/term?since='+since);if(j.reset&&term)term.reset();
if(j.d){if(term)term.write(j.d);else{const o=document.getElementById('fbout');o.textContent+=j.d.replace(ESC,'');o.scrollTop=o.scrollHeight}}
since=j.n;document.getElementById('state').textContent=j.state;document.getElementById('dot').className='dot '+j.state;document.getElementById('banner').style.display='none'}
catch(e){const b=document.getElementById('banner');b.style.display='block';b.textContent=e.message}}
async function stats(){try{const r=await api('/api/server/'+ID+'/stats');document.getElementById('cpu').textContent=r.cpu+'%';
document.getElementById('mem').textContent=human(r.mem)+(r.mem_limit?' / '+human(r.mem_limit):'');
document.getElementById('disk').textContent=human(r.disk)+(r.disk_limit?' / '+human(r.disk_limit):'');
document.getElementById('iso').textContent='isolation: '+(r.iso||'-');
document.getElementById('net').textContent=r.metered?(human(r.net_rx_rate||0)+'/s in, '+human(r.net_tx_rate||0)+'/s out'):'not metered'}catch(e){}}
async function pw(a){try{const j=await api('/api/server/'+ID+'/power',{action:a});if(!j.ok)alert(j.msg)}catch(e){alert(e.message)}}
poll();stats();setInterval(poll,250);setInterval(stats,2500)</script>{% endblock %}"""

T["new_server.html"] = """{% extends 'client_base.html' %}{% block body %}<h2 style="color:#fff">Create a server</h2>
<div class=card><p class=muted>Plan: <b>{{lim.plan_name}}</b>. Left: {{ rem.c if rem.c is not none else 'unlimited' }} servers,
{{ (rem.m ~ ' MB') if rem.m is not none else 'unlimited' }} RAM, {{ (rem.cpu ~ '%') if rem.cpu is not none else 'unlimited' }} CPU,
{{ (rem.d ~ ' MB') if rem.d is not none else 'unlimited' }} storage.</p>
<form method=post>{{csrf_input}}<div class="grid g2"><div><label>Name</label><input name=name required maxlength=60></div>
<div><label>Software</label><select name=egg_id id=egg onchange="vars_()">{% for e in eggs %}<option value="{{e.id}}">{{e.nest}} - {{e.name}}</option>{% endfor %}</select></div>
<div><label>RAM (MB)</label><input name=memory type=number value="{{ [1024, rem.m]|min if rem.m is not none else 1024 }}"></div>
<div><label>Storage (MB)</label><input name=disk type=number value="{{ [2048, rem.d]|min if rem.d is not none else 2048 }}"></div>
<div><label>CPU limit (%)</label><input name=cpu type=number value="{{ [100, rem.cpu]|min if rem.cpu is not none else 100 }}"></div></div>
<h3 style="margin-top:16px">Settings</h3><div id=vars class="grid g2"></div><br><button class="btn ok">Create server</button> <a class="btn g" href="/">Cancel</a></form>
{% if not eggs %}<p class=muted>Your plan does not include any software yet.</p>{% endif %}</div>{% endblock %}
{% block js %}<script>const V={{ var_map|tojson }};function vars_(){const el=document.getElementById('egg');if(!el)return;let h='';(V[el.value]||[]).forEach(v=>{h+='<div><label>'+esc(v.name)+'</label><input name="var_'+v.id+'" value="'+esc(v.default_value||'')+'"><small class=muted>'+esc(v.description||'')+'</small></div>'});document.getElementById('vars').innerHTML=h}vars_()</script>{% endblock %}"""

T["api_docs.html"] = """<!doctype html><html><head><meta charset=utf-8><title>{{panel_name}} API</title><meta name=viewport content="width=device-width,initial-scale=1"><style>""" + CLIENT_CSS + """
pre{background:#0e1319;border:1px solid var(--bd);border-radius:6px;padding:10px;overflow:auto}td code{color:#7fd1ff}</style></head><body>
<nav class=top><a class=brand href="/">{{panel_name}}</a><a href="/">Panel</a></nav><div class=wrap><h2 style="color:#fff">{{panel_name}} API</h2>
<div class=card><h3>Authentication</h3><p>Create a key under <b>Account &rarr; API keys</b> (client key, <code>ptlc_...</code>, if your plan allows it) or <b>Admin &rarr; API Keys</b>
(application key, <code>ptla_...</code>). Send it as a header on every request:</p>
<pre>curl -H "Authorization: Bearer YOUR_KEY" -H "Content-Type: application/json" <span class=base></span>/api/client</pre>
<p class=muted>Responses are JSON. Errors look like <code>{"error": "..."}</code>. Requests are rate limited per key (default 120/minute, HTTP 429).</p></div>
<div class=card><h3>Client API (user keys)</h3><table><tr><th>Method</th><th>Path</th><th>Description</th></tr>
<tr><td>GET</td><td><code>/api/client</code></td><td>Your servers</td></tr><tr><td>GET</td><td><code>/api/client/account</code></td><td>Your plan, limits and usage</td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}</code></td><td>Server details + live resources (cpu, mem, disk, network)</td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}/resources</code></td><td>Live resources</td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}/console?since=0</code></td><td>Console lines after position <code>since</code></td></tr>
<tr><td>POST</td><td><code>/api/client/servers/{id}/power</code></td><td>Body <code>{"action":"start|stop|restart|kill"}</code></td></tr>
<tr><td>POST</td><td><code>/api/client/servers/{id}/command</code></td><td>Body <code>{"command":"say hi"}</code></td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}/files?path=/</code></td><td>List files</td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}/files/read?path=/server.properties</code></td><td>Read a file</td></tr>
<tr><td>POST</td><td><code>/api/client/servers/{id}/files/write</code></td><td>Body <code>{"path":"/a.txt","content":"..."}</code></td></tr>
<tr><td>POST</td><td><code>/api/client/servers/{id}/files/delete</code></td><td>Body <code>{"path":"/","names":["a.txt"]}</code></td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}/mcstatus</code></td><td>Minecraft player count</td></tr>
<tr><td>GET</td><td><code>/api/client/servers/{id}/playit/status</code></td><td>playit.gg tunnel address</td></tr></table>
<p class=muted>{id} is the server identifier (8 characters) or its UUID.</p></div>
<div class=card><h3>Application API (admin keys)</h3><table><tr><th>Method</th><th>Path</th><th>Description</th></tr>
<tr><td>GET / POST</td><td><code>/api/application/users</code></td><td>List / create users (<code>username,email,password,plan_id,root_admin</code>)</td></tr>
<tr><td>GET / PATCH / DELETE</td><td><code>/api/application/users/{id}</code></td><td>Read, update (<code>plan_id, plan_expires, disabled, approved, overrides, password...</code>) or delete</td></tr>
<tr><td>GET / POST</td><td><code>/api/application/servers</code></td><td>List / create (<code>owner_id, name, egg_id, memory, cpu, disk, node_id?, port?, variables?</code>)</td></tr>
<tr><td>GET / DELETE</td><td><code>/api/application/servers/{id}</code></td><td>Read (with resources) or delete</td></tr>
<tr><td>POST</td><td><code>/api/application/servers/{id}/suspend | unsuspend | power | command | reinstall</code></td><td>Server actions</td></tr>
<tr><td>GET</td><td><code>/api/application/nodes | eggs | plans | stats</code></td><td>Reference data and panel statistics</td></tr></table>
<pre>curl -X POST -H "Authorization: Bearer ptla_..." -H "Content-Type: application/json" \\
  -d '{"owner_id":1,"name":"My MC","egg_id":1,"memory":2048,"disk":5000}' <span class=base></span>/api/application/servers</pre></div></div>
<script>document.querySelectorAll('.base').forEach(e=>e.textContent=location.origin)</script></body></html>"""

T["a_plans.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Plans <small>What each account is allowed to have.</small></h1>
<div class="box pri"><div class=bb><table><tr><th>Name</th><th>Servers</th><th>RAM</th><th>CPU</th><th>Storage</th><th>Bandwidth</th><th>Users</th><th></th></tr>
{% for p in rows %}<tr><td><a href="/admin/plans/{{p.id}}">{{p.name}}</a> {% if p.id|string==default %}<span class="lbl b">default</span>{% endif %}</td>
<td>{{ p.max_servers or 'unlimited' }}</td><td>{{ (p.max_memory ~ ' MB') if p.max_memory else 'unlimited' }}</td><td>{{ (p.max_cpu ~ '%') if p.max_cpu else 'unlimited' }}</td>
<td>{{ (p.max_disk ~ ' MB') if p.max_disk else 'unlimited' }}</td><td>{{ (p.bandwidth_gb ~ ' GB/mo') if p.bandwidth_gb else 'unlimited' }}</td><td>{{p.uc}}</td>
<td><form method=post style="display:inline">{{csrf_input}}<input type=hidden name=id value="{{p.id}}"><button name=action value=default class="btn sm">Make default</button>
<button name=action value=delete class="btn sm err" onclick="return ask()">Delete</button></form></td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create Plan</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=create><label>Name</label><input name=name required>
<label>Description</label><input name=description></div><div class=bf><button class="btn ok">Create &amp; edit</button></div></form></div>{% endblock %}"""

T["a_plan.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{p.name}} <small>Plan</small></h1><form method=post><div class=g2>
<div class="box pri"><div class=bh>Details &amp; limits <small style="font-size:12px;color:#777">0 = unlimited</small></div><div class=bb>{{csrf_input}}
<label>Name</label><input name=name value="{{p.name}}" required><label>Description</label><input name=description value="{{p.description or ''}}"><label>Price label</label><input name=price value="{{p.price or ''}}">
<div class=g2><div><label>Max servers</label><input name=max_servers type=number value="{{p.max_servers}}"></div><div><label>Max RAM (MB, total)</label><input name=max_memory type=number value="{{p.max_memory}}"></div>
<div><label>Max CPU (%, total)</label><input name=max_cpu type=number value="{{p.max_cpu}}"></div><div><label>Max storage (MB, total)</label><input name=max_disk type=number value="{{p.max_disk}}"></div>
<div><label>Backups per server</label><input name=max_backups type=number value="{{p.max_backups}}"></div><div><label>Bandwidth (GB / month, in + out)</label><input name=bandwidth_gb type=number value="{{p.bandwidth_gb}}"></div></div>
<label><input type=checkbox name=meter {{'checked' if p.meter}}> Always meter network traffic for servers on this plan</label></div></div>
<div class="box warn"><div class=bh>What they can use</div><div class=bb>
<label><input type=checkbox name=can_create {{'checked' if p.can_create}}> Can create their own servers</label><label><input type=checkbox name=can_playit {{'checked' if p.can_playit}}> playit.gg tunnels</label>
<label><input type=checkbox name=can_api {{'checked' if p.can_api}}> API keys</label><label><input type=checkbox name=can_subusers {{'checked' if p.can_subusers}}> Add other users to a server</label>
<label><input type=checkbox name=can_schedules {{'checked' if p.can_schedules}}> Schedules</label><label><input type=checkbox name=can_backups {{'checked' if p.can_backups}}> Backups</label>
<label style="margin-top:16px">Allowed software</label><label style="font-weight:400"><input type=checkbox name=all_eggs {{'checked' if all_eggs}}> <b>Everything</b></label>
{% for e in eggs %}<label style="font-weight:400"><input type=checkbox name="egg_{{e.id}}" {{'checked' if e.id in sel_eggs}}> {{e.nest}} - {{e.name}}</label>{% endfor %}
<label style="margin-top:16px">Allowed nodes</label><label style="font-weight:400"><input type=checkbox name=all_nodes {{'checked' if all_nodes}}> <b>All nodes</b></label>
{% for n in nodes %}<label style="font-weight:400"><input type=checkbox name="node_{{n.id}}" {{'checked' if n.id in sel_nodes}}> {{n.name}}</label>{% endfor %}</div></div></div>
<button class="btn ok">Save plan</button> <a class=btn href="/admin/plans">Back</a></form>{% endblock %}"""

T["a_users.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Users <small>All registered users.</small></h1>
<div class="box pri"><div class=bh>User List<form style="display:flex;gap:4px"><input name=q value="{{search}}" placeholder=Search style="width:200px"><button class="btn sm">Go</button></form></div>
<div class=bb><table><tr><th>ID</th><th>Email</th><th>Username</th><th>Plan</th><th>Servers</th><th>Status</th><th></th></tr>{% for u in rows %}
<tr><td>{{u.id}}</td><td><a href="/admin/users/{{u.id}}">{{u.email}}</a></td><td>{{u.username}}</td><td>{{ 'Admin' if u.root_admin else (u.plan or '-') }}</td><td>{{u.sc}}</td>
<td>{% if u.root_admin %}<span class="lbl g">admin</span> {% endif %}{% if u.disabled %}<span class="lbl r">disabled</span> {% endif %}{% if not u.approved %}<span class="lbl y">pending</span>{% endif %}</td>
<td>{% if not u.approved %}<form method=post action="/admin/users/{{u.id}}">{{csrf_input}}<input type=hidden name=action value=approve><button class="btn sm ok">Approve</button></form>{% endif %}</td></tr>{% endfor %}</table></div></div>
<div class="box ok"><div class=bh>Create User</div><form method=post><div class=bb><div class=g3>{{csrf_input}}
<div><label>Username</label><input name=username required></div><div><label>Email</label><input name=email type=email required></div>
<div><label>Password</label><input name=password type=password required minlength=8></div><div><label>First name</label><input name=first_name required></div>
<div><label>Last name</label><input name=last_name required></div><div><label>Plan</label><select name=plan_id><option value="">(default plan)</option>{% for p in plans %}<option value="{{p.id}}">{{p.name}}</option>{% endfor %}</select></div>
<div><label>Administrator</label><input type=checkbox name=root_admin></div></div></div><div class=bf><button class="btn ok">Create User</button></div></form></div>{% endblock %}"""

T["a_user.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>{{u.username}} <small>{{u.email}}</small></h1>
<div class=g2><form method=post class="box pri"><div class=bh>Account</div><div class=bb>{{csrf_input}}
<label>Username</label><input name=username value="{{u.username}}"><label>Email</label><input name=email value="{{u.email}}">
<label>First name</label><input name=first_name value="{{u.first_name}}"><label>Last name</label><input name=last_name value="{{u.last_name}}">
<label>New password (blank = unchanged)</label><input name=password type=password>
<label><input type=checkbox name=root_admin {{'checked' if u.root_admin}}> Administrator</label>
<label><input type=checkbox name=approved {{'checked' if u.approved}}> Approved (can sign in)</label>
<label><input type=checkbox name=disabled {{'checked' if u.disabled}}> Disabled (cannot sign in, servers keep running)</label></div>
<div class=bh>Plan &amp; limits</div><div class=bb><label>Plan</label><select name=plan_id><option value="">(default plan)</option>{% for p in plans %}<option value="{{p.id}}" {{'selected' if u.plan_id==p.id}}>{{p.name}}</option>{% endfor %}</select>
<label>Plan expires (date, blank = never; falls back to the default plan)</label><input name=plan_expires type=date value="{{u.plan_expires or ''}}">
<p class=muted>Override limits for this user only (blank = use the plan; 0 = unlimited):</p><div class=g3>
<div><label>Servers</label><input name=ov_max_servers value="{{ov.max_servers if 'max_servers' in ov}}"></div><div><label>RAM MB</label><input name=ov_max_memory value="{{ov.max_memory if 'max_memory' in ov}}"></div>
<div><label>CPU %</label><input name=ov_max_cpu value="{{ov.max_cpu if 'max_cpu' in ov}}"></div><div><label>Storage MB</label><input name=ov_max_disk value="{{ov.max_disk if 'max_disk' in ov}}"></div>
<div><label>Backups</label><input name=ov_max_backups value="{{ov.max_backups if 'max_backups' in ov}}"></div><div><label>Bandwidth GB</label><input name=ov_bandwidth_gb value="{{ov.bandwidth_gb if 'bandwidth_gb' in ov}}"></div></div></div>
<div class=bf><button class="btn ok">Save</button></div></form>
<div><div class="box warn"><div class=bh>Usage</div><div class=bb><p>Plan in effect: <b>{{lim.plan_name}}</b></p><p>{{usage.c}} servers &middot; {{usage.m}} MB RAM &middot; {{usage.cpu}}% CPU &middot; {{usage.d}} MB storage allocated</p>
<table>{% for s in svs %}<tr><td><a href="/admin/servers/{{s.id}}">{{s.name}}</a></td></tr>{% else %}<tr><td class=muted>No servers</td></tr>{% endfor %}</table></div></div>
<div class="box warn"><div class=bh>Support</div><form method=post action="/admin/users/{{u.id}}/impersonate"><div class=bb>{{csrf_input}}<button class="btn warn">Log in as this user</button></div></form></div>
<div class="box err"><div class=bh>Delete User</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=delete><button class="btn err" onclick="return ask()">Delete</button></div></form></div></div></div>{% endblock %}"""

T["a_settings.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>Settings</h1><form method=post>{{csrf_input}}<div class=g2>
<div class="box pri"><div class=bh>General</div><div class=bb><label>Panel name</label><input name=name value="{{panel_name}}"><label>Accent color (client area)</label>
<input name=accent type=color value="{{accent}}" style="height:38px;width:90px"><label>Announcement shown on every user's dashboard</label><input name=motd value="{{motd}}"></div></div>
<div class="box ok"><div class=bh>Access &amp; sign-ups</div><div class=bb>
<label><input type=checkbox name=allow_login {{'checked' if v.allow_login}}> Allow users to log in (untick for maintenance; admins can still log in)</label>
<label>Message shown when logins are off</label><input name=maintenance_message value="{{maint}}" placeholder="Back soon!">
<label><input type=checkbox name=allow_register {{'checked' if v.allow_register}}> Allow public sign-ups</label>
<label><input type=checkbox name=registration_approval {{'checked' if v.registration_approval}}> New accounts need admin approval</label>
<label>Plan given to new sign-ups</label><select name=default_plan>{% for p in plans %}<option value="{{p.id}}" {{'selected' if p.id|string==default_plan}}>{{p.name}}</option>{% endfor %}</select></div></div>
<div class="box warn"><div class=bh>What users may do</div><div class=bb>
<label><input type=checkbox name=allow_user_create {{'checked' if v.allow_user_create}}> Users can create and delete their own servers (still limited by their plan)</label>
<label>Port range for self-service servers (auto-assigned)</label><input name=user_port_range value="{{ports}}">
<label><input type=checkbox name=allow_api_keys {{'checked' if v.allow_api_keys}}> Allow users to create API keys (still needs a plan with API access)</label>
<label>API rate limit (requests / minute / key, 0 = none)</label><input name=api_rate_limit type=number value="{{rate}}"></div></div>
<div class="box err"><div class=bh>Resource enforcement</div><div class=bb>
<label><input type=checkbox name=enforce_memory {{'checked' if v.enforce_memory}}> Kill servers that exceed their RAM limit</label><label>RAM grace (%) - JVMs use more than -Xmx</label><input name=mem_grace type=number value="{{grace}}">
<label><input type=checkbox name=enforce_disk {{'checked' if v.enforce_disk}}> Stop servers that exceed their storage limit (terminals always do)</label>
<label><input type=checkbox name=enforce_cpu {{'checked' if v.enforce_cpu}}> Lower the priority of servers over their CPU limit (soft cap, needs psutil)</label></div></div>
<div class="box pri"><div class=bh>playit.gg</div><div class=bb><label>Agent command override (optional; placeholders {bin} {secret} {secret_file})</label><input name=playit_cmd value="{{playit_cmd}}">
<label>Agent download URL override (optional)</label><input name=playit_url value="{{playit_url}}"></div></div></div>
<button class="btn ok">Save settings</button></form>
<div class="box warn"><div class=bh>Database backup</div><div class=bb><a class=btn href="/admin/settings/backup-db">Download panel.db</a></div></div>{% endblock %}"""

T["a_api.html"] = """{% extends 'admin_base.html' %}{% block body %}<h1>API Keys <small>Application keys control the whole panel. <a href="/api/docs">API docs</a></small></h1>
<div class="box ok"><div class=bh>Create application key</div><form method=post><div class=bb>{{csrf_input}}<input type=hidden name=action value=create><label>Description</label><input name=memo placeholder="e.g. billing system"></div>
<div class=bf><button class="btn ok">Create</button></div></form></div>
<div class="box pri"><div class=bh>All keys</div><div class=bb><table><tr><th>Key</th><th>Type</th><th>Owner</th><th>Description</th><th>Last used</th><th></th></tr>{% for k in keys %}
<tr><td><code>{{k.identifier}}...</code></td><td>{{k.kind or 'client'}}</td><td>{{k.username}}</td><td>{{k.memo}}</td><td>{{k.last_used or 'never'}}</td>
<td><form method=post>{{csrf_input}}<input type=hidden name=action value=delete><input type=hidden name=id value="{{k.id}}"><button class="btn sm err" onclick="return ask()">Delete</button></form></td></tr>{% endfor %}</table></div></div>{% endblock %}"""

app.jinja_loader = DictLoader(T)


# ----------------------------------------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------------------------------------
def shutdown_all():
    for _pr in list(PROCS.values()):
        try:
            stop_meter(_pr)
        except Exception:
            pass
    for sid in list(PLAYIT):
        try:
            playit_stop(sid)
        except Exception:
            pass
    for pr in list(PROCS.values()):
        if pr.p and pr.p.poll() is None:
            try:
                kill_tree(pr)
            except Exception:
                pass


if __name__ == "__main__":
    import atexit

    def _autostart():
        for r in q("""select s.id from servers s join nodes n on n.id=s.node_id
                      where s.autostart=1 and s.installed=1 and s.suspended=0 and n.is_local=1"""):
            start_server(r["id"])
            time.sleep(2)

    if NODE_MODE:
        if not NODE_TOKEN:
            sys.exit("Node mode needs a token: python panel.py --node --token <token>  (copy it from Admin > Nodes > your node)")
        init_db(seed=False)
        nport = int(_arg("--port", "8081"))
        nhost = _arg("--host", "0.0.0.0")
        threading.Thread(target=monitor_loop, daemon=True).start()
        threading.Thread(target=_autostart, daemon=True).start()
        atexit.register(shutdown_all)
        ssl_ctx = (_arg("--cert"), _arg("--key")) if _arg("--cert") and _arg("--key") else None
        print("=" * 60)
        print(" %s node daemon v%s listening on %s://%s:%d" % (PANEL_NAME, VERSION, "https" if ssl_ctx else "http", nhost, nport))
        print(" Data directory: %s" % DATA_DIR)
        print(" Docker mode: %s | psutil: %s" % (USE_DOCKER, bool(psutil)))
        print("=" * 60)
        app.run(host=nhost, port=nport, threaded=True, debug=False, ssl_context=ssl_ctx)
    else:
        init_db()
        threading.Thread(target=scheduler_loop, daemon=True).start()
        threading.Thread(target=monitor_loop, daemon=True).start()
        threading.Thread(target=node_monitor_loop, daemon=True).start()
        threading.Thread(target=plan_enforcer_loop, daemon=True).start()
        threading.Thread(target=_autostart, daemon=True).start()
        atexit.register(shutdown_all)
        print("=" * 60)
        print(" %s v%s running on http://%s:%d" % (PANEL_NAME, VERSION, "localhost" if HOST == "0.0.0.0" else HOST, PORT))
        print(" Data directory: %s" % DATA_DIR)
        print(" Docker mode: %s | psutil: %s" % (USE_DOCKER, bool(psutil)))
        print("=" * 60)
        app.run(host=HOST, port=PORT, threaded=True, debug=False)
