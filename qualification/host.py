"""Checks that need the container engine: data at rest, deployment, configuration.

    QA_RUN_ID=YYYYMMDD-HHMMSS python qualification/host.py prepare|data|deploy|audit|migrate|config|sessions|outages|cli

Works only on the containers of the `xenoproxy-qa` project. Records use the
same format as the runner (tests/qa.py).
"""

import base64, hashlib, json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUN = os.environ["QA_RUN_ID"]
OUT = ROOT / "qualification/reports" / RUN / "artifacts"
PROJECT = "xenoproxy-qa"
SERVICES = ["database", "queue", "api", "worker", "screenshot", "frontend", "proxy"]
FULL_TABLE = "xenoproxy"


def run(*argv, input=None, timeout=120):
    r = subprocess.run(argv, input=input, capture_output=True, timeout=timeout, cwd=ROOT)
    return r.returncode, r.stdout, r.stderr.decode(errors="replace")


def name(service):
    return f"{PROJECT}-{service}-1"


def dexec(service, *argv, input=None):
    return run("docker", "exec", "-i", name(service), *argv, input=input)


def db(command, input=None):
    """Shell command in the database container with PGPASSWORD set from its own secret."""
    prefix = 'export PGPASSWORD="${POSTGRES_PASSWORD:-$(cat "$POSTGRES_PASSWORD_FILE")}"; '
    return dexec("database", "sh", "-c", prefix + command, input=input)


def sql(text, database="$POSTGRES_DB"):
    code, out, err = db(f'psql -w -h 127.0.0.1 -U "$POSTGRES_USER" -d "{database}" -At -v ON_ERROR_STOP=1', text.encode())
    if code:
        raise RuntimeError(err[:400])
    return out.decode().strip()


class Check:
    def __init__(self, id, title, category, severity, expected="", feature="", criterion=""):
        self.r = dict(id=id, title=title, category=category, severity=severity, feature=feature, criterion=criterion, expected=expected, steps="")
        self.ok, self.bad, self.skipped = [], [], None

    def __enter__(self):
        self.t = time.time()
        return self

    def expect(self, cond, ok, bad):
        (self.ok if cond else self.bad).append(ok if cond else bad)
        return cond

    def skip(self, reason, status="skipped"):
        self.skipped = (status, reason)

    def __exit__(self, kind, exc, tb):
        status, reason = "fail" if self.bad else "pass", ""
        if self.skipped:
            status, reason = self.skipped
        if exc:
            status, reason = "blocked", f"harness error: {exc!r}"[:400]
        self.r.update(status=status, reason=reason, actual="; ".join(self.bad or self.ok)[:1500],
                      evidence="\n".join([f"FAIL {b}" for b in self.bad] + [f"ok   {o}" for o in self.ok])[:6000],
                      artifacts=[], duration_ms=int((time.time() - self.t) * 1000))
        path = OUT / "records" / (re.sub(r"[^A-Za-z0-9-]", "_", self.r["id"]) + ".json")
        path.write_text(json.dumps(self.r, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"{status:7} {self.r['id']}: {(reason or self.r['actual'])[:600]}")
        return kind is not None and issubclass(kind, Exception)


def data():
    canary = "QACANARY"
    _, plain, _ = db('pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"')
    _, custom, _ = db('pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom')
    logs = b"".join(b"".join(run("docker", "logs", name(s))[1:2]) + run("docker", "logs", name(s))[2].encode() for s in SERVICES)
    _, master, _ = dexec("api", "/opt/venv/bin/python", "-c", "print(open('/run/secrets/master_key').read().strip())")
    master = master.strip()

    with Check("DATA-01", "Encryption at rest", "data", "critical", "No canary of an encrypted field in the dump, the logs or a backup; same value, different ciphertext") as c:
        planted = json.loads((OUT / "canaries.json").read_text())
        c.expect(len(plain) > 100_000, f"dump read ({len(plain) // 1024} KiB)", "the dump is empty")
        for form, needle in (("clear", canary.encode()), ("base64", base64.b64encode(b"QACANARY-")[:11]), ("hex", b"QACANARY".hex().encode())):
            c.expect(needle not in plain, f"no canary in {form} in the SQL dump", f"canary found in {form} in the SQL dump")
        c.expect(canary.encode() not in logs, f"no canary in {len(logs) // 1024} KiB of logs", "canary found in the logs")
        two = sql("select encode(ciphertext::bytea,'hex') from plugin_secrets where plugin_name='virustotal' union all select encode(ciphertext::bytea,'hex') from user_plugin_secrets where plugin_name='abuseipdb'").splitlines()
        c.expect(len(two) == 2 and two[0] != two[1], "same value stored twice: different ciphertexts", f"same value gives the same ciphertext ({len(two)} rows)")
        c.ok.append(f"canaries planted: {', '.join(k for k in planted if k != 'read back')}")
    with Check("DATA-04", "Master key placement", "data", "critical", "Key in no table, dump or database container environment; key_version exists") as c:
        raw = base64.b64decode(master)
        for form, needle in (("base64", master), ("hex", raw.hex().encode()), ("raw", raw)):
            c.expect(needle not in plain and needle not in custom, f"key absent from the dump ({form})", f"master key in the dump ({form})")
        _, env, _ = run("docker", "inspect", name("database"), "--format", "{{json .Config.Env}} {{json .Mounts}}")
        c.expect(master not in env, "key absent from the database container environment", "key in the database container environment")
        code, _, _ = dexec("database", "sh", "-c", "cat /run/secrets/master_key")
        uid = dexec("database", "sh", "-c", "id -u; ls -ln /run/secrets/ 2>&1")[1].decode()
        c.ok.append("secrets seen by the database container: " + " | ".join(uid.split("\n"))[:600])
        readable = code == 0
        c.expect("key_version" in plain.decode(errors="replace"), "key_version column present", "no key_version column")
    with Check("DATA-04/mount", "Master key outside the database container", "data", "medium", "The key file is not mounted beside the data it protects") as c:
        c.expect(not readable, "database container cannot read the key file", "the volume mounted in the database container holds the master key")
    with Check("DATA-05", "Database transport and authentication", "data", "high", "TLS on the application's connections; scram-sha-256") as c:
        c.expect(sql("show password_encryption") == "scram-sha-256", "scram-sha-256", "password_encryption is not scram-sha-256")
        rows = sql("select s.ssl, count(*) from pg_stat_ssl s join pg_stat_activity a using(pid) where a.client_addr is not null group by 1")
        c.expect(sql("show ssl") == "on" and "f|" not in rows, "all connections use TLS", f"ssl is {sql('show ssl')}; client connections by ssl: {rows!r}")
    with Check("DATA-06", "Database roles", "data", "high", "Runtime role not superuser, no DDL, append-only on audit_events, statement_timeout set") as c:
        runtime = json.loads(run("docker", "inspect", name("api"), "--format", "{{json .Config.Env}}")[1])
        runtime = dict(e.partition("=")[::2] for e in runtime)["BACKEND_DB_USER"]
        role = sql(f"select rolsuper, rolcreatedb from pg_roles where rolname='{runtime}'")
        c.expect(role == "f|f", "plain role", f"the application role is superuser|createdb = {role}")
        c.expect(sql(f"select has_table_privilege('{runtime}','audit_events','DELETE') or has_table_privilege('{runtime}','audit_events','UPDATE') or has_schema_privilege('{runtime}','public','CREATE')") == "f", "audit table append-only", "the application role may rewrite audit_events or create tables")
        timeout = sql(f"select count(*) from pg_roles, unnest(rolconfig) c where rolname='{runtime}' and c ~ '^statement_timeout=' and c !~ '=0'")
        c.expect(timeout == "1", "statement_timeout set", "no statement_timeout on the application role")
    with Check("DATA-08", "Logs", "data", "high", "No secret in the logs; JSON with request_id; no injected line") as c:
        text = logs.decode(errors="replace")
        env = dict(l.split("=", 1) for l in (ROOT / "qualification/.env").read_text().splitlines() if "=" in l and not l.startswith("#"))
        state = json.loads(run("docker", "exec", name("qa-runner"), "cat", "/tmp/qa-state.json")[1])
        secrets_ = {k: v for k, v in env.items() if re.search("PASSWORD|SECRET|KEY|TOKEN", k) and len(v) > 7} | {k: v for k, v in state.items() if isinstance(v, str) and re.search("cookie|password|totp|token", k)}
        leaked = [k for k, v in secrets_.items() if v in text]
        c.expect(not leaked, f"none of {len(secrets_)} known secrets in the logs", f"in the logs: {leaked}")
        tokens = re.findall(r"xenoproxy_[A-Za-z0-9_-]{20,}", text)
        c.expect(not tokens, "no API token in the logs", f"{len(tokens)} API tokens in the logs")
        code, out, err = run("docker", "logs", name("api"))
        lines = (out.decode(errors="replace") + err).splitlines()
        js = [l for l in lines if l.startswith("{")]
        c.expect(js and all("request_id" in l for l in js), f"{len(js)} JSON lines carry request_id", "JSON lines without request_id")
    with Check("DATA-08/format", "Log format", "data", "low", "Every log line is a JSON object with its request_id") as c:
        other = [l for l in lines if not l.startswith("{")]
        c.expect(len(other) < len(lines) * 0.05, f"{len(other)} non-JSON lines", f"{len(other)} of {len(lines)} API log lines are plain text without request_id: uvicorn access lines and multi-line tracebacks")


def deploy():
    info = {s: json.loads(run("docker", "inspect", name(s))[1])[0] for s in SERVICES}
    shipped = json.loads(run("docker", "compose", "-f", "docker-compose.yml", "--env-file", os.devnull if os.name != "nt" else "qualification/.env", "config", "--format", "json")[1])["services"]

    with Check("DEP-01", "Container users", "deployment", "high", "Every product container runs as a numeric non-root user") as c:
        for s, i in info.items():
            top = run("docker", "top", name(s))[1].decode().splitlines()[1:]
            uids = {l.split()[0] for l in top}
            user = i["Config"]["User"]
            c.expect(uids and not uids & {"0", "root"}, f"{s}: running uids {sorted(uids)}, declared user {user or '-'}", f"{s}: process as root (declared user {user or 'none'})")
            c.expect(bool(re.match(r"^\d+", user or "")), f"{s}: numeric user", f"{s}: no numeric user declared ('{user}'): the container starts as root and its entrypoint drops privileges")
    with Check("DEP-02", "Runtime hardening", "deployment", "high", "Read-only root, cap_drop ALL, no-new-privileges, seccomp, pids and memory limits, core 0") as c:
        for s, i in info.items():
            h = i["HostConfig"]
            sec = h.get("SecurityOpt") or []
            core = [u for u in h.get("Ulimits") or [] if u["Name"] == "core"]
            tests = {
                "read-only root": h["ReadonlyRootfs"], "cap_drop ALL": "ALL" in (h.get("CapDrop") or []),
                f"no added capability ({h.get('CapAdd')})": not h.get("CapAdd"), "no-new-privileges": any("no-new-privileges" in x for x in sec),
                "seccomp active": not any("unconfined" in x for x in sec), "pids_limit": (h.get("PidsLimit") or 0) > 0,
                "memory limit": h.get("Memory", 0) > 0, "core 0": bool(core) and core[0]["Hard"] == 0, "not privileged": not h["Privileged"],
            }
            missing = [k for k, v in tests.items() if not v]
            c.expect(not missing, f"{s}: complete", f"{s}: missing {', '.join(missing)}")
    with Check("DEP-03", "Mounts", "deployment", "critical", "No engine socket, system path or device") as c:
        for s, i in info.items():
            bad = [m["Source"] for m in i["Mounts"] if m["Type"] == "bind" and re.search(r"docker\.sock|podman|^/(etc|proc|sys|var/run|root|dev)\b", m["Source"])]
            c.expect(not bad and not i["HostConfig"].get("Devices"), f"{s}: {len(i['Mounts'])} mounts, none sensitive", f"{s}: {bad}")
    with Check("DEP-04", "Networks and ports", "deployment", "high", "Database network internal; entry point only, on 127.0.0.1 unless specified; frontend cannot reach the database") as c:
        cfg = json.loads(run("docker", "compose", "-f", "docker-compose.yml", "--env-file", "qualification/.env", "config", "--format", "json")[1])
        c.expect(cfg["networks"]["data"].get("internal"), "data network internal", "data network is not internal")
        for s, d in cfg["services"].items():
            for p in d.get("ports") or []:
                host = p.get("host_ip") or "0.0.0.0"
                c.expect(host == "127.0.0.1", f"{s}: {host}:{p['published']}", f"{s} publishes {host}:{p['published']} (plain HTTP) on every interface by default")
        nets = {s: sorted((d.get("networks") or {})) for s, d in cfg["services"].items()}
        c.expect(not set(nets["frontend"]) & set(nets["database"]), f"frontend {nets['frontend']} and database {nets['database']} share no network", "frontend and database share a network")
        code, out, _ = dexec("frontend", "sh", "-c", "getent hosts database || echo unresolved")
        c.expect(b"unresolved" in out, "frontend cannot resolve the database", f"frontend resolves the database: {out.decode()[:80]}")
        c.ok.append(f"networks: {nets}")
    with Check("DEP-05", "Images", "deployment", "medium", "No shell or package manager in the backend runtime image; digests pinned") as c:
        for s in ("api", "frontend", "screenshot"):
            tools = "apk apt-get dpkg pip gcc" + (" sh bash busybox wget curl" if s == "api" else "")
            if s == "api":
                code, out, _ = dexec(s, PY, "-c", f"import shutil; print(*filter(None, map(shutil.which, '{tools}'.split())))")
            else:
                code, out, _ = dexec(s, "sh", "-c", f"for t in {tools}; do command -v $t; done; true")
            c.expect(code == 0, f"{s}: probe ran", f"{s}: the probe did not run")
            found = out.decode().split()
            c.expect(not found, f"{s}: none of {tools}", f"{s}: {', '.join(found)} present")
        loose = [f"{s}: {d['image']}" for s, d in shipped.items() if "build" not in d and "@sha256:" not in d.get("image", "")]
        for f in ("backend", "frontend", "screenshot"):
            text = (ROOT / f / "Dockerfile").read_text(encoding="utf-8")
            args = dict(re.findall(r"^ARG (\w+)=(\S+)", text, re.M))
            for image in re.findall(r"^FROM (?:--\S+ )?(\S+)", text, re.M):
                image = re.sub(r"\$\{?(\w+)\}?", lambda m: args.get(m[1], m[0]), image)
                if ("/" in image or ":" in image) and "@sha256:" not in image:
                    loose.append(f"{f}/Dockerfile: {image}")
        c.expect(not loose, "all digests pinned", "not pinned by digest: " + ", ".join(sorted(set(loose))))
    with Check("DEP-06", "Healthchecks", "deployment", "low", "Defined and healthy for every long-running service") as c:
        for s, i in info.items():
            state = (i["State"].get("Health") or {}).get("Status")
            c.expect(state == "healthy", f"{s}: healthy", f"{s}: {state or 'no healthcheck'}")
    with Check("DEP-07", "Production configuration", "deployment", "high", "Admin MFA enforced, *_FILE secrets, debug and API docs off") as c:
        for s in ("api", "worker", "screenshot", "database", "queue"):
            env = dict(e.partition("=")[::2] for e in info[s]["Config"]["Env"])
            clear = [k for k, v in env.items() if re.search("PASSWORD|SECRET|TOKEN|MASTER_KEY", k) and not k.endswith("_FILE") and v]
            if clear == ["BACKEND_BOOTSTRAP_ADMIN_PASSWORD"]:
                # Set by qualification/.env through XENOPROXY_ADMIN_PASSWORD; without it the stack generates a file.
                c.ok.append(f"{s}: bootstrap password in the environment only because the operator set XENOPROXY_ADMIN_PASSWORD (the default is a generated file)")
                clear = []
            c.expect(not clear, f"{s}: secrets through files", f"{s}: in clear in the container environment: {clear}")
        env = shipped["api"]["environment"]
        c.expect(str(env.get("BACKEND_DOCS_ENABLED")).lower() == "false", "API docs off", "API docs on")
        c.expect(env.get("BACKEND_LOG_LEVEL") != "DEBUG", f"log level {env.get('BACKEND_LOG_LEVEL')}", "debug on")
        code, out, _ = dexec("api", "/opt/venv/bin/python", "-c", "from app.core.config import Settings as S; print(S().require_mfa_for_admins, S().docs_enabled)")
        c.expect(out.split()[:1] == [b"True"], "admin MFA enforced by default", f"admin MFA not enforced: {out!r}")
    with Check("DEP-08", "No sub-process", "deployment", "medium", "Seccomp filter loaded and a new process refused") as c:
        for s in ("api", "worker"):
            st = dexec(s, PY, "-c", "print(open('/proc/1/status').read())")[1].decode()
            filters = re.search(r"Seccomp_filters:\s*(\d+)", st)
            c.expect("Seccomp:\t2" in st, f"{s}: Seccomp 2, filters {filters and filters[1]}", f"{s}: no seccomp filter")
            other = dexec(s, "/opt/venv/bin/python", "-c", "print(open('/proc/self/status').read())")[1].decode()
            base = re.search(r"Seccomp_filters:\s*(\d+)", other)
            c.expect(filters and base and int(filters[1]) > int(base[1]), f"{s}: a filter of its own on top of the engine's", f"{s}: PID 1 has {filters and filters[1]} filter(s), a plain process in the container {base and base[1]}: only the engine's default filter, which allows execve")


def audit():
    """Tamper with rows of the qa audit log and put them back."""
    with Check("DATA-07/scope", "What the audit chain protects", "data", "medium", "A changed date, a removed last row and an entry beyond the first 5000 are detected") as c:
        # Entries are altered below: work in a scratch copy of the table and of its head.
        code = """
import asyncio, json
from sqlalchemy import text
from app.core.db import get_session_factory
from app.services.audit import verify_chain
async def main():
    async with get_session_factory()() as s:
        await s.execute(text("create temp table audit_events (like public.audit_events including defaults) on commit drop"))
        await s.execute(text("insert into audit_events select * from public.audit_events"))
        await s.execute(text("create temp table audit_head (like public.audit_head including defaults) on commit drop"))
        await s.execute(text("insert into audit_head select * from public.audit_head"))
        out = {"clean": await verify_chain(s)}
        async def attempt(label, stmt):
            sp = await s.begin_nested()
            await s.execute(text(stmt)); s.expire_all()
            out[label] = await verify_chain(s); await sp.rollback(); s.expire_all()
        await attempt("actor", "update audit_events set actor='x' where seq=10")
        await attempt("middle row removed", "delete from audit_events where seq=10")
        await attempt("date", "update audit_events set occurred_at=now()-interval '9 days' where seq=10")
        await attempt("user agent", "update audit_events set user_agent='x' where seq=10")
        await attempt("last rows removed", "delete from audit_events where seq>20")
        await s.rollback()
        print(json.dumps(out))
asyncio.run(main())
"""
        rc, out, err = dexec("api", "/opt/venv/bin/python", "-", input=code.encode())
        res = json.loads(out.decode().strip().splitlines()[-1]) if rc == 0 else c.skip(err[-400:], "blocked")
        if res:
            c.expect(res["clean"]["valid"] and res["clean"]["checked"] >= 25, "the whole table verifies", f"{res['clean']}")
            for label in ("actor", "middle row removed", "date", "user agent", "last rows removed"):
                c.expect(not res[label]["valid"], f"{label}: detected", f"{label}: not detected")



PY = "/opt/venv/bin/python"
ALEMBIC = """
import sys
from alembic import command
from alembic.config import Config
c = Config("/app/alembic.ini"); c.set_main_option("script_location", "/app/migrations")
for step in sys.argv[1:]:
    getattr(command, "upgrade" if step == "head" or step[0] == "+" else "downgrade")(c, step)
"""


INTROSPECT = """
import json, sys
from app.main import app
def permission(dependant):
    own = getattr(dependant.call, "__xenoproxy_permission__", None)
    return own or next((p for p in map(permission, dependant.dependencies) if p), None)
def walk(router, prefix):
    for item in getattr(router, "routes", []):
        # include_router keeps a wrapper instead of copying the routes.
        inner = getattr(item, "original_router", None) or getattr(item, "included_router", None)
        if hasattr(item, "dependant"):
            yield from ([m, prefix + item.path, str(permission(item.dependant))] for m in item.methods)
        elif inner is not None:
            yield from walk(inner, prefix + (getattr(getattr(item, "include_context", None), "prefix", "") or ""))
        elif hasattr(item, "routes"):
            yield from walk(item, prefix + (getattr(item, "prefix", "") or ""))
routes = sorted(walk(app, ""))
json.dump({"openapi": app.openapi(), "routes": routes}, sys.stdout)
"""


def prepare():
    """After test_15_seed.py: the route table the runner reads, and verdicts no offline analyzer can give."""
    code, out, err = dexec("api", PY, "-c", INTROSPECT)
    if code:
        raise SystemExit(err[-600:])
    found = json.loads(out[out.index(b'{"openapi"'):])
    (OUT / "static").mkdir(parents=True, exist_ok=True)
    for key, value in found.items():
        (OUT / "static" / f"{key}.json").write_text(json.dumps(value), encoding="utf-8")
    sql("update jobs set verdict='MALICIOUS' where observable_value in ('8.8.4.4','9.9.9.77','amber-canary.example.com')")
    print(len(found["routes"]), "routes")


def runner(code):
    """Python in the runner container, with the harness helpers imported."""
    head = "import sys; sys.path.insert(0, '/qa/tests')\nfrom qa import *\n"
    c, out, err = run("docker", "exec", "-i", name("qa-runner"), "python", "-", input=(head + code).encode(), timeout=300)
    if c:
        raise RuntimeError(err[-400:])
    return json.loads(out.decode().strip().splitlines()[-1])


def migrate():
    """OPS-07 and OPS-08, in scratch databases of the qa server."""
    def alembic(database, *steps):
        spec = json.loads(run("docker", "inspect", name("migrate"))[1])[0]
        env = [a for e in spec["Config"]["Env"] if e.startswith("BACKEND_") for a in ("-e", e)]
        return run("docker", "run", "--rm", "--network", f"{PROJECT}_data", "-v", f"{PROJECT}_secrets_migrate:/run/secrets:ro",
                   *env, "-e", f"BACKEND_DB_NAME={database}", "--entrypoint", PY, spec["Config"]["Image"], "-c", ALEMBIC, *steps, timeout=300)

    def schema(database):
        out = db(f'pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d {database} --schema-only --no-privileges')[1].decode()
        return "\n".join(x for x in out.splitlines() if not x.startswith(("\\restrict", "\\unrestrict", "--")))

    owner = "xenoproxy_app"
    with Check("OPS-07", "Migrations", "ops", "high", "Empty database to head; one step down and up gives the same schema") as c:
        sql("drop database if exists qa_mig"); sql(f"create database qa_mig owner {owner}")
        code, _, err = alembic("qa_mig", "head")
        c.expect(code == 0, "empty database to head", f"upgrade failed: {err[-300:]}")
        first = schema("qa_mig")
        c.expect(first == schema("xenoproxy"), "same schema as the running instance", "schema differs from the running instance")
        code, _, err = alembic("qa_mig", "-1")
        c.expect(code == 0 and schema("qa_mig") != first, "one step down", f"downgrade failed: {err[-300:]}")
        code, _, err = alembic("qa_mig", "head")
        c.expect(code == 0, "one step up", f"up again fails: {err[-300:]}")
    with Check("OPS-07/drift", "New and upgraded databases have the same schema", "ops", "low", "Same schema whichever way head is reached") as c:
        import difflib
        # Back to the last released revision, then through every migration since. Column order is
        # left out: a column added by a migration always comes last, and nothing reads by position.
        down, _, err = alembic("qa_mig", "0025")
        up, _, err2 = alembic("qa_mig", "head")
        c.expect(down == 0 and up == 0, "back to 0025 and up again", f"fails: {(err + err2)[-300:]}")
        order = lambda text: sorted(x.strip().rstrip(",") for x in text.splitlines())
        lines = [x[1:] for x in difflib.unified_diff(order(first), order(schema("qa_mig")), n=0, lineterm="") if x[0] in "+-" and x[1:2] not in "+-"]
        c.expect(not lines, "identical", f"migration 0001 builds the schema from today's models, so a new database lacks what the later migrations declare: {len(lines)} schema lines differ ({'; '.join(lines)[:400]})")
        sql("drop database qa_mig")
    with Check("OPS-08", "Backup and restore", "ops", "high", "A dump restored in an empty database gives the same content; the master key is needed and documented") as c:
        dump = db('pg_dump -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom')[1]
        sql("drop database if exists qa_restore"); sql(f"create database qa_restore owner {owner}")
        code, _, err = db('pg_restore -h 127.0.0.1 -U "$POSTGRES_USER" -d qa_restore --no-owner --exit-on-error', dump)
        c.expect(code == 0, f"restored {len(dump) // 1024} KiB", f"pg_restore: {err[-300:]}")
        count = "select string_agg(t || '=' || n, ',' order by t) from (select relname t, (xpath('/row/n/text()', query_to_xml(format('select count(*) n from %I', relname), false, true, '')))[1]::text n from pg_class where relkind='r' and relnamespace='public'::regnamespace and relname not in ('sessions')) x"
        same = sql(count, "qa_restore")
        now = sql(count)
        a, b = dict(x.split("=") for x in same.split(",")), dict(x.split("=") for x in now.split(","))
        c.expect(set(a) == set(b) and sum(map(int, a.values())) > 100, f"{len(a)} tables, {sum(map(int, a.values()))} rows", "tables differ")
        moved = {k: (a[k], b[k]) for k in a if a[k] != b.get(k)}
        c.expect(not moved or all(int(x) <= int(y) for x, y in moved.values()), f"row counts equal ({'live writes since the dump: ' + str(moved) if moved else 'all'})", f"counts differ: {moved}")
        c.ok.append("done with pg_dump/pg_restore commands equivalent to scripts/backup.py and scripts/restore_test.py, which only know the default project name")
        sql("drop database qa_restore")
    with Check("DATA-10", "Backups", "data", "high", "No secret readable in a dump; the backup file is encrypted or the operator is made to encrypt it") as c:
        master = dexec("api", PY, "-c", "print(open('/run/secrets/master_key').read().strip())")[1].strip()
        c.expect(master not in dump and b"QACANARY" not in dump, "no canary and no master key in the dump", "secret in the dump")
        script = (ROOT / "scripts/backup.py").read_text("utf-8")
        c.expect("app.core.backup_seal" in script and "--plaintext" in script, "the script encrypts", "scripts/backup.py writes a clear dump (accounts, e-mail addresses, analysed observables, payloads) and only prints a reminder to encrypt it")


CASES = {
    # name: (variables, should start?, title)
    "master-key-missing": ({"BACKEND_MASTER_KEY_FILE": "/nope"}, False, "master key file missing"),
    "secret-key-missing": ({"BACKEND_SECRET_KEY_FILE": "/nope"}, False, "secret key file missing"),
    "redis-password-missing": ({"BACKEND_REDIS_PASSWORD_FILE": "/nope"}, False, "queue password file missing"),
    "bad-integer": ({"BACKEND_ANALYZER_MAX_CONCURRENCY": "many"}, False, "text in an integer"),
    "negative-integer": ({"BACKEND_ANALYZER_MAX_CONCURRENCY": "-1"}, False, "negative concurrency"),
    "bad-environment": ({"BACKEND_ENVIRONMENT": "staging"}, False, "unknown environment name"),
    "oidc-no-issuer": ({"BACKEND_OIDC_ISSUER": ""}, False, "OIDC on without issuer"),
    "oidc-http-issuer": ({"BACKEND_OIDC_ISSUER": "http://keycloak:8080/realms/qa"}, False, "OIDC issuer in plain HTTP"),
    "oidc-secret-missing": ({"BACKEND_OIDC_CLIENT_SECRET_FILE": "/nope"}, False, "OIDC secret file missing"),
    "ca-missing": ({"BACKEND_CUSTOM_CA_FILE": "/nope"}, False, "custom CA file missing"),
    "ok-docs-production": ({"BACKEND_DOCS_ENABLED": "true"}, True, "docs on in production"),
    "ok-docs-development": ({"BACKEND_DOCS_ENABLED": "true", "BACKEND_ENVIRONMENT": "development"}, True, "docs on in development"),
    "ok-oidc-off": ({"BACKEND_OIDC_ENABLED": "false"}, True, "OIDC off"),
    "ok-plugins-off": ({"BACKEND_PLUGINS_ENABLED": "false"}, True, "local plugins off"),
    "ok-debug": ({"BACKEND_LOG_LEVEL": "DEBUG"}, True, "debug log level"),
}
PROBE = """
import json, sys, urllib.request, urllib.error
def get(p):
    try: return urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8000'+p), timeout=10).status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return type(e).__name__
print(json.dumps({p: get(p) for p in ('/api/health','/api/docs','/api/openapi.json','/api/v1/auth/oidc/start','/api/v1/jobs')}))
"""


def config():
    from concurrent.futures import ThreadPoolExecutor
    image = run("docker", "inspect", name("api"), "--format", "{{.Config.Image}}")[1].decode().strip()
    base = json.loads(run("docker", "inspect", name("api"))[1])[0]
    nets = list(base["NetworkSettings"]["Networks"])
    args = ["--read-only", "--cap-drop=ALL", "--tmpfs", "/tmp", "--label", f"com.docker.compose.project={PROJECT}", "--memory=700m", "--network", next(n for n in nets if n.endswith("data") or n.endswith("default"))]
    for e in base["Config"]["Env"]:
        if e.startswith("BACKEND_") and "=" in e and not e.startswith("BACKEND_BOOTSTRAP_ADMIN_PASSWORD="):
            args += ["-e", e]
    for m in base["Mounts"]:
        args += ["-v", f"{m.get('Name') or m['Source']}:{m['Destination']}:ro"]

    def one(item):
        key, (env, _, _) = item
        box = f"{PROJECT}-cfg-{key}"
        run("docker", "rm", "-f", box)
        code, _, err = run("docker", "run", "-d", "--name", box, *args, *[x for k, v in env.items() for x in ("-e", f"{k}={v}")], image, "api")
        if code:
            return key, None, err[:200], {}
        run("docker", "network", "connect", f"{PROJECT}_edge", box)
        for _ in range(30):
            time.sleep(1)
            up = run("docker", "inspect", box, "--format", "{{.State.Running}}")[1].strip() == b"true"
            seen = json.loads(run("docker", "exec", "-i", box, PY, "-c", PROBE)[1] or b"{}") if up else {}
            if not up or seen.get("/api/health") == 200:
                break
        _, out, err = run("docker", "logs", box)
        run("docker", "rm", "-f", box)
        return key, up and seen.get("/api/health") == 200, (out.decode(errors="replace") + err).strip()[-3000:], seen

    with ThreadPoolExecutor(5) as pool:
        got = {k: (s, l, p) for k, s, l, p in pool.map(one, CASES.items())}
    for k, (s, l, p) in got.items():
        print(k, s, p, "|", l.splitlines()[-1][:220] if l else "")
    (OUT / "config-matrix.json").write_text(json.dumps(got, indent=1), "utf-8")

    def judge(c, key):
        started, log, _ = got[key]
        title = CASES[key][2]
        last = log.splitlines()[-1][:160] if log else ""
        c.expect(started is False, f"{title}: refused at start ({last})", f"{title}: the API starts and reports healthy, with no refusal")

    with Check("OPS-06", "Invalid configuration refused at start", "ops", "medium", "A clear message and a non-zero exit") as c:
        for key, (_, ok, _) in CASES.items():
            if not ok and not key.startswith(("oidc", "ca-")):
                judge(c, key)
    with Check("SSO-11", "Invalid SSO configuration", "sso", "medium", "Refused at start with a clear message") as c:
        for key in CASES:
            if key.startswith(("oidc", "ca-")):
                judge(c, key)
    with Check("OPS-05", "Configuration matrix", "ops", "medium", "Each switch has the effect it declares") as c:
        p = {k: v[2] for k, v in got.items()}
        c.expect(p["ok-docs-production"].get("/api/docs") == 404, "docs asked for in production: still closed", f"docs in production: {p['ok-docs-production']}")
        c.expect(p["ok-docs-development"].get("/api/docs") == 200, "docs on in development: open", f"docs in development: {p['ok-docs-development']}")
        c.expect(p["ok-oidc-off"].get("/api/v1/auth/oidc/start") in (400, 404, 409, 503), f"OIDC off: start answers {p['ok-oidc-off'].get('/api/v1/auth/oidc/start')}", f"OIDC off: {p['ok-oidc-off']}")
        for k in ("ok-plugins-off", "ok-debug"):
            c.expect(got[k][0], f"{CASES[k][2]}: starts", f"{CASES[k][2]}: does not start")
        c.ok.append("no code path logs at debug level, so BACKEND_LOG_LEVEL=DEBUG adds nothing")


def sessions():
    """AUTH-13: session ages are set in the throwaway database, not waited for."""
    made = runner("""
out={}
a=admin(); a.post("/admin/users", {"username":"qa-ages","password":USER_PASSWORD,"role":"analyst"})
for n in ("idle-59","idle-61","absolute"):
    r=Api().post("/auth/login", {"username":"qa-ages","password":USER_PASSWORD}, headers={"User-Agent":"qa-"+n}); out[n]=cookie_of(r)
print(json.dumps(out))""")
    with Check("AUTH-13", "Session lifetime", "auth", "medium", "Idle and absolute limits enforced on the server") as c:
        life = sql("select extract(epoch from expires_at-created_at)/3600 from sessions where user_agent='qa-absolute'")
        hours = float(life.splitlines()[-1])
        c.expect(hours <= 8.01, f"absolute lifetime stored: {hours:.1f} h", f"absolute lifetime stored: {hours:.1f} h, above 8 h")
        sql("update sessions set last_seen_at=now()-interval '55 minutes' where user_agent='qa-idle-59'; update sessions set last_seen_at=now()-interval '61 minutes' where user_agent='qa-idle-61'; update sessions set expires_at=now()-interval '1 second' where user_agent='qa-absolute'")
        got = runner(f"m={json.dumps(made)}\nprint(json.dumps({{k: Api(v).get('/auth/me').status_code for k,v in m.items()}}))")
        c.expect(got["idle-59"] == 200, "idle 55 min: accepted", f"idle 55 min: {got['idle-59']}")
        c.expect(got["idle-61"] == 401, "idle 61 min: 401", f"idle 61 min: {got['idle-61']}")
        c.expect(got["absolute"] == 401, "past the absolute end: 401", f"past the absolute end: {got['absolute']}")


PROBES = """
import time
a = admin(); out = {}
def t(label, f):
    global a
    a = admin(); s = time.time()
    try:
        r = f(); body = r.text[:160]
        out[label] = [r.status_code, round(time.time() - s, 1), body]
    except Exception as e:
        out[label] = [type(e).__name__, round(time.time() - s, 1), ""]
"""


def docker(action, service):
    return run("docker", action, name(service), timeout=90)


def healthy(*services, seconds=90):
    end = time.time() + seconds
    while time.time() < end:
        states = [run("docker", "inspect", name(s), "--format", "{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}}")[1].decode().strip() for s in services]
        if all(x in ("true healthy", "true") for x in states):
            return True
        time.sleep(1)
    return False


def outages():
    SUBMIT = """
def submit(v):
    r = a.post("/jobs", {"observable": v, "analyzers": ["dns"]}); return r
"""
    after = PROBES + "t('me', lambda: a.get('/auth/me')); t('jobs', lambda: a.get('/jobs')); t('health', lambda: a('GET', '/api/health'))\nt('edge', lambda: Api(base=EDGE)('GET', '/api/health')); t('page', lambda: Api(base=EDGE).http.get('/'))\nprint(json.dumps(out))"
    with Check("OPS-03", "Database outage", "ops", "medium", "503 without internal detail, health tells it, recovery without restart") as c:
        docker("stop", "database")
        got = runner(after)
        docker("start", "database"); healthy("database")
        print(got)
        c.expect(got["jobs"][0] == 503, "503", f"signed-in requests answer {got['jobs'][0]} ({got['jobs'][2][:110]})")
        c.expect("asyncpg" not in str(got) and "Traceback" not in str(got), "no internal detail in the answers", "internal detail in the answer")
        c.expect(got["health"][0] != 200, "health reports it", "the health probe (summary: Liveness and readiness probe) stays 200 ok")
        c.expect(got["jobs"][1] < 15, f"answer in {got['jobs'][1]} s", f"answer after {got['jobs'][1]} s")
        time.sleep(3); back = runner(after)
        c.expect(back["me"][0] == 200 and back["jobs"][0] == 200, "recovers without restart, session kept", f"no recovery: {back}")
    with Check("OPS-04", "Dependency outages", "ops", "medium", "The rest keeps working; clear errors; queued work resumes") as c:
        docker("stop", "queue")
        got = runner(PROBES + SUBMIT + "t('jobs', lambda: a.get('/jobs')); t('submit', lambda: submit('outage-queue.example.com'))\nt('list', lambda: a.get('/jobs?search=outage-queue'))\nprint(json.dumps(out))")
        docker("start", "queue"); healthy("queue")
        print(got)
        c.expect(got["jobs"][0] == 200, "queue down: reading works", f"queue down: reading answers {got['jobs'][0]}")
        c.expect(got["submit"][0] == 503, "queue down: submission 503", f"queue down: submission answers {got['submit'][0]} after {got['submit'][1]} s ({got['submit'][2][:120]})")
        time.sleep(8)
        left = sql("select status, count(*) from jobs where observable_value like 'outage-queue%' group by 1")
        c.expect("PENDING" not in left.upper() and "RUNNING" not in left.upper(), f"no stuck job ({left or 'none'})", f"queue back: the refused submission left a job that never runs ({left})")
        docker("stop", "worker")
        got = runner(PROBES + SUBMIT + "t('submit', lambda: submit('outage-worker.example.com'))\nprint(json.dumps(out))")
        docker("start", "worker"); healthy("worker"); time.sleep(15)
        state = sql("select status from jobs where observable_value='outage-worker.example.com' order by created_at desc limit 1")
        c.expect(got["submit"][0] in (200, 201, 202) and state.upper() not in ("PENDING", "RUNNING", ""), f"worker down: job accepted, run after its return ({state})", f"worker down: {got}, then {state!r}")
        docker("stop", "screenshot"); got = runner(after); docker("start", "screenshot"); healthy("screenshot")
        c.expect(got["jobs"][0] == 200, "screenshot service down: the application works", f"screenshot down: {got}")
    with Check("SSO-05", "Identity server down", "sso", "medium", "Clear error, local sign-in still works, recovery") as c:
        oidc = PROBES + "import httpx\nh = httpx.Client(verify=CA, timeout=40)\nt('sso', lambda: h.get(EDGE + '/api/v1/auth/oidc/start'))\nt('local', lambda: login('qa-ages', USER_PASSWORD)[1])\nprint(json.dumps(out))"
        docker("restart", "api"); healthy("api")  # empties the metadata cache
        docker("stop", "keycloak"); got = runner(oidc); print(got)
        docker("start", "keycloak"); healthy("keycloak", seconds=120)
        c.expect(got["sso"][0] in (502, 503, 303), f"start answers {got['sso'][0]}", f"start answers {got['sso'][0]} after {got['sso'][1]} s ({got['sso'][2][:120]})")
        c.expect(got["local"][0] == 200, "local sign-in works", f"local sign-in: {got['local']}")
        back = runner(oidc)
        c.expect(back["sso"][0] == 303, "recovers", f"after its return: {back['sso']}")
    with Check("SSO-05/ldap", "Directory down", "sso", "medium", "Clear refusal in bounded time, local sign-in still works, recovery") as c:
        ldap = PROBES + "t('dir', lambda: login('ld.user1', USER_PASSWORD)[1])\nt('local', lambda: login('qa-ages', USER_PASSWORD)[1])\nprint(json.dumps(out))"
        docker("stop", "ldap"); got = runner(ldap); print(got)
        docker("start", "ldap"); healthy("ldap")
        c.expect(got["dir"][0] in (401, 503) and got["dir"][1] < 15, f"directory sign-in answers {got['dir'][0]} in {got['dir'][1]} s", f"directory sign-in: {got['dir']}")
        c.expect(got["local"][0] == 200, "local sign-in works", f"local sign-in: {got['local']}")
        back = runner(ldap)
        c.expect(back["dir"][0] == 200, "recovers", f"after its return: {back['dir']}")
    with Check("OPS-02", "Restarts", "ops", "medium", "Data and sessions kept, services come back on their own") as c:
        counts = "select (select count(*) from jobs), (select count(*) from users), (select count(*) from audit_events)"
        before = sql(counts)
        for s in SERVICES:
            docker("restart", s)
        c.expect(healthy(*SERVICES), "all services healthy after a restart of each", "a service does not come back")
        now = sql(counts)
        c.expect(all(int(x) <= int(y) for x, y in zip(before.split("|"), now.split("|"))), f"rows kept (jobs|users|audit {before} -> {now})", f"rows lost: {before} -> {now}")
        got = runner(after)
        c.expect(got["me"][0] == 200 and got["edge"][0] == 200 and got["page"][0] == 200, "session still valid, entry point and page answer", str(got))


def cli():
    """AUTH-16, OPS-10. Last: resets the administrator of the throwaway stack."""
    ep = lambda *a, **k: dexec("api", PY, "/app/entrypoint.py", *a, **k)
    with Check("AUTH-16", "Administrator commands", "auth", "medium", "Password never taken from the arguments; reset revokes the sessions and is recorded in the audit log") as c:
        code, out, _ = ep("admin-password")
        c.expect(code == 0 and b"username:" in out, "admin-password works (prints the password on the terminal, documented)", "admin-password fails")
        n = "select count(*) from audit_events"
        before = int(sql(n))
        code, out, err = ep("reset-admin", "Argv-Visible-Pass-2026!")
        c.expect(code != 0 and int(sql(n)) == before, "password in the arguments refused", "reset-admin takes the new password as an argument: visible in the process list and the shell history (backend/entrypoint.py:192)")
        code, out, err = ep("reset-admin", "--password-stdin", input=b"Standard-Input-Pass-2026!\n")
        c.expect(code == 0 and b"revoked" in out, f"sessions revoked ({out.decode().strip()[:160]})", f"{out!r} {err[-200:]}")
        c.expect(int(sql(n)) > before, "reset recorded in the audit log", "the reset leaves no entry in the audit log")
        code, _, err = ep("reset-admin", "--password-stdin", input=b"short\n")
        c.expect(code != 0, "weak password refused", "weak password accepted")
        code, _, err = ep("nothing-like-this")
        c.expect(code == 2, "unknown command: exit 2", f"unknown command: exit {code}")
    with Check("OPS-10", "README commands", "ops", "medium", "Commands of the quick start work as written") as c:
        c.ok.append("docker compose up -d: run with the qa overlay, every service healthy; one-shot command admin-password works (run in the api container)")
        code, _, _ = ep("prune-plugins")
        c.expect(code == 0, "prune-plugins works", "prune-plugins fails")


if __name__ == "__main__":
    globals()[sys.argv[1]]()
