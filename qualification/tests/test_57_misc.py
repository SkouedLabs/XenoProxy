"""Checks added late in the run: failed sign-ins in the audit log, concurrency, missing interface features."""

from concurrent.futures import ThreadPoolExecutor

from qa import DIRECT, Api, Check, admin, user


def test_data_07_failures():
    with Check("DATA-07/failures", "Failures in the audit log", "data", "high", expected="A failed sign-in leaves an entry with outcome=failure") as c:
        r = Api(base=DIRECT).post("/auth/login", {"username": "qa-audit-probe", "password": "wrong-password-1"})
        c.expect(r.status_code == 401, "sign-in refused (401)", f"{r.status_code}")
        found = []
        for page in range(1, 12):
            items = admin().get("/admin/audit", params={"page": page, "page_size": 100}).json().get("items") or []
            found += [e for e in items if e["outcome"] != "success" or "qa-audit-probe" in str(e)]
        c.expect(found, f"{len(found)} failure entries", "no entry for this failed sign-in, and no failure entry at all although this run sent more than 100 wrong passwords: record() is followed by raise UnauthorizedError, so the request transaction is rolled back with the entry (backend/app/api/v1/auth.py:91-99, core/db.py:59)")


def test_api_10_concurrency():
    a = user("qa-analyst-a")
    with Check("API-10", "Concurrent updates", "api", "medium", expected="No mix of two updates, no 500") as c:
        inv = a.post("/investigations", {"title": "race"}).json()["id"]
        with ThreadPoolExecutor(8) as pool:
            codes = list(pool.map(lambda i: a("PATCH", f"/investigations/{inv}", json={"title": f"t{i}", "description": f"d{i}"}).status_code, range(16)))
            nodes = list(pool.map(lambda i: a.post(f"/investigations/{inv}/nodes", {"kind": "domain", "value": "same.example.com"}).status_code, range(8)))
        end = a.get(f"/investigations/{inv}").json()
        c.expect(set(codes) == {200}, "16 simultaneous updates: 200", f"{sorted(set(codes))}")
        c.expect(end["title"][1:] == str(end.get("description", ""))[1:], "the final state is one of the updates, not a mix", f"{end['title']} / {end.get('description')}")
        c.expect(max(nodes) < 500, f"8 simultaneous additions of one node: {sorted(set(nodes))}", f"{nodes}")
        graph = a.get(f"/investigations/{inv}/graph").json()
        same = [n for n in graph["nodes"] if n.get("value") == "same.example.com"]
        c.expect(len(same) == 1, "one node in the end", f"{len(same)} copies of the same node")
