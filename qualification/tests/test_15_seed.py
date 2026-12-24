"""Seed the datasets through the API: jobs of every kind, an investigation, a TLP RED job."""

from concurrent.futures import ThreadPoolExecutor

from qa import admin, load, save, user, wait_job


def submit(api, observable, **extra):
    response = api.post("/jobs", {"observable": observable, **extra})
    assert response.status_code == 201, response.text[:300]
    return response.json()["id"]


def test_seed_jobs_and_case():
    a, b = user("qa-analyst-a"), user("qa-analyst-b")
    if load().get("jobs"):
        return
    jobs = {}
    with ThreadPoolExecutor(6) as pool:
        many = [pool.submit(submit, a if i % 3 else b, f"host{i:02d}.example.com", analyzers=["dns"],
                            tlp=["clear", "green", "amber"][i % 3], tags=[f"qa-{i % 4}"]) for i in range(34)]
        for i, future in enumerate(many):
            jobs[f"bulk{i}"] = future.result()
    jobs["url"] = submit(a, "https://qa-url.example.com/path", analyzers=["dns"], tlp="green")
    jobs["ip"] = submit(a, "8.8.4.4", analyzers=["tor_exit", "dnsbl"], tlp="green")
    jobs["red"] = submit(a, "9.9.9.77", analyzers=["feodotracker", "dnsbl"], tlp="red")
    jobs["amber_a"] = submit(a, "amber-canary.example.com", analyzers=["dns"], tlp="amber", tags=["qa-amber"])
    jobs["mixed"] = submit(a, "mixed.example.com", analyzers=["dns", "rdap"], tlp="green")
    jobs["failed"] = submit(a, "failed.example.com", analyzers=["rdap"], tlp="green")
    for job in jobs.values():
        wait_job(admin(), job)
    settings = admin()("PUT", "/admin/settings/sections/investigations", json={"values": {"enabled": True}})
    assert settings.status_code == 200, settings.text[:300]
    case = a.post("/investigations", {"title": "QA case A", "description": "synthetic", "tlp": "amber"})
    assert case.status_code == 201, case.text[:300]
    case_id = case.json()["id"]
    nodes = [a.post(f"/investigations/{case_id}/nodes", {"value": v}).json()["id"]
             for v in ("case.example.com", "8.8.8.8")]
    a.post(f"/investigations/{case_id}/edges", {"source_id": nodes[0], "target_id": nodes[1], "relation": "RESOLVES_TO"})
    note = a.post(f"/investigations/{case_id}/notes", {"title": "Note", "body": "body"}).json()["id"]
    save(jobs=jobs, case=case_id, nodes=nodes, note=note)
