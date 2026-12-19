#!/usr/bin/env python3
"""Builder smoke tests: run the service, exercise the spec end to end."""
import hashlib, json, os, signal, subprocess, sys, tempfile, time, urllib.request, urllib.error

PORT = 18099
BASE = f"http://127.0.0.1:{PORT}"
KEY = [0]
FAILURES = []

def call(method, path, body=None, token=None, key="auto", headers=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if key == "auto" and method == "POST" and not path.startswith("/_test"):
        KEY[0] += 1
        req.add_header("Idempotency-Key", f"k{KEY[0]}")
    elif key:
        req.add_header("Idempotency-Key", key)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, json.loads(raw) if raw else None

def check(name, got, want):
    if got != want:
        FAILURES.append(name)
        print(f"FAIL {name}: got {got!r} want {want!r}")
    else:
        print(f"ok   {name}")

def start(state_dir):
    env = dict(os.environ, PORT=str(PORT), STATE_DIR=state_dir)
    proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "app.py")],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            status, _ = call("GET", "/health")
            if status == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.05)
    raise RuntimeError("service did not start")

def main():
    state_dir = tempfile.mkdtemp()
    proc = start(state_dir)
    try:
        check("health", call("GET", "/health")[0], 200)
        reset = {"teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
                 "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                                 {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1]}],
                 "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops"}
        check("reset", call("POST", "/_test/reset", reset)[0], 204)
        bad = json.loads(json.dumps(reset)); bad["teams"][1]["token"] = "tok-t1"
        check("reset dup token 422", call("POST", "/_test/reset", bad)[0], 422)
        check("no token 401", call("GET", "/summary")[0], 401)
        check("team on ops route 403", call("GET", "/summary", token="tok-t1")[0], 403)
        check("unknown field 422", call("POST", "/releases",
              {"package": "libz", "version": "1.0.0", "day": 0, "x": 1}, token="tok-feed")[0], 422)
        check("bad version 422", call("POST", "/releases",
              {"package": "libz", "version": "01.0.0", "day": 0}, token="tok-feed")[0], 422)
        check("missing idempotency key 422", call("POST", "/releases",
              {"package": "libz", "version": "1.0.0", "day": 0}, token="tok-feed", key=None)[0], 422)
        for v in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            check(f"release {v}", call("POST", "/releases",
                  {"package": "libz", "version": v, "day": 0}, token="tok-feed")[0], 201)
        check("dup release 409", call("POST", "/releases",
              {"package": "libz", "version": "1.0.0", "day": 0}, token="tok-feed")[0], 409)
        check("scan d1", call("POST", "/deployments/d1/scans",
              {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="tok-scan")[0], 200)
        check("scan unknown release 409", call("POST", "/deployments/d1/scans",
              {"day": 1, "packages": [{"package": "libz", "version": "9.9.9"}]}, token="tok-scan")[0], 409)
        check("scan dup package 422", call("POST", "/deployments/d1/scans",
              {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
                                      {"package": "libz", "version": "1.1.0"}]}, token="tok-scan")[0], 422)
        status, body = call("POST", "/advisories",
            {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
             "severity": 75, "likelihood": 120, "day": 2}, token="tok-feed")
        check("advisory 201", status, 201)
        check("advisory published_day", body["advisory"]["published_day"], 2)
        status, body = call("GET", "/exposures", token="tok-ops")
        check("one exposure", len(body["exposures"]), 1)
        exp = body["exposures"][0]
        check("exposure opened_day", exp["opened_day"], 2)
        check("exposure fix_by sev75 +30", exp["fix_by"], 32)
        check("team sees own exposure", len(call("GET", "/exposures", token="tok-t1")[1]["exposures"]), 1)
        check("other team sees none", len(call("GET", "/exposures", token="tok-t2")[1]["exposures"]), 0)
        check("other team deployment 404", call("GET", "/deployments/d1", token="tok-t2")[0], 404)
        check("exposures bad limit 422", call("GET", "/exposures?limit=0", token="tok-ops")[0], 422)
        check("exposures bad after 422", call("GET", "/exposures?after=x", token="tok-ops")[0], 422)
        check("exposures unknown dep filter 404", call("GET", "/exposures?deployment_id=nope", token="tok-ops")[0], 404)
        check("exposures unknown query param 422", call("GET", "/exposures?bogus=1", token="tok-ops")[0], 422)
        check("exposures repeated query param 422", call("GET", "/exposures?limit=1&limit=2", token="tok-ops")[0], 422)
        status, body = call("GET", "/summary", token="tok-ops")
        check("summary risk 3*75", body["risk"], 225)
        # plan on day 3 (d1 window ok, d2 window [1] excluded anyway): upgrade d1 libz
        status, body = call("POST", "/plans", {"day": 3, "slots": 5}, token="tok-ops", key="plan-3")
        check("plan 201", status, 201)
        check("plan upgrades", body["plan"]["upgrades"],
              [{"deployment_id": "d1", "package": "libz", "version": "2.0.0"}])
        status2, body2 = call("POST", "/plans", {"day": 3, "slots": 5}, token="tok-ops", key="plan-3")
        check("plan replay identical", (status2, body2), (status, body))
        check("plan reuse different body 409", call("POST", "/plans",
              {"day": 3, "slots": 1}, token="tok-ops", key="plan-3")[0], 409)
        check("plan repeat day new key 409", call("POST", "/plans",
              {"day": 3, "slots": 5}, token="tok-ops")[0], 409)
        check("stale day 409", call("POST", "/releases",
              {"package": "libz", "version": "3.0.0", "day": 2}, token="tok-feed")[0], 409)
        check("exploited", call("POST", "/advisories/A1/exploited", {"day": 4}, token="tok-feed")[0], 200)
        check("exploited again 409", call("POST", "/advisories/A1/exploited", {"day": 4}, token="tok-feed")[0], 409)
        status, body = call("GET", "/summary", token="tok-ops")
        check("summary risk exploited x10", body["risk"], 2250)
        check("summary exploited_open", body["exploited_open"], 1)
        # scan away closes, scan back reopens with new fix_by
        check("scan away", call("POST", "/deployments/d1/scans",
              {"day": 5, "packages": [{"package": "libz", "version": "2.0.0"}]}, token="tok-scan")[0], 200)
        check("exposure closed", len(call("GET", "/exposures", token="tok-ops")[1]["exposures"]), 0)
        check("scan back", call("POST", "/deployments/d1/scans",
              {"day": 6, "packages": [{"package": "libz", "version": "1.1.0"}]}, token="tok-scan")[0], 200)
        exp = call("GET", "/exposures", token="tok-ops")[1]["exposures"][0]
        check("reopened opened_day", exp["opened_day"], 6)
        check("reopened fix_by", exp["fix_by"], 36)
        check("reopened version", exp["version"], "1.1.0")
        # changes
        check("change empty 422", call("POST", "/deployments/d1/changes", {"day": 7}, token="tok-ops")[0], 422)
        status, body = call("POST", "/deployments/d1/changes",
                            {"day": 7, "criticality": 1}, token="tok-ops")
        check("change criticality", body["deployment"]["criticality"], 1)
        status, body = call("GET", "/summary", token="tok-ops")
        check("summary risk crit1 exploited", body["risk"], 750)
        # tokens: rotate team, old dies, reuse historical 409, role form for feed
        status, body = call("POST", "/tokens", {"team_id": "t1", "token": "tok-t1b", "day": 8}, token="tok-ops")
        check("rotate team token", (status, body), (200, {"token": {"team_id": "t1", "day": 8}}))
        check("old token 401", call("GET", "/exposures", token="tok-t1")[0], 401)
        check("new token works", call("GET", "/exposures", token="tok-t1b")[0], 200)
        check("historical token 409", call("POST", "/tokens",
              {"team_id": "t1", "token": "tok-t1", "day": 8}, token="tok-ops")[0], 409)
        check("unknown team 404", call("POST", "/tokens",
              {"team_id": "nope", "token": "tok-x", "day": 8}, token="tok-ops")[0], 404)
        check("token two selectors 422", call("POST", "/tokens",
              {"team_id": "t1", "feed": True, "token": "tok-y", "day": 8}, token="tok-ops")[0], 422)
        check("token role+team_id two selectors 422", call("POST", "/tokens",
              {"role": "team", "team_id": "t1", "token": "tok-z", "day": 8}, token="tok-ops")[0], 422)
        check("rotate feed via role", call("POST", "/tokens",
              {"role": "feed", "token": "tok-feed2", "day": 8}, token="tok-ops")[0], 200)
        check("old feed token 401", call("POST", "/releases",
              {"package": "libz", "version": "3.0.0", "day": 8}, token="tok-feed")[0], 401)
        # pagination: second advisory on d1 + d2 scan
        call("POST", "/advisories", {"advisory_id": "A2", "package": "libz",
             "ranges": [{"introduced": None, "fixed": None}], "severity": 95,
             "likelihood": 10, "day": 9}, token="tok-feed2")
        call("POST", "/deployments/d2/scans",
             {"day": 9, "packages": [{"package": "libz", "version": "1.0.0"}]}, token="tok-scan")
        status, body = call("GET", "/exposures?limit=2", token="tok-ops")
        check("page1 size", len(body["exposures"]), 2)
        check("page1 has_more", body["has_more"], True)
        last = body["exposures"][-1]
        status, body2 = call("GET", f"/exposures?limit=2&after={last['deployment_id']}/{last['advisory_id']}",
                             token="tok-ops")
        check("page2 size", len(body2["exposures"]), 2)
        check("page2 has_more", body2["has_more"], False)
        # export / import / foreign
        status, doc = call("GET", "/_test/export")
        check("export 200", status, 200)
        summary_before = call("GET", "/summary", token="tok-ops")[1]
        check("foreign import 422", call("POST", "/_test/import", {"hello": 1})[0], 422)
        # regression (Checker reject): marker + malformed nested state must be
        # 422 with state unchanged, even with a recomputed checksum
        def rechecksum(d):
            d["checksum"] = hashlib.sha256(json.dumps(
                d["state"], sort_keys=True, separators=(",", ":"),
                ensure_ascii=False).encode()).hexdigest()
            return d
        for name, mutate in [
                ("deployments garbage", lambda st: st.update(deployments={"d1": "garbage"})),
                ("exposure dangling advisory", lambda st: st["exposures_open"].append(
                    {"deployment_id": "d1", "advisory_id": "ZZ", "package": "libz",
                     "version": "1.0.0", "opened_day": 2, "fix_by": 32})),
                ("advisory severity string", lambda st: st["advisories"]["A1"].update(severity="high")),
                ("highest_day bool", lambda st: st.update(highest_day=True)),
                ("idempotency record garbage", lambda st: st.update(idempotency={"ops": {"k": 1}})),
                ("extra state key", lambda st: st.update(surprise=1)),
                ("fix_by tampered", lambda st: st["exposures_open"][0].update(fix_by=999))]:
            bad_doc = rechecksum(json.loads(json.dumps(doc)))
            mutate(bad_doc["state"]); rechecksum(bad_doc)
            check(f"nested-malformed import ({name}) 422",
                  call("POST", "/_test/import", bad_doc)[0], 422)
            check(f"state unchanged after bad import ({name})",
                  call("GET", "/summary", token="tok-ops")[1], summary_before)
        tampered = json.loads(json.dumps(doc)); tampered["state"]["highest_day"] = 99
        check("checksum-tampered import 422", call("POST", "/_test/import", tampered)[0], 422)
        check("state unchanged after tampered import",
              call("GET", "/summary", token="tok-ops")[1], summary_before)
        call("POST", "/_test/reset", reset)
        check("after reset summary day 0", call("GET", "/summary", token="tok-ops")[1]["day"], 0)
        check("import 204", call("POST", "/_test/import", doc)[0], 204)
        check("summary restored", call("GET", "/summary", token="tok-ops")[1], summary_before)
        # idempotent replay of pre-import plan still recognised (before stale check)
        status, body = call("POST", "/plans", {"day": 3, "slots": 5}, token="tok-ops", key="plan-3")
        check("replay after import", status, 201)
        # ungraceful restart: kill -9, state + idempotency survive
        proc.send_signal(signal.SIGKILL); proc.wait()
        proc = start(state_dir)
        check("summary after kill -9 restart", call("GET", "/summary", token="tok-ops")[1], summary_before)
        status, body = call("POST", "/plans", {"day": 3, "slots": 5}, token="tok-ops", key="plan-3")
        check("replay after restart", status, 201)
        check("health after restart", call("GET", "/health")[0], 200)
    finally:
        proc.kill(); proc.wait()
    print(f"\n{'ALL PASS' if not FAILURES else 'FAILURES: ' + ', '.join(FAILURES)}")
    return 1 if FAILURES else 0

if __name__ == "__main__":
    sys.exit(main())
