#!/usr/bin/env python3
"""Exposure stage-1 service. Python standard library only.

State is one JSON document on disk, written atomically with fsync before any
mutating response is sent, so every answered response survives an ungraceful
restart. One global lock serializes request handling for concurrent safety.
"""
import copy
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

APP_DIR = os.path.dirname(os.path.abspath(__file__))
STATE_DIR = os.environ.get("STATE_DIR") or os.path.join(APP_DIR, "data")
STATE_FILE = os.path.join(STATE_DIR, "state.json")
EXPORT_FORMAT = "brandosprintlab-exposure-stage1"

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
LOCK = threading.Lock()


class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def body(self):
        return {"error": {"code": self.code, "message": self.message}}


def err422(message="validation failed"):
    return ApiError(422, "validation_failed", message)


def err404(message="not found"):
    return ApiError(404, "not_found", message)


def empty_state():
    return {
        "teams": {},            # team_id -> {"token": str}
        "deployments": {},      # id -> {team_id, criticality, windows, packages, last_scan_day}
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "token_history": [],    # every token ever held
        "releases": {},         # package -> {version: day}
        "advisories": {},       # advisory_id -> record
        "exposures_open": [],   # records
        "exposures_closed": [], # records with closed_day
        "plans": {},            # str(day) -> plan
        "changes": [],
        "scans": [],
        "highest_day": 0,
        "idempotency": {},      # caller scope -> key -> {path, body, status, response}
        "reset_data": None,
    }


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        state = empty_state()
        for key in state:
            if key in doc:
                state[key] = doc[key]
        return state
    except FileNotFoundError:
        return empty_state()
    except Exception as exc:  # corrupt file: start empty rather than crash-loop
        print(f"warning: could not load state ({exc}); starting empty", file=sys.stderr)
        return empty_state()


STATE = load_state()


def save_state():
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    data = json.dumps(STATE, separators=(",", ":"), ensure_ascii=False)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, STATE_FILE)
    dir_fd = os.open(STATE_DIR, os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


# ---------------------------------------------------------------- validation
def is_int(value):
    return type(value) is int


def require_obj(body):
    if not isinstance(body, dict):
        raise err422("body must be an object")
    return body


def exact_keys(obj, required, optional=()):
    keys = set(obj.keys())
    if not set(required).issubset(keys) or not keys.issubset(set(required) | set(optional)):
        raise err422("missing or unknown field")


def valid_day(value):
    if not is_int(value) or value < 0:
        raise err422("day must be an integer >= 0")
    return value


def valid_id(value):
    if not isinstance(value, str) or not ID_RE.match(value):
        raise err422("invalid id")
    return value


def valid_package(value):
    if not isinstance(value, str) or not PACKAGE_RE.match(value):
        raise err422("invalid package name")
    return value


def valid_version(value):
    if not isinstance(value, str) or not VERSION_RE.match(value):
        raise err422("invalid version")
    return value


def version_tuple(value):
    return tuple(int(part) for part in value.split("."))


def valid_token(value):
    if not isinstance(value, str) or value == "":
        raise err422("token must be a non-empty string")
    return value


def valid_criticality(value):
    if not is_int(value) or not 1 <= value <= 5:
        raise err422("criticality must be an integer 1-5")
    return value


def valid_windows(value):
    if (not isinstance(value, list) or not value
            or any(not is_int(w) or not 0 <= w <= 6 for w in value)
            or len(set(value)) != len(value)):
        raise err422("windows must be a non-empty list of distinct integers 0-6")
    return list(value)


def valid_range(value):
    if not isinstance(value, dict):
        raise err422("range must be an object")
    exact_keys(value, ["introduced", "fixed"])
    introduced, fixed = value["introduced"], value["fixed"]
    if introduced is not None:
        valid_version(introduced)
    if fixed is not None:
        valid_version(fixed)
    if introduced is not None and fixed is not None \
            and not version_tuple(introduced) < version_tuple(fixed):
        raise err422("introduced must be older than fixed")
    return {"introduced": introduced, "fixed": fixed}


def in_range(version, rng):
    v = version_tuple(version)
    if rng["introduced"] is not None and v < version_tuple(rng["introduced"]):
        return False
    if rng["fixed"] is not None and not v < version_tuple(rng["fixed"]):
        return False
    return True


def in_any_range(version, ranges):
    return any(in_range(version, rng) for rng in ranges)


# ------------------------------------------------------------------- callers
def resolve_caller(token):
    """Return (scope, kind, team_id) or None. Scope survives token rotation."""
    if token is None:
        return None
    if STATE["feed_token"] is not None and token == STATE["feed_token"]:
        return ("feed", "feed", None)
    if STATE["scanner_token"] is not None and token == STATE["scanner_token"]:
        return ("scanner", "scanner", None)
    if STATE["ops_token"] is not None and token == STATE["ops_token"]:
        return ("ops", "ops", None)
    for team_id, team in STATE["teams"].items():
        if token == team["token"]:
            return (f"team:{team_id}", "team", team_id)
    return None


# --------------------------------------------------------------------- views
def deployment_view(dep_id):
    dep = STATE["deployments"][dep_id]
    return {
        "deployment_id": dep_id,
        "team_id": dep["team_id"],
        "criticality": dep["criticality"],
        "windows": list(dep["windows"]),
        "packages": [{"package": pkg, "version": dep["packages"][pkg]}
                     for pkg in sorted(dep["packages"])],
        "last_scan_day": dep["last_scan_day"],
    }


def advisory_view(record):
    return {
        "advisory_id": record["advisory_id"],
        "package": record["package"],
        "ranges": copy.deepcopy(record["ranges"]),
        "severity": record["severity"],
        "likelihood": record["likelihood"],
        "published_day": record["published_day"],
        "exploited_day": record["exploited_day"],
    }


def exposure_view(record):
    adv = STATE["advisories"][record["advisory_id"]]
    return {
        "deployment_id": record["deployment_id"],
        "advisory_id": record["advisory_id"],
        "package": record["package"],
        "version": record["version"],
        "opened_day": record["opened_day"],
        "fix_by": record["fix_by"],
        "exploited": adv["exploited_day"] is not None,
        "overdue": STATE["highest_day"] > record["fix_by"],
    }


def fix_by_offset(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def open_exposure(dep_id, adv, version, day):
    STATE["exposures_open"].append({
        "deployment_id": dep_id,
        "advisory_id": adv["advisory_id"],
        "package": adv["package"],
        "version": version,
        "opened_day": day,
        "fix_by": day + fix_by_offset(adv["severity"]),
    })


def sync_deployment_exposures(dep_id, day):
    """After a scan: open/close/update this deployment's exposures."""
    dep = STATE["deployments"][dep_id]
    open_by_adv = {r["advisory_id"]: r for r in STATE["exposures_open"]
                   if r["deployment_id"] == dep_id}
    for adv in STATE["advisories"].values():
        version = dep["packages"].get(adv["package"])
        holding = version is not None and in_any_range(version, adv["ranges"])
        record = open_by_adv.get(adv["advisory_id"])
        if holding and record is None:
            open_exposure(dep_id, adv, version, day)
        elif holding and record is not None:
            record["version"] = version
        elif not holding and record is not None:
            STATE["exposures_open"].remove(record)
            closed = dict(record)
            closed["closed_day"] = day
            STATE["exposures_closed"].append(closed)


def sync_advisory_exposures(adv, day):
    """After publication: open exposures on deployments already running it."""
    for dep_id, dep in STATE["deployments"].items():
        version = dep["packages"].get(adv["package"])
        if version is not None and in_any_range(version, adv["ranges"]):
            open_exposure(dep_id, adv, version, day)


def exposure_weight(record, day):
    dep = STATE["deployments"][record["deployment_id"]]
    adv = STATE["advisories"][record["advisory_id"]]
    weight = dep["criticality"] * adv["severity"]
    if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
        weight *= 10
    if day > record["fix_by"]:
        weight *= 5
    return weight


# ------------------------------------------------------------- body checking
def validate_release_body(body):
    require_obj(body)
    exact_keys(body, ["package", "version", "day"])
    return {"package": valid_package(body["package"]),
            "version": valid_version(body["version"]),
            "day": valid_day(body["day"])}


def validate_advisory_body(body):
    require_obj(body)
    exact_keys(body, ["advisory_id", "package", "ranges", "severity", "likelihood", "day"])
    if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10:
        raise err422("ranges must hold 1 to 10 ranges")
    if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100:
        raise err422("severity must be an integer 0-100")
    if not is_int(body["likelihood"]) or not 0 <= body["likelihood"] <= 1000:
        raise err422("likelihood must be an integer 0-1000")
    return {"advisory_id": valid_id(body["advisory_id"]),
            "package": valid_package(body["package"]),
            "ranges": [valid_range(r) for r in body["ranges"]],
            "severity": body["severity"],
            "likelihood": body["likelihood"],
            "day": valid_day(body["day"])}


def validate_day_only_body(body):
    require_obj(body)
    exact_keys(body, ["day"])
    return {"day": valid_day(body["day"])}


def validate_scan_body(body):
    require_obj(body)
    exact_keys(body, ["day", "packages"])
    if not isinstance(body["packages"], list):
        raise err422("packages must be a list")
    packages = []
    seen = set()
    for item in body["packages"]:
        if not isinstance(item, dict):
            raise err422("package entry must be an object")
        exact_keys(item, ["package", "version"])
        pkg = valid_package(item["package"])
        if pkg in seen:
            raise err422("package listed twice")
        seen.add(pkg)
        packages.append({"package": pkg, "version": valid_version(item["version"])})
    return {"day": valid_day(body["day"]), "packages": packages}


def validate_change_body(body):
    require_obj(body)
    exact_keys(body, ["day"], optional=["criticality", "windows"])
    if "criticality" not in body and "windows" not in body:
        raise err422("change needs criticality and/or windows")
    parsed = {"day": valid_day(body["day"])}
    if "criticality" in body:
        parsed["criticality"] = valid_criticality(body["criticality"])
    if "windows" in body:
        parsed["windows"] = valid_windows(body["windows"])
    return parsed


def validate_plan_body(body):
    require_obj(body)
    exact_keys(body, ["day", "slots"])
    if not is_int(body["slots"]) or not 0 <= body["slots"] <= 1000:
        raise err422("slots must be an integer 0-1000")
    return {"day": valid_day(body["day"]), "slots": body["slots"]}


def validate_token_body(body):
    """Exactly one caller named: team_id, role, feed or scanner (spec section 5)."""
    require_obj(body)
    exact_keys(body, ["token", "day"], optional=["team_id", "role", "feed", "scanner"])
    parsed = {"token": valid_token(body["token"]), "day": valid_day(body["day"])}
    selectors = [k for k in ("team_id", "role", "feed", "scanner") if k in body]
    if selectors == ["team_id"]:
        parsed["target"] = ("team", valid_id(body["team_id"]))
    elif selectors == ["role"] and body["role"] in ("feed", "scanner"):
        parsed["target"] = (body["role"], None)
    elif sorted(selectors) == ["role", "team_id"] and body["role"] == "team":
        parsed["target"] = ("team", valid_id(body["team_id"]))
    elif selectors == ["feed"] and body["feed"] is True:
        parsed["target"] = ("feed", None)
    elif selectors == ["scanner"] and body["scanner"] is True:
        parsed["target"] = ("scanner", None)
    else:
        raise err422("body must name exactly one caller")
    return parsed


# ------------------------------------------------------------------- applies
def apply_release(parsed, params):
    pkg, version, day = parsed["package"], parsed["version"], parsed["day"]
    if version in STATE["releases"].get(pkg, {}):
        raise ApiError(409, "already_released", "package version already released")
    STATE["releases"].setdefault(pkg, {})[version] = day
    return 201, {"release": {"package": pkg, "version": version, "day": day}}


def apply_advisory(parsed, params):
    adv_id = parsed["advisory_id"]
    if adv_id in STATE["advisories"]:
        raise ApiError(409, "already_exists", "advisory already exists")
    record = {"advisory_id": adv_id, "package": parsed["package"],
              "ranges": parsed["ranges"], "severity": parsed["severity"],
              "likelihood": parsed["likelihood"],
              "published_day": parsed["day"], "exploited_day": None}
    STATE["advisories"][adv_id] = record
    sync_advisory_exposures(record, parsed["day"])
    return 201, {"advisory": advisory_view(record)}


def apply_exploited(parsed, params):
    record = STATE["advisories"][params["advisory_id"]]
    if record["exploited_day"] is not None:
        raise ApiError(409, "already_exploited", "advisory already flagged exploited")
    record["exploited_day"] = parsed["day"]
    return 200, {"advisory": advisory_view(record)}


def apply_scan(parsed, params):
    dep_id = params["deployment_id"]
    for item in parsed["packages"]:
        if item["version"] not in STATE["releases"].get(item["package"], {}):
            raise ApiError(409, "unknown_release", "package version not released")
    dep = STATE["deployments"][dep_id]
    dep["packages"] = {item["package"]: item["version"] for item in parsed["packages"]}
    dep["last_scan_day"] = parsed["day"]
    STATE["scans"].append({"deployment_id": dep_id, "day": parsed["day"],
                            "packages": copy.deepcopy(parsed["packages"])})
    sync_deployment_exposures(dep_id, parsed["day"])
    return 200, {"deployment": deployment_view(dep_id)}


def apply_change(parsed, params):
    dep_id = params["deployment_id"]
    dep = STATE["deployments"][dep_id]
    if "criticality" in parsed:
        dep["criticality"] = parsed["criticality"]
    if "windows" in parsed:
        dep["windows"] = list(parsed["windows"])
    STATE["changes"].append({"deployment_id": dep_id, **copy.deepcopy(parsed)})
    return 200, {"deployment": deployment_view(dep_id)}


def apply_token(parsed, params):
    kind, team_id = parsed["target"]
    if kind == "team" and team_id not in STATE["teams"]:
        raise err404("unknown team")
    if parsed["token"] in STATE["token_history"]:
        raise ApiError(409, "token_taken", "token already held or held before")
    if kind == "team":
        STATE["teams"][team_id]["token"] = parsed["token"]
        view = {"team_id": team_id, "day": parsed["day"]}
    elif kind == "feed":
        STATE["feed_token"] = parsed["token"]
        view = {"role": "feed", "day": parsed["day"]}
    else:
        STATE["scanner_token"] = parsed["token"]
        view = {"role": "scanner", "day": parsed["day"]}
    STATE["token_history"].append(parsed["token"])
    return 200, {"token": view}


def compute_upgrades(day, slots):
    """Best net-loss-reduction upgrade per deployment+package, top `slots`.

    Candidates for different deployment+package pairs close disjoint exposure
    sets, so ranking independent candidates by net benefit (weight closed
    minus weight of exposures the target version would newly open) is optimal
    for the day. Every candidate closes at least one open exposure, so taking
    min(slots, candidates) satisfies rule 4.
    """
    if slots == 0:
        return []
    open_by_dep_pkg = {}
    open_keys = set()
    for record in STATE["exposures_open"]:
        open_by_dep_pkg.setdefault((record["deployment_id"], record["package"]), []).append(record)
        open_keys.add((record["deployment_id"], record["advisory_id"]))
    advisories_by_pkg = {}
    for adv in STATE["advisories"].values():
        advisories_by_pkg.setdefault(adv["package"], []).append(adv)

    candidates = []
    for dep_id, dep in STATE["deployments"].items():
        if day % 7 not in dep["windows"]:
            continue
        for pkg, current in dep["packages"].items():
            open_records = open_by_dep_pkg.get((dep_id, pkg))
            if not open_records:
                continue
            newer = [v for v in STATE["releases"].get(pkg, {})
                     if version_tuple(v) > version_tuple(current)]
            best = None
            for target in newer:
                closed = [r for r in open_records
                          if not in_any_range(target, STATE["advisories"][r["advisory_id"]]["ranges"])]
                if not closed:
                    continue
                closed_weight = sum(exposure_weight(r, day) for r in closed)
                opened_weight = 0
                for adv in advisories_by_pkg.get(pkg, []):
                    if (dep_id, adv["advisory_id"]) in open_keys:
                        continue
                    if in_any_range(target, adv["ranges"]):
                        w = dep["criticality"] * adv["severity"]
                        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
                            w *= 10
                        opened_weight += w
                net = closed_weight - opened_weight
                rank = (net, closed_weight, -opened_weight, version_tuple(target))
                if best is None or rank > best[0]:
                    best = (rank, target, net, min(r["fix_by"] for r in closed))
            if best is not None:
                candidates.append({"deployment_id": dep_id, "package": pkg,
                                   "version": best[1], "_net": best[2], "_fix_by": best[3]})
    candidates.sort(key=lambda c: (-c["_net"], c["_fix_by"], c["deployment_id"], c["package"]))
    return [{"deployment_id": c["deployment_id"], "package": c["package"], "version": c["version"]}
            for c in candidates[:slots]]


def apply_plan(parsed, params):
    day, slots = parsed["day"], parsed["slots"]
    if str(day) in STATE["plans"]:
        raise ApiError(409, "already_planned", "a plan already exists for that day")
    plan = {"day": day, "slots": slots, "upgrades": compute_upgrades(day, slots)}
    STATE["plans"][str(day)] = copy.deepcopy(plan)
    return 201, {"plan": plan}


# ---------------------------------------------------------------------- reads
def read_deployment(caller, params, query):
    return 200, {"deployment": deployment_view(params["deployment_id"])}


def read_advisory(caller, params, query):
    return 200, {"advisory": advisory_view(STATE["advisories"][params["advisory_id"]])}


def read_exposures(caller, params, query):
    scope, kind, team_id = caller
    dep_filter = query.get("deployment_id", [None])[0]
    if dep_filter is not None:
        dep = STATE["deployments"].get(dep_filter)
        if dep is None or (kind == "team" and dep["team_id"] != team_id):
            raise err404("unknown deployment")
    limit_raw = query.get("limit", [None])[0]
    if limit_raw is None:
        limit = 100
    elif re.fullmatch(r"[0-9]+", limit_raw) and 1 <= int(limit_raw) <= 500:
        limit = int(limit_raw)
    else:
        raise err422("limit must be an integer 1-500")
    after_raw = query.get("after", [None])[0]
    after = None
    if after_raw is not None:
        parts = after_raw.split("/")
        if len(parts) != 2 or not ID_RE.match(parts[0]) or not ID_RE.match(parts[1]):
            raise err422("after must be two ids joined by /")
        after = (parts[0], parts[1])
    records = []
    for record in STATE["exposures_open"]:
        if dep_filter is not None and record["deployment_id"] != dep_filter:
            continue
        if kind == "team" and STATE["deployments"][record["deployment_id"]]["team_id"] != team_id:
            continue
        records.append(record)
    records.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
    if after is not None:
        records = [r for r in records if (r["deployment_id"], r["advisory_id"]) > after]
    page = records[:limit]
    return 200, {"exposures": [exposure_view(r) for r in page],
                 "has_more": len(records) > limit}


def read_summary(caller, params, query):
    day = STATE["highest_day"]
    records = STATE["exposures_open"]
    return 200, {
        "day": day,
        "open_exposures": len(records),
        "overdue": sum(1 for r in records if day > r["fix_by"]),
        "exploited_open": sum(1 for r in records
                              if STATE["advisories"][r["advisory_id"]]["exploited_day"] is not None),
        "risk": sum(exposure_weight(r, day) for r in records),
    }


# --------------------------------------------------------------- reset / state
def validate_reset_body(body):
    require_obj(body)
    exact_keys(body, ["teams", "deployments", "feed_token", "scanner_token", "ops_token"])
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        raise err422("teams and deployments must be lists")
    teams = {}
    tokens = []
    for item in body["teams"]:
        if not isinstance(item, dict):
            raise err422("team entry must be an object")
        exact_keys(item, ["team_id", "token"])
        team_id = valid_id(item["team_id"])
        if team_id in teams:
            raise err422("duplicate team_id")
        teams[team_id] = {"token": valid_token(item["token"])}
        tokens.append(item["token"])
    deployments = {}
    for item in body["deployments"]:
        if not isinstance(item, dict):
            raise err422("deployment entry must be an object")
        exact_keys(item, ["deployment_id", "team_id", "criticality", "windows"])
        dep_id = valid_id(item["deployment_id"])
        if dep_id in deployments:
            raise err422("duplicate deployment_id")
        if not isinstance(item["team_id"], str) or item["team_id"] not in teams:
            raise err422("deployment team_id is not a listed team")
        deployments[dep_id] = {
            "team_id": item["team_id"],
            "criticality": valid_criticality(item["criticality"]),
            "windows": valid_windows(item["windows"]),
            "packages": {},
            "last_scan_day": None,
        }
    feed = valid_token(body["feed_token"])
    scanner = valid_token(body["scanner_token"])
    ops = valid_token(body["ops_token"])
    tokens += [feed, scanner, ops]
    if len(set(tokens)) != len(tokens):
        raise err422("tokens must be unique")
    state = empty_state()
    state["teams"] = teams
    state["deployments"] = deployments
    state["feed_token"] = feed
    state["scanner_token"] = scanner
    state["ops_token"] = ops
    state["token_history"] = list(tokens)
    state["reset_data"] = copy.deepcopy(body)
    return state


def export_document():
    return {"format": EXPORT_FORMAT, "version": 1, "state": copy.deepcopy(STATE)}


def validate_import_body(body):
    if not isinstance(body, dict) or body.get("format") != EXPORT_FORMAT \
            or body.get("version") != 1 or not isinstance(body.get("state"), dict):
        raise err422("not a document this service produced")
    incoming = body["state"]
    state = empty_state()
    for key in state:
        if key not in incoming:
            raise err422("incomplete state document")
        state[key] = incoming[key]
    if not isinstance(state["teams"], dict) or not isinstance(state["deployments"], dict) \
            or not isinstance(state["releases"], dict) or not isinstance(state["advisories"], dict) \
            or not isinstance(state["exposures_open"], list) \
            or not isinstance(state["exposures_closed"], list) \
            or not isinstance(state["plans"], dict) or not isinstance(state["changes"], list) \
            or not isinstance(state["scans"], list) or not isinstance(state["token_history"], list) \
            or not isinstance(state["idempotency"], dict) or not is_int(state["highest_day"]) \
            or state["highest_day"] < 0:
        raise err422("malformed state document")
    return copy.deepcopy(state)


# -------------------------------------------------------------------- routing
# (method, path pattern, allowed kinds, path-id check, validator, apply, idempotent)
ROUTES = [
    ("POST", r"^/releases$", ("feed",), None, validate_release_body, apply_release, True),
    ("POST", r"^/advisories$", ("feed",), None, validate_advisory_body, apply_advisory, True),
    ("POST", r"^/advisories/(?P<advisory_id>[^/]+)/exploited$", ("feed",), "advisory",
     validate_day_only_body, apply_exploited, True),
    ("GET", r"^/advisories/(?P<advisory_id>[^/]+)$", ("ops",), "advisory", None, read_advisory, False),
    ("POST", r"^/deployments/(?P<deployment_id>[^/]+)/scans$", ("scanner",), "deployment",
     validate_scan_body, apply_scan, True),
    ("GET", r"^/deployments/(?P<deployment_id>[^/]+)$", ("team", "ops"), "deployment_own",
     None, read_deployment, False),
    ("POST", r"^/deployments/(?P<deployment_id>[^/]+)/changes$", ("ops",), "deployment",
     validate_change_body, apply_change, True),
    ("GET", r"^/exposures$", ("team", "ops"), None, None, read_exposures, False),
    ("POST", r"^/plans$", ("ops",), None, validate_plan_body, apply_plan, True),
    ("GET", r"^/summary$", ("ops",), None, None, read_summary, False),
    ("POST", r"^/tokens$", ("ops",), None, validate_token_body, apply_token, True),
]


def canonical_body(raw, parsed, parse_failed):
    if parse_failed:
        return "RAW:" + raw.decode("utf-8", "replace")
    return json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def dispatch(method, path, query, headers, raw):
    """Return (status, body-object-or-None). Check order per spec section 4:
    token, permission, path ids, body, repeated key, stale_time, state."""
    global STATE
    if path == "/health" and method in ("GET", "HEAD"):
        return 200, {"status": "ok"}
    if path.startswith("/_test/"):
        parsed, parse_failed = parse_body(raw)
        if path == "/_test/reset" and method == "POST":
            if parse_failed:
                raise err422("malformed body")
            STATE = validate_reset_body(parsed)
            save_state()
            return 204, None
        if path == "/_test/export" and method == "GET":
            return 200, export_document()
        if path == "/_test/import" and method == "POST":
            if parse_failed:
                raise err422("malformed body")
            STATE = validate_import_body(parsed)
            save_state()
            return 204, None
        raise err404("unknown test endpoint")

    route = None
    params = {}
    for candidate in ROUTES:
        if candidate[0] != method:
            continue
        match = re.match(candidate[1], path)
        if match:
            route = candidate
            params = {k: unquote(v) for k, v in match.groupdict().items()}
            break
    if route is None:
        raise err404("unknown path")
    _, _, kinds, path_check, validator, handler, idempotent = route

    parsed, parse_failed = parse_body(raw)
    canonical = canonical_body(raw, parsed, parse_failed)
    key = headers.get("idempotency-key")
    key_valid = isinstance(key, str) and 1 <= len(key) <= 200
    caller = None
    try:
        # 1. token
        auth = headers.get("authorization", "")
        token = None
        if isinstance(auth, str) and auth.lower().startswith("bearer "):
            token = auth[7:].strip() or None
        caller = resolve_caller(token)
        if caller is None:
            raise ApiError(401, "unauthenticated", "missing or unknown token")
        scope, kind, team_id = caller
        # 2. permission
        if kind not in kinds:
            raise ApiError(403, "forbidden", "caller may not make this call")
        # 3. ids in the path
        if path_check == "advisory" and params["advisory_id"] not in STATE["advisories"]:
            raise err404("unknown advisory")
        if path_check in ("deployment", "deployment_own"):
            dep = STATE["deployments"].get(params["deployment_id"])
            if dep is None or (path_check == "deployment_own"
                               and kind == "team" and dep["team_id"] != team_id):
                raise err404("unknown deployment")
        if validator is None:  # read endpoint
            return handler(caller, params, query)
        # 4. body
        if parse_failed:
            raise err422("malformed body")
        body = validator(parsed)
        # 5. repeated key (header validity first: it gates the repeat check)
        if idempotent and not key_valid:
            raise err422("Idempotency-Key header of 1-200 characters required")
        if idempotent:
            record = STATE["idempotency"].get(scope, {}).get(key)
            if record is not None:
                if record["path"] == path and record["body"] == canonical:
                    return record["status"], copy.deepcopy(record["response"])
                raise ApiError(409, "idempotency_key_reuse",
                               "key already used with a different request")
        # 6. stale_time
        if body["day"] < STATE["highest_day"]:
            raise ApiError(409, "stale_time", "day is lower than the highest accepted day")
        # 7. state
        status, response = handler(body, params)
        if status in (200, 201) and body["day"] > STATE["highest_day"]:
            STATE["highest_day"] = body["day"]
        if idempotent:
            STATE["idempotency"].setdefault(scope, {})[key] = {
                "path": path, "body": canonical, "status": status,
                "response": copy.deepcopy(response)}
        save_state()
        return status, response
    except ApiError as exc:
        # A refusal is a completed response too: record it under the key so a
        # repeat replays it, including after a restart (spec section 12).
        if idempotent and caller is not None and key_valid \
                and exc.code != "idempotency_key_reuse" \
                and key not in STATE["idempotency"].get(caller[0], {}):
            STATE["idempotency"].setdefault(caller[0], {})[key] = {
                "path": path, "body": canonical, "status": exc.status,
                "response": exc.body()}
            save_state()
        raise


def parse_body(raw):
    if not raw:
        return None, True
    try:
        return json.loads(raw.decode("utf-8")), False
    except Exception:
        return None, True


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _handle(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        split = urlsplit(self.path)
        query = parse_qs(split.query, keep_blank_values=True)
        headers = {k.lower(): v for k, v in self.headers.items()}
        with LOCK:
            try:
                status, body = dispatch(self.command, split.path, query, headers, raw)
            except ApiError as exc:
                status, body = exc.status, exc.body()
            except Exception as exc:  # never hang a request on a bug
                print(f"internal error: {exc!r}", file=sys.stderr)
                status, body = 500, {"error": {"code": "internal", "message": "internal error"}}
        payload = b"" if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD" and payload:
            self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle


def main():
    port = int(os.environ.get("PORT", "8000"))
    os.makedirs(STATE_DIR, exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    print(f"listening on {port}, state dir {STATE_DIR}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
