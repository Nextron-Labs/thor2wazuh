"""Normalization of THOR JSON v2 events (THOR source fields only) for Wazuh 4.x.

Every THOR key gets exactly one name, one shape and one type, so that values that THOR writes in
different forms in different modules (an object in one module and a text in another, a number in one
and a text in another) can never cause a mapping conflict in the Wazuh indexer.

The THOR-specific knowledge (placeholders, keys that change type, renames) mirrors the THOR source
field handling of the Elastic THOR Cloud integration (``default.yml`` and
``pipeline_custom_fields.yml``); it is re-implemented here, not copied. The ECS projection of that
integration is intentionally not part of this module (Wazuh 4.x alerts are not ECS).

All functions are pure: they take and return plain Python objects and do no I/O.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

FINDING_LEVELS = frozenset({"Alert", "Warning", "Notice"})

# --- Values without information (default.yml) ------------------------------------------------
NO_TIME = frozenset({"0001-01-01T00:00:00Z"})
PLACEHOLDERS: Dict[str, frozenset] = {
    "author": frozenset({"unknown"}),
    "desc": frozenset({"(not set)"}),
    "error": frozenset({" / "}),
    "failure_command": frozenset({"not used"}),
    "firstbytes": frozenset({" / "}),
    "imphash": frozenset({"-"}),
    "internal_name": frozenset({"-"}),
    "lastrun": frozenset({"1899-12-30T00:00:00Z"}),
    "original_name": frozenset({"-"}),
    "ref": frozenset({"-", "(not set)", "not set"}),
    "start": frozenset({"never"}),
    "starts": frozenset({"0001/01/01"}),
}
SEPARATOR_ONLY = {"full_name": ","}          # a text made only of this character is an empty list
KEEP_EMPTY = frozenset({"ext"})              # file.ext "" means "no extension" and is kept
CREATED_IS_PROCESS_START = frozenset({"ProcessCheck", "ProcessConnections"})

# --- Keys that change their type between modules (pipeline_custom_fields.yml) ----------------
BOOLEAN_TEXT_KEYS = ("active", "enabled", "exec_flag", "is_admin", "locked", "no_expire", "valid")
SID_PREFIX = "S-1-"
USER_SEPARATOR = ", "
FIREWALL_LABELS = (
    ("rule_name", "name"), ("enabled", "enabled"), ("direction", "direction"), ("profiles", "profiles"),
    ("grouping", "grouping"), ("localip", "local_ip"), ("remoteip", "remote_ip"), ("protocol", "protocol"),
    ("localport", "local_port"), ("remoteport", "remote_port"), ("edge_traversal", "edge_traversal"),
    ("action", "action"),
)
FIREWALL_LIST_PARTS = ("profiles", "local_ip", "remote_ip", "local_port", "remote_port")
FILE_OBJECTS = ("file", "archive", "image", "file_2", "app")
FILE_DETAIL_RENAMES = (("desc", "description"), ("firstbytes", "first_bytes"))
REASON_RENAMES = (("sigclass", "signature_class"), ("sigtype", "signature_type"))
SIGNATURE_RENAMES = (("falsepositives", "false_positives"), ("ref", "reference"),
                     ("ruledate", "rule_date"), ("rulename", "rule_name"))
# Unconditional renames of abbreviated or unusual THOR keys (target paths are dotted).
TOP_LEVEL_RENAMES = (
    ("MFT_FILE_NAME_accessed", "ntfs.file_name.accessed"),
    ("MFT_FILE_NAME_changed", "ntfs.file_name.changed"),
    ("MFT_FILE_NAME_created", "ntfs.file_name.created"),
    ("MFT_FILE_NAME_modified", "ntfs.file_name.modified"),
    ("arch", "architecture"),
    ("badpwcount", "bad_password_count"),
    ("eventconsumer", "event_consumer"),
    ("eventconsumername", "event_consumer_name"),
    ("eventfilter", "event_filter"),
    ("eventfiltername", "event_filter_name"),
    ("exe", "executable_name"),
    ("exe_group", "executable_group"),
    ("exe_magic", "executable_magic"),
    ("exe_mode", "executable_mode"),
    ("exe_owner", "executable_owner"),
    ("filtertype", "filter_type"),
    ("groupid", "group_id"),
    ("handleid", "handle_id"),
    ("lastrun", "last_run"),
    ("logontype", "logon_type"),
    ("nextrun", "next_run"),
    ("num_logons", "logon_count"),
    ("num_opens", "open_count"),
    ("pass_age", "password_age"),
    ("perm", "permission"),
    ("ppid", "parent_pid"),
    ("proc", "processor"),
    ("rip", "remote_ip"),
    ("rport", "remote_port"),
    ("runlevel", "run_level"),
    ("scanid", "scan_id"),
    ("share_perms", "share_permissions"),
    ("sigtype", "signature_type"),
    ("tld", "top_level_domain"),
    ("usnChangeTime", "usn_change_time"),
)

_ISO8601 = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}(?::?\d{2})?)?)?$"
)
_EPOCH_START = re.compile(
    r"^(1970-01-01|1969-12-31)T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)
_INTEGER = re.compile(r"^\s*-?\d{1,18}\s*$")     # fits a long; longer digit strings stay text
_LIST_SPLIT = re.compile(r",\s*")
_KEY_CHARS = re.compile(r"[^A-Za-z0-9_-]")


# ============================================================================================
# Public entry point
# ============================================================================================
def normalize_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return the normalized ``thor`` object for one THOR JSON v2 event (``raw`` is not modified).

    Values of unexpected types never raise: a step only acts on the types it expects, and the shape
    guard (``schema.guard``) handles whatever shape is left."""
    thor = _sanitize_keys(raw)                  # a new object with dot-free keys
    _remove_image_without_path(thor)
    _clean_map(thor)
    _remove_epoch_sentinels(thor)
    _one_shape_per_key(thor)
    _one_type_per_key(thor)
    _split_user(thor)
    _firewall_rule(thor)
    _rename_details(thor)
    _rename_top_level(thor)
    _transpose_object_lists(thor)
    return thor


def is_debug(raw: Dict[str, Any]) -> bool:
    """THOR Debug events are never ingested (case-insensitive)."""
    level = raw.get("level")
    return isinstance(level, str) and level.strip().lower() == "debug"


def is_supported_version(raw: Dict[str, Any]) -> bool:
    """Only THOR JSON log format v2.x is handled by this integration."""
    version = raw.get("log_version")
    return isinstance(version, str) and version.startswith("v2.")


# ============================================================================================
# Step 1: values without information (default.yml)
# ============================================================================================
def _meaningless(value: Any, key: str) -> bool:
    if value is None:
        return True
    if isinstance(value, dict):
        _clean_map(value)
        return not value
    if isinstance(value, list):
        value[:] = [item for item in value if not _meaningless(item, key)]
        if any(isinstance(item, dict) for item in value):
            # A field cannot hold objects and plain values together: keep the objects.
            value[:] = [item for item in value if isinstance(item, dict)]
        return not value
    if isinstance(value, str):
        if not value.strip() or value in NO_TIME:
            return True
        if value in PLACEHOLDERS.get(key, ()):
            return True
        separator = SEPARATOR_ONLY.get(key)
        if separator is not None and not value.replace(separator, ""):
            return True
    return False


def _clean_map(mapping: Dict[str, Any]) -> None:
    for key in list(mapping):
        value = mapping[key]
        if key in KEEP_EMPTY and isinstance(value, str):
            continue
        if _meaningless(value, key):
            del mapping[key]


def is_epoch_start(value: Any) -> bool:
    """True for the Unix epoch start written in any time zone (THOR's "no time" for some keys)."""
    if not isinstance(value, str):
        return False
    match = _EPOCH_START.match(value)
    if not match:
        return False
    day, hours, minutes, seconds, fraction, zone = match.groups()
    if fraction and int(fraction) != 0:
        return False
    total = int(hours) * 3600 + int(minutes) * 60 + int(seconds) - (86400 if day == "1969-12-31" else 0)
    if zone != "Z":
        offset = int(zone[1:3]) * 3600 + int(zone[4:6]) * 60
        total -= offset if zone[0] == "+" else -offset
    return total == 0


def _remove_image_without_path(thor: Dict[str, Any]) -> None:
    image = thor.get("image")
    if isinstance(image, dict) and isinstance(image.get("path"), str) and not image["path"].strip():
        del thor["image"]


def _remove_epoch_sentinels(thor: Dict[str, Any]) -> None:
    if _text(thor.get("module")) in CREATED_IS_PROCESS_START and is_epoch_start(thor.get("created")):
        del thor["created"]
    if is_epoch_start(thor.get("last_logon")):
        del thor["last_logon"]
    process = thor.get("process")
    if isinstance(process, dict) and is_epoch_start(process.get("proc_created")):
        del process["proc_created"]


# ============================================================================================
# Steps 2-3: one shape and one type per key (default.yml + pipeline_custom_fields.yml)
# ============================================================================================
def _one_shape_per_key(thor: Dict[str, Any]) -> None:
    for key in ("file", "archive"):
        if isinstance(thor.get(key), str):
            thor[key] = {"path": thor[key]}
    if isinstance(thor.get("process"), str):
        thor["process_text"] = thor.pop("process")


def _one_type_per_key(thor: Dict[str, Any]) -> None:
    if isinstance(thor.get("duration"), str):
        thor["duration_text"] = thor.pop("duration")
    if isinstance(thor.get("size"), str):
        thor["size_text"] = thor.pop("size")
    active = thor.get("active")
    if ((isinstance(active, (int, float)) and not isinstance(active, bool))
            or (isinstance(active, str) and active.lower() not in ("true", "false"))):
        thor["session_active"] = thor.pop("active")
    license_value = thor.get("license")
    if (_text(thor.get("level")) not in FINDING_LEVELS and isinstance(license_value, str)
            and "/" not in license_value and "\\" not in license_value):
        thor["license_host"] = thor.pop("license")
    installed_on = thor.get("installed_on")
    if isinstance(installed_on, str) and not _ISO8601.match(installed_on):
        thor["installed_on_text"] = thor.pop("installed_on")
    sigtype = thor.get("sigtype")
    if sigtype == 0 and not isinstance(sigtype, bool):
        thor["sigtype"] = "internal"
    elif sigtype == 1 and not isinstance(sigtype, bool):
        thor["sigtype"] = "custom"
    for key in BOOLEAN_TEXT_KEYS:
        value = thor.get(key)
        if isinstance(value, str) and value.lower() in ("true", "false"):
            thor[key] = value.lower() == "true"
    for key in ("session_active", "idle"):
        if isinstance(thor.get(key), str) and _INTEGER.match(thor[key]):
            thor[key] = int(thor[key])
    if isinstance(thor.get("pass_age"), str):
        try:
            thor["pass_age"] = float(thor["pass_age"])
        except ValueError:
            pass
    ports = thor.get("listen_ports")
    if isinstance(ports, str):
        ports = _LIST_SPLIT.split(ports)
    if isinstance(ports, list):
        thor["listen_ports"] = [int(p) if isinstance(p, str) and _INTEGER.match(p) else p for p in ports]


def _split_user(thor: Dict[str, Any]) -> None:
    """user is one entry or a list separated by ", "; SIDs go to user_id, names stay in user."""
    user = thor.get("user")
    if isinstance(user, str):
        ids: List[str] = []
        names: List[str] = []
        for entry in user.split(USER_SEPARATOR):
            if not entry:
                continue
            is_sid = (entry.startswith(SID_PREFIX) and len(entry) > len(SID_PREFIX)
                      and all(c == "-" or c.isdigit() for c in entry[len(SID_PREFIX):]))
            target = ids if is_sid else names
            if entry not in target:
                target.append(entry)
        del thor["user"]
        if ids:
            thor["user_id"] = ids[0] if len(ids) == 1 else ids
        if names:
            thor["user"] = names[0] if len(names) == 1 else names
    if "username" in thor and thor.get("user") is None:
        thor["user"] = thor.pop("username")
    if "userid" in thor:
        userid = thor.pop("userid")
        if thor.get("user_id") is None:
            thor["user_id"] = userid
        else:
            existing = thor["user_id"] if isinstance(thor["user_id"], list) else [thor["user_id"]]
            for value in userid if isinstance(userid, list) else [userid]:
                if value not in existing and value not in (None, ""):
                    existing.append(value)
            thor["user_id"] = existing[0] if len(existing) == 1 else existing


def _firewall_rule(thor: Dict[str, Any]) -> None:
    if thor.get("module") != "Firewall":
        return
    rule = thor.get("rule")
    parts: Dict[str, Any] = {}
    if isinstance(rule, str):
        parts = parse_firewall_rule(rule) or {}
    if "rule_name" in thor and "name" not in parts:
        parts["name"] = thor.pop("rule_name")
    if "port" in thor and "local_port" not in parts:
        parts["local_port"] = thor.pop("port")
    parts = {k: v for k, v in parts.items() if not (isinstance(v, str) and not v.strip())}
    for key in FIREWALL_LIST_PARTS:
        value = parts.get(key)
        if isinstance(value, str) and "," in value:
            parts[key] = _LIST_SPLIT.split(value)
    if parts:
        firewall = thor.setdefault("firewall", {})
        rule = firewall.setdefault("rule", {}) if isinstance(firewall, dict) else None
        if isinstance(rule, dict):
            rule.update(parts)


def parse_firewall_rule(rule: str):
    """Split 'rule_name: x  enabled: y  ...  action: z' into its 12 parts (single pass, no regex
    backtracking on hostile input). None if a label is missing."""
    first = FIREWALL_LABELS[0][0] + ": "
    if not rule.startswith(first):
        return None
    values, pos = [], len(first)
    for label, _ in FIREWALL_LABELS[1:]:
        delimiter = f"  {label}: "
        found = rule.find(delimiter, pos)
        if found < 0:
            return None
        values.append(rule[pos:found])
        pos = found + len(delimiter)
    values.append(rule[pos:])
    return {target: value for (_, target), value in zip(FIREWALL_LABELS, values)}


# ============================================================================================
# Step 4: names (pipeline_custom_fields.yml)
# ============================================================================================
def _rename(mapping: Dict[str, Any], source: str, target: str) -> None:
    if source in mapping:
        mapping[target] = mapping.pop(source)


def _rename_details(thor: Dict[str, Any]) -> None:
    for key in FILE_OBJECTS:
        if isinstance(thor.get(key), dict):
            for source, target in FILE_DETAIL_RENAMES:
                _rename(thor[key], source, target)
    for item in _list(thor.get("files")):
        if isinstance(item, dict):
            for source, target in FILE_DETAIL_RENAMES:
                _rename(item, source, target)
    for reason in _list(thor.get("reasons")):
        if not isinstance(reason, dict):
            continue
        for source, target in REASON_RENAMES:
            _rename(reason, source, target)
        if isinstance(reason.get("signature"), dict):
            for source, target in SIGNATURE_RENAMES:
                _rename(reason["signature"], source, target)


def _set_path(mapping: Dict[str, Any], dotted: str, value: Any) -> None:
    *parents, last = dotted.split(".")
    for part in parents:
        child = mapping.get(part)
        if not isinstance(child, dict):
            child = {}
            mapping[part] = child
        mapping = child
    mapping[last] = value


def _rename_top_level(thor: Dict[str, Any]) -> None:
    for source, target in TOP_LEVEL_RENAMES:
        if source in thor:
            _set_path(thor, target, thor.pop(source))
    if "apppath" in thor and (not isinstance(thor.get("app"), dict) or "path" not in thor["app"]):
        _set_path(thor, "app.path", thor.pop("apppath"))
    if isinstance(thor.get("exec_flag"), bool):
        thor["execution_flag"] = thor.pop("exec_flag")
    if "ref" in thor and "reference" not in thor:
        thor["reference"] = thor.pop("ref")
    if "var" in thor and "variable" not in thor:
        thor["variable"] = thor.pop("var")
    if isinstance(thor.get("process"), dict):
        _rename(thor["process"], "proc_exists", "exists")


# ============================================================================================
# Step 5: lists of objects -> one list per field (Wazuh JSON decoder: arrays of objects unsupported)
# ============================================================================================
def _transpose_object_lists(mapping: Dict[str, Any]) -> None:
    for key in list(mapping):
        value = mapping[key]
        if isinstance(value, dict):
            _transpose_object_lists(value)
        elif isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
            mapping[key] = transpose(value)


def transpose(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Turn a list of objects into one object whose leaves are lists (in item order).

    Nested objects are merged recursively, nested lists of objects are transposed into the same
    structure, lists of plain values are concatenated. If a key holds an object in one item and a
    plain value in another, the plain values go to ``<key>_text`` (whatever the order of the items).
    """
    out: Dict[str, Any] = {}
    for item in items:
        _collect(item, out)
    return out


def _collect(obj: Dict[str, Any], out: Dict[str, Any]) -> None:
    for key, value in obj.items():
        if isinstance(value, dict):
            objects = [value]
        elif isinstance(value, list):
            objects = [item for item in value if isinstance(item, dict)]
        else:
            objects = []
        if objects:
            target = out.get(key)
            if target is not None and not isinstance(target, dict):
                _text_bucket(out, key).extend(out.pop(key))   # values came first: same result
            sub = out.setdefault(key, {})
            for item in objects:
                _collect(item, sub)
        else:
            bucket = _text_bucket(out, key) if isinstance(out.get(key), dict) else out.setdefault(key, [])
            if isinstance(value, list):
                bucket.extend(value)
            else:
                bucket.append(value)


def _text_bucket(out: Dict[str, Any], key: str) -> List[Any]:
    """The list for plain values of a key that holds objects: <key>_text (never an object slot)."""
    key += "_text"
    while isinstance(out.get(key), dict):
        key += "_text"
    return out.setdefault(key, [])


# ============================================================================================
# Helpers
# ============================================================================================
def sanitize_key(key: str) -> str:
    """Keys keep THOR's spelling; characters that would break dotted paths become '_'."""
    clean = _KEY_CHARS.sub("_", key)[:64]
    return clean or "_"


def _sanitize_keys(value: Any) -> Any:
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        counters: Dict[str, int] = {}
        for key, item in value.items():
            base = sanitize_key(str(key))
            new_key, n = base, counters.get(base, 1)
            while new_key in out:            # keys that only differ in replaced characters: _2, _3, ...
                n += 1                       # the counter never restarts, so this stays linear
                suffix = f"_{n}"
                new_key = base[:64 - len(suffix)] + suffix
            counters[base] = n
            out[new_key] = _sanitize_keys(item)
        return out
    if isinstance(value, list):
        return [_sanitize_keys(item) for item in value]
    return value


def _text(value: Any) -> str:
    """The value if it is a string, else "" (safe to compare with sets of names)."""
    return value if isinstance(value, str) else ""


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def leaf_paths(value: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """Flatten a normalized object into (dotted path, leaf) pairs; lists count as one leaf."""
    if isinstance(value, dict):
        out: List[Tuple[str, Any]] = []
        for key, item in value.items():
            out.extend(leaf_paths(item, f"{prefix}{key}."))
        return out
    return [(prefix[:-1], value)]

