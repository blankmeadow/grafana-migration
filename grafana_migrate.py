#!/usr/bin/env python3
"""
Grafana 8.1.7 -> 9.5.3 Classic HTTP API Dashboard Migration Toolkit.

Minimum Python version: Python 3.8 (standard library only, zero third-party deps).
Safety guarantees:
  - Read-only against source Grafana (HTTP GET only).
  - Never modifies Docker/Kubernetes volumes, provisioning files, data sources,
    alert rules, or existing target dashboards (including VM/VL/vmagent).
  - Never deletes or overwrites any dashboard or folder (create-only POST with
    id=null, version=0, overwrite=false).
  - Refuses HTTP redirects automatically so credentials are never forwarded.
  - Never blindly retries POST mutations; re-reads by UID on ambiguous timeout.
  - Defaults to dry-run; remote writes require explicit --apply.
"""

from __future__ import annotations

import argparse
import base64
import copy
import csv
import datetime
import hashlib
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

MIN_PYTHON = (3, 8)
if sys.version_info < MIN_PYTHON:
    sys.stderr.write(
        "ERROR: Python %d.%d+ is required (current: %d.%d.%d).\n"
        % (
            MIN_PYTHON[0],
            MIN_PYTHON[1],
            sys.version_info[0],
            sys.version_info[1],
            sys.version_info[2],
        )
    )
    sys.exit(4)

TOOL_VERSION = "1.0.0"

# Exit codes (documented in README.md)
EXIT_OK = 0
EXIT_FATAL = 1
EXIT_PARTIAL_OR_BLOCKED = 2
EXIT_VERIFY_FAILED = 3
EXIT_USAGE = 4

# Grafana constants
MAX_SEARCH_LIMIT = 5000
DEFAULT_PAGE_SIZE = 500
MAX_PAGINATION_PAGES = 1000
UID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

BUILTIN_DS_UIDS = {
    "-- Grafana --",
    "-- Mixed --",
    "-- Dashboard --",
    "__expr__",
    "-100",
    "grafana",
}
BUILTIN_DS_CANONICAL = {
    "-- grafana --": {"type": "grafana", "uid": "-- Grafana --"},
    "grafana": {"type": "grafana", "uid": "-- Grafana --"},
    "-- mixed --": {"type": "datasource", "uid": "-- Mixed --"},
    "-- dashboard --": {"type": "datasource", "uid": "-- Dashboard --"},
    "__expr__": {"type": "__expr__", "uid": "__expr__"},
    "-100": {"type": "__expr__", "uid": "__expr__"},
}
NON_QUERY_PANEL_TYPES = {
    "row",
    "text",
    "dashlist",
    "news",
    "gettingstarted",
    "alertlist",
    "annolist",
    "welcome",
    "pluginlist",
}

VAR_PATTERNS = [
    re.compile(r"^\$\{([A-Za-z0-9_]+)(?::[^}]+)?\}$"),
    re.compile(r"^\$([A-Za-z0-9_]+)$"),
    re.compile(r"^\[\[([A-Za-z0-9_]+)(?::[^\]]+)?\]\]$"),
]

TRANSIENT_HTTP_STATUSES = {429, 502, 503, 504}


class MigrationError(Exception):
    """Fatal configuration, inventory, backup, or network error."""


class HttpRequestError(Exception):
    """HTTP error returned by Grafana or transport."""

    def __init__(
        self,
        message: str,
        status: Optional[int] = None,
        body_text: str = "",
        body_json: Any = None,
        location: Optional[str] = None,
        is_timeout: bool = False,
        is_redirect: bool = False,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.body_text = body_text
        self.body_json = body_json
        self.location = location
        self.is_timeout = is_timeout
        self.is_redirect = is_redirect


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP redirects so Authorization headers are never forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


# ---------------------------------------------------------------------------
# Security & filesystem helpers
# ---------------------------------------------------------------------------


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_run_id(prefix: str) -> str:
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rand = secrets.token_hex(4)
    return "%s-%s-%s" % (prefix, ts, rand)


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path), 0o700)
    except OSError:
        pass


def write_private_text(path: Path, content: str) -> None:
    ensure_private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(path), flags, 0o600)
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())


def write_private_json(path: Path, data: Any) -> None:
    text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    write_private_text(path, text)


def verify_json_file(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        if path.stat().st_size <= 0:
            return False
        with path.open("r", encoding="utf-8") as fh:
            json.load(fh)
        return True
    except Exception:
        return False


def safe_filename_for_uid(uid: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", uid.strip())
    if not cleaned or cleaned in (".", ".."):
        cleaned = "empty"
    if cleaned != uid:
        digest = hashlib.sha256(uid.encode("utf-8")).hexdigest()[:10]
        cleaned = "%s__%s" % (cleaned[:80], digest)
    return cleaned + ".json"


def safe_child_path(parent_dir: Path, filename: str) -> Path:
    parent_resolved = parent_dir.resolve()
    candidate = (parent_resolved / filename).resolve()
    if parent_resolved not in candidate.parents:
        raise MigrationError("Unsafe path traversal detected for filename: %s" % filename)
    return candidate


def check_config_permissions(path: Path) -> Optional[str]:
    try:
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            return (
                "WARNING: Config file %s has permissive mode %04o; recommend `chmod 600 %s`."
                % (path, mode, path)
            )
    except OSError:
        pass
    return None


# ---------------------------------------------------------------------------
# Configuration parsing
# ---------------------------------------------------------------------------


def parse_env_file(path: Path) -> Dict[str, str]:
    if not path.is_file():
        raise MigrationError("Config file not found: %s" % path)
    values: Dict[str, str] = {}
    with path.open("r", encoding="utf-8") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                raise MigrationError(
                    "Invalid line %d in %s (expected KEY=VALUE)" % (lineno, path)
                )
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if not key:
                raise MigrationError("Empty key at line %d in %s" % (lineno, path))
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                quote = val[0]
                inner = val[1:-1]
                if quote == '"':
                    inner = (
                        inner.replace(r"\"", '"')
                        .replace(r"\\", "\\")
                        .replace(r"\n", "\n")
                    )
                val = inner
            else:
                # Strip inline comments preceded by whitespace
                val = re.sub(r"\s+#.*$", "", val).strip()
            values[key] = val
    return values


def parse_bool(val: Optional[str], default: bool) -> bool:
    if val is None or val == "":
        return default
    low = val.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise MigrationError("Invalid boolean value: %r" % val)


def parse_int(val: Optional[str], default: int, min_val: int, max_val: int) -> int:
    if val is None or val == "":
        return default
    try:
        num = int(val.strip())
    except ValueError as exc:
        raise MigrationError("Invalid integer value: %r" % val) from exc
    if num < min_val or num > max_val:
        raise MigrationError(
            "Integer %d out of allowed range [%d, %d]" % (num, min_val, max_val)
        )
    return num


def load_config(config_path: Path) -> Tuple[Dict[str, str], List[str]]:
    warnings: List[str] = []
    perm_warn = check_config_permissions(config_path)
    if perm_warn:
        warnings.append(perm_warn)
    cfg = parse_env_file(config_path)
    # Allow explicit process env overrides for GRAFANA_MIGRATE_* or matching keys
    merged = dict(cfg)
    for k in list(cfg.keys()):
        if k in os.environ and os.environ[k] != "":
            merged[k] = os.environ[k]
    for env_key in (
        "SOURCE_URL",
        "SOURCE_AUTH_TYPE",
        "SOURCE_TOKEN",
        "SOURCE_USERNAME",
        "SOURCE_PASSWORD",
        "SOURCE_ORG_ID",
        "SOURCE_VERIFY_TLS",
        "SOURCE_CA_CERT",
        "TARGET_URL",
        "TARGET_AUTH_TYPE",
        "TARGET_TOKEN",
        "TARGET_USERNAME",
        "TARGET_PASSWORD",
        "TARGET_ORG_ID",
        "TARGET_VERIFY_TLS",
        "TARGET_CA_CERT",
        "HTTP_TIMEOUT_SECONDS",
        "GET_MAX_RETRIES",
        "GET_RETRY_BACKOFF_SECONDS",
        "PAGE_SIZE",
        "DATASOURCE_MAPPING_FILE",
        "FOLDER_MAPPING_FILE",
        "BACKUP_DIR",
        "REPORTS_DIR",
        "BACKUP_TARGET_SCOPE",
        "LEGACY_ALERT_POLICY",
        "LIBRARY_PANEL_POLICY",
    ):
        if env_key in os.environ and os.environ[env_key] != "":
            merged[env_key] = os.environ[env_key]
    return merged, warnings


def resolve_path_relative_to(base_dir: Path, raw_path: str) -> Path:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return (base_dir / p).resolve()


# ---------------------------------------------------------------------------
# Grafana Classic HTTP Client
# ---------------------------------------------------------------------------


class GrafanaClient:
    """Minimal, strict stdlib HTTP client for Grafana classic APIs."""

    def __init__(
        self,
        name: str,
        base_url: str,
        auth_type: str,
        token: str = "",
        username: str = "",
        password: str = "",
        org_id: str = "",
        verify_tls: bool = True,
        ca_cert: str = "",
        timeout: int = 30,
        get_max_retries: int = 3,
        get_retry_backoff: float = 1.0,
        read_only: bool = False,
    ) -> None:
        self.name = name
        self.base_url = self._validate_base_url(base_url)
        self.auth_type = auth_type.strip().lower()
        self.org_id = org_id.strip()
        self.verify_tls = verify_tls
        self.ca_cert = ca_cert.strip()
        self.timeout = timeout
        self.get_max_retries = get_max_retries
        self.get_retry_backoff = get_retry_backoff
        self.read_only = read_only

        if self.auth_type == "bearer":
            if not token.strip():
                raise MigrationError(
                    "%s: AUTH_TYPE=bearer requires %s_TOKEN" % (name, name.upper())
                )
            self._auth_header = "Bearer %s" % token.strip()
        elif self.auth_type == "basic":
            if not username or not password:
                raise MigrationError(
                    "%s: AUTH_TYPE=basic requires %s_USERNAME and %s_PASSWORD"
                    % (name, name.upper(), name.upper())
                )
            raw = ("%s:%s" % (username, password)).encode("utf-8")
            self._auth_header = "Basic %s" % base64.b64encode(raw).decode("ascii")
        else:
            raise MigrationError(
                "%s: unsupported auth type %r (expected 'bearer' or 'basic')"
                % (name, auth_type)
            )

        self._ssl_ctx = self._build_ssl_context()
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=self._ssl_ctx),
        )

    @staticmethod
    def _validate_base_url(url: str) -> str:
        clean = url.strip().rstrip("/")
        if not clean:
            raise MigrationError("Grafana URL cannot be empty")
        parsed = urllib.parse.urlparse(clean)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise MigrationError(
                "Invalid Grafana URL %r (expected http:// or https:// with host)" % url
            )
        if parsed.username or parsed.password:
            raise MigrationError(
                "Do not embed credentials inside URL (%s); use env auth variables"
                % parsed.hostname
            )
        return clean

    def _build_ssl_context(self) -> ssl.SSLContext:
        if not self.verify_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        if self.ca_cert:
            if not Path(self.ca_cert).is_file():
                raise MigrationError(
                    "%s: CA cert file not found: %s" % (self.name, self.ca_cert)
                )
            return ssl.create_default_context(cafile=self.ca_cert)
        return ssl.create_default_context()

    def build_url(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> str:
        # Preserve reverse proxy subpath by joining cleanly onto base_url
        path = endpoint if endpoint.startswith("/") else "/" + endpoint
        full = self.base_url + path
        if params:
            encoded = urllib.parse.urlencode(params, doseq=True)
            if encoded:
                full = "%s?%s" % (full, encoded)
        return full

    def _request_once(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Any, str]:
        method_up = method.upper()
        if self.read_only and method_up != "GET":
            raise MigrationError(
                "%s client is strictly read-only; refused %s %s"
                % (self.name, method_up, endpoint)
            )
        url = self.build_url(endpoint, params=params)
        headers = {
            "Authorization": self._auth_header,
            "Accept": "application/json",
            "User-Agent": "grafana-migration-toolkit/%s" % TOOL_VERSION,
        }
        if self.org_id:
            headers["X-Grafana-Org-Id"] = self.org_id
        data_bytes: Optional[bytes] = None
        if payload is not None:
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method_up)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.getcode()
                raw_text = resp.read().decode("utf-8", errors="replace")
                parsed_json = self._try_parse_json(raw_text)
                return status, parsed_json, raw_text
        except urllib.error.HTTPError as exc:
            status = exc.code
            location = exc.headers.get("Location") if exc.headers else None
            try:
                raw_text = exc.read().decode("utf-8", errors="replace")
            except Exception:
                raw_text = ""
            parsed_json = self._try_parse_json(raw_text)
            if status in (301, 302, 303, 307, 308):
                raise HttpRequestError(
                    "%s %s %s blocked HTTP %d redirect (Location: %s) to prevent credential forwarding; "
                    "check URL scheme/subpath or authentication."
                    % (self.name, method_up, endpoint, status, location or "<none>"),
                    status=status,
                    body_text=raw_text,
                    body_json=parsed_json,
                    location=location,
                    is_redirect=True,
                ) from exc
            msg_detail = ""
            if isinstance(parsed_json, dict) and parsed_json.get("message"):
                msg_detail = " (%s)" % parsed_json.get("message")
            raise HttpRequestError(
                "%s %s %s failed with HTTP %d%s"
                % (self.name, method_up, endpoint, status, msg_detail),
                status=status,
                body_text=raw_text,
                body_json=parsed_json,
            ) from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            is_to = isinstance(reason, (TimeoutError, ssl.SSLError)) or "timed out" in str(reason).lower()
            raise HttpRequestError(
                "%s %s %s network error: %s" % (self.name, method_up, endpoint, reason),
                is_timeout=is_to,
            ) from exc
        except TimeoutError as exc:
            raise HttpRequestError(
                "%s %s %s timed out after %ds" % (self.name, method_up, endpoint, self.timeout),
                is_timeout=True,
            ) from exc

    @staticmethod
    def _try_parse_json(raw_text: str) -> Any:
        if not raw_text.strip():
            return None
        try:
            return json.loads(raw_text)
        except ValueError:
            return None

    def get_json(
        self,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        allow_404: bool = False,
    ) -> Optional[Any]:
        """Bounded retries for transient GET errors only."""
        attempts = max(1, self.get_max_retries)
        last_err: Optional[HttpRequestError] = None
        for attempt in range(1, attempts + 1):
            try:
                _status, parsed, raw = self._request_once("GET", endpoint, params=params)
                if parsed is None:
                    raise HttpRequestError(
                        "%s GET %s returned non-JSON response (preview: %r)"
                        % (self.name, endpoint, raw[:160]),
                        body_text=raw,
                    )
                return parsed
            except HttpRequestError as exc:
                if allow_404 and exc.status == 404:
                    return None
                last_err = exc
                retryable = (
                    not exc.is_redirect
                    and (
                        exc.status in TRANSIENT_HTTP_STATUSES
                        or exc.status is None
                        or exc.is_timeout
                    )
                )
                if retryable and attempt < attempts:
                    sleep_s = self.get_retry_backoff * (2 ** (attempt - 1))
                    time.sleep(min(sleep_s, 10.0))
                    continue
                raise
        assert last_err is not None
        raise last_err

    def post_json_once(
        self, endpoint: str, payload: Dict[str, Any]
    ) -> Tuple[int, Any, str]:
        """Single-attempt POST (never blindly retried)."""
        return self._request_once("POST", endpoint, payload=payload)

    # --- High-level Grafana API operations ---

    def get_health(self) -> Dict[str, Any]:
        data = self.get_json("/api/health")
        if not isinstance(data, dict):
            raise MigrationError("%s /api/health did not return JSON object" % self.name)
        return data

    def get_org_best_effort(self) -> Optional[Dict[str, Any]]:
        try:
            data = self.get_json("/api/org")
            return data if isinstance(data, dict) else None
        except HttpRequestError:
            return None

    def get_datasources(self) -> List[Dict[str, Any]]:
        data = self.get_json("/api/datasources")
        if not isinstance(data, list):
            raise MigrationError(
                "%s /api/datasources did not return JSON list (check Admin/Editor permissions)"
                % self.name
            )
        return data

    def search_paginated(
        self, item_type: str, page_size: int = DEFAULT_PAGE_SIZE
    ) -> Tuple[List[Dict[str, Any]], List[str]]:
        limit = max(1, min(page_size, MAX_SEARCH_LIMIT))
        results: List[Dict[str, Any]] = []
        seen_uids: Set[str] = set()
        warnings: List[str] = []

        for page in range(1, MAX_PAGINATION_PAGES + 1):
            batch = self.get_json(
                "/api/search",
                params={"type": item_type, "limit": limit, "page": page},
            )
            if not isinstance(batch, list):
                raise MigrationError(
                    "%s /api/search?type=%s&page=%d did not return JSON list"
                    % (self.name, item_type, page)
                )
            if not batch:
                break
            new_in_page = 0
            for item in batch:
                if not isinstance(item, dict):
                    continue
                uid = str(item.get("uid") or "")
                if uid:
                    if uid in seen_uids:
                        warnings.append(
                            "%s /api/search type=%s duplicate uid %s across pages"
                            % (self.name, item_type, uid)
                        )
                        continue
                    seen_uids.add(uid)
                results.append(item)
                new_in_page += 1
            if len(batch) < limit:
                break
            if new_in_page == 0:
                raise MigrationError(
                    "%s /api/search?type=%s pagination stalled at page %d (server ignored page param)"
                    % (self.name, item_type, page)
                )
        else:
            raise MigrationError(
                "%s /api/search?type=%s exceeded max pages (%d); inventory incomplete"
                % (self.name, item_type, MAX_PAGINATION_PAGES)
            )
        return results, warnings

    def list_folders_paginated(
        self, page_size: int = DEFAULT_PAGE_SIZE
    ) -> Tuple[List[Dict[str, Any]], List[str]]:
        limit = max(1, min(page_size, 1000))
        results: List[Dict[str, Any]] = []
        seen_uids: Set[str] = set()
        warnings: List[str] = []

        for page in range(1, MAX_PAGINATION_PAGES + 1):
            batch = self.get_json(
                "/api/folders",
                params={"limit": limit, "page": page},
            )
            if not isinstance(batch, list):
                raise MigrationError(
                    "%s /api/folders?page=%d did not return JSON list" % (self.name, page)
                )
            if not batch:
                break
            new_in_page = 0
            for item in batch:
                if not isinstance(item, dict):
                    continue
                uid = str(item.get("uid") or "")
                if uid:
                    if uid in seen_uids:
                        continue
                    seen_uids.add(uid)
                results.append(item)
                new_in_page += 1
            if len(batch) < limit:
                break
            if new_in_page == 0:
                warnings.append(
                    "%s /api/folders pagination repeated page %d; stopping folder pagination"
                    % (self.name, page)
                )
                break
        return results, warnings

    def get_dashboard_by_uid(self, uid: str) -> Optional[Dict[str, Any]]:
        quoted = urllib.parse.quote(uid, safe="")
        data = self.get_json("/api/dashboards/uid/%s" % quoted, allow_404=True)
        if data is None:
            return None
        if not isinstance(data, dict) or "dashboard" not in data:
            raise MigrationError(
                "%s GET /api/dashboards/uid/%s returned unexpected structure"
                % (self.name, uid)
            )
        return data

    def get_folder_by_uid(self, uid: str) -> Optional[Dict[str, Any]]:
        quoted = urllib.parse.quote(uid, safe="")
        data = self.get_json("/api/folders/%s" % quoted, allow_404=True)
        if data is None:
            return None
        if not isinstance(data, dict):
            raise MigrationError(
                "%s GET /api/folders/%s returned unexpected structure" % (self.name, uid)
            )
        return data

    def create_folder(self, uid: str, title: str) -> Tuple[int, Dict[str, Any]]:
        payload: Dict[str, Any] = {"title": title}
        if uid:
            payload["uid"] = uid
        status, parsed, raw = self.post_json_once("/api/folders", payload)
        if not isinstance(parsed, dict):
            raise HttpRequestError(
                "%s POST /api/folders returned non-object response: %r"
                % (self.name, raw[:160]),
                status=status,
                body_text=raw,
            )
        return status, parsed

    def create_dashboard_only(
        self,
        dashboard: Dict[str, Any],
        folder_uid: str,
        message: str,
    ) -> Tuple[int, Dict[str, Any]]:
        """Create-only POST /api/dashboards/db (id=null, version=0, overwrite=false)."""
        dash_copy = copy.deepcopy(dashboard)
        dash_copy["id"] = None
        dash_copy["version"] = 0
        payload: Dict[str, Any] = {
            "dashboard": dash_copy,
            "overwrite": False,
            "message": message,
        }
        if folder_uid:
            payload["folderUid"] = folder_uid
        else:
            payload["folderId"] = 0
        status, parsed, raw = self.post_json_once("/api/dashboards/db", payload)
        if not isinstance(parsed, dict):
            raise HttpRequestError(
                "%s POST /api/dashboards/db returned non-object response: %r"
                % (self.name, raw[:160]),
                status=status,
                body_text=raw,
            )
        return status, parsed


def build_clients(
    cfg: Dict[str, str],
    need_source: bool = True,
    need_target: bool = True,
    target_read_only: bool = True,
) -> Tuple[Optional[GrafanaClient], Optional[GrafanaClient], List[str]]:
    warnings: List[str] = []
    timeout = parse_int(cfg.get("HTTP_TIMEOUT_SECONDS"), 30, 1, 600)
    retries = parse_int(cfg.get("GET_MAX_RETRIES"), 3, 1, 10)
    backoff = float(cfg.get("GET_RETRY_BACKOFF_SECONDS") or "1.0")
    if backoff < 0.0 or backoff > 30.0:
        raise MigrationError("GET_RETRY_BACKOFF_SECONDS must be between 0 and 30")

    src: Optional[GrafanaClient] = None
    tgt: Optional[GrafanaClient] = None

    if need_source:
        src_verify = parse_bool(cfg.get("SOURCE_VERIFY_TLS"), True)
        if not src_verify:
            warnings.append(
                "WARNING: SOURCE_VERIFY_TLS=false disables TLS certificate verification for source."
            )
        src = GrafanaClient(
            name="source",
            base_url=cfg.get("SOURCE_URL", ""),
            auth_type=cfg.get("SOURCE_AUTH_TYPE", "bearer"),
            token=cfg.get("SOURCE_TOKEN", ""),
            username=cfg.get("SOURCE_USERNAME", ""),
            password=cfg.get("SOURCE_PASSWORD", ""),
            org_id=cfg.get("SOURCE_ORG_ID", ""),
            verify_tls=src_verify,
            ca_cert=cfg.get("SOURCE_CA_CERT", ""),
            timeout=timeout,
            get_max_retries=retries,
            get_retry_backoff=backoff,
            read_only=True,
        )

    if need_target:
        tgt_verify = parse_bool(cfg.get("TARGET_VERIFY_TLS"), True)
        if not tgt_verify:
            warnings.append(
                "WARNING: TARGET_VERIFY_TLS=false disables TLS certificate verification for target."
            )
        tgt = GrafanaClient(
            name="target",
            base_url=cfg.get("TARGET_URL", ""),
            auth_type=cfg.get("TARGET_AUTH_TYPE", "bearer"),
            token=cfg.get("TARGET_TOKEN", ""),
            username=cfg.get("TARGET_USERNAME", ""),
            password=cfg.get("TARGET_PASSWORD", ""),
            org_id=cfg.get("TARGET_ORG_ID", ""),
            verify_tls=tgt_verify,
            ca_cert=cfg.get("TARGET_CA_CERT", ""),
            timeout=timeout,
            get_max_retries=retries,
            get_retry_backoff=backoff,
            read_only=target_read_only,
        )

    return src, tgt, warnings


# ---------------------------------------------------------------------------
# Inventory collection
# ---------------------------------------------------------------------------


def sanitize_datasource_for_inventory(ds: Dict[str, Any]) -> Dict[str, Any]:
    """Keep safe metadata only; never store secrets, basicAuthPassword, or raw URLs (which may carry query credentials)."""
    return {
        "id": ds.get("id"),
        "uid": ds.get("uid", ""),
        "name": ds.get("name", ""),
        "type": ds.get("type", ""),
        "typeName": ds.get("typeName", ds.get("type", "")),
        "access": ds.get("access", ""),
        "isDefault": bool(ds.get("isDefault", False)),
        "readOnly": bool(ds.get("readOnly", False)),
        "orgId": ds.get("orgId"),
    }


def fetch_instance_inventory(
    client: GrafanaClient, page_size: int
) -> Dict[str, Any]:
    """Fetch complete health, datasources, folders, and dashboard search list."""
    health = client.get_health()
    org_info = client.get_org_best_effort()
    raw_ds = client.get_datasources()
    datasources = [sanitize_datasource_for_inventory(d) for d in raw_ds if isinstance(d, dict)]

    search_folders, w1 = client.search_paginated("dash-folder", page_size=page_size)
    api_folders, w2 = client.list_folders_paginated(page_size=page_size)
    search_dashboards, w3 = client.search_paginated("dash-db", page_size=page_size)

    # Merge folders by UID so both endpoints agree
    folders_by_uid: Dict[str, Dict[str, Any]] = {}
    for f in api_folders:
        uid = str(f.get("uid") or "")
        if uid:
            folders_by_uid[uid] = {
                "id": f.get("id"),
                "uid": uid,
                "title": str(f.get("title") or ""),
                "parentUid": str(f.get("parentUid") or ""),
            }
    for f in search_folders:
        uid = str(f.get("uid") or "")
        if not uid:
            continue
        if uid not in folders_by_uid:
            folders_by_uid[uid] = {
                "id": f.get("id"),
                "uid": uid,
                "title": str(f.get("title") or ""),
                "parentUid": str(f.get("folderUid") or ""),
            }
        elif not folders_by_uid[uid].get("title") and f.get("title"):
            folders_by_uid[uid]["title"] = str(f.get("title"))

    folders = sorted(folders_by_uid.values(), key=lambda x: (x["title"].lower(), x["uid"]))
    dashboards = sorted(
        search_dashboards,
        key=lambda x: (
            str(x.get("folderUid") or ""),
            str(x.get("title") or "").lower(),
            str(x.get("uid") or ""),
        ),
    )

    return {
        "fetched_at": utc_now_iso(),
        "base_url": client.base_url,
        "health": health,
        "org": org_info,
        "datasources": datasources,
        "folders": folders,
        "dashboards": dashboards,
        "warnings": w1 + w2 + w3,
    }


# ---------------------------------------------------------------------------
# Datasource mapping & transformation
# ---------------------------------------------------------------------------


def load_json_mapping_file(path: Optional[Path], required: bool, label: str) -> Dict[str, Any]:
    if path is None:
        if required:
            raise MigrationError("Missing required %s file path" % label)
        return {}
    if not path.is_file():
        if required:
            raise MigrationError("%s file not found: %s" % (label, path))
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        raise MigrationError("Failed to parse %s JSON (%s): %s" % (label, path, exc)) from exc
    if not isinstance(data, dict):
        raise MigrationError("%s must be a JSON object: %s" % (label, path))
    return data


def extract_var_name(ref_str: str) -> Optional[str]:
    s = ref_str.strip()
    for pat in VAR_PATTERNS:
        m = pat.match(s)
        if m:
            return m.group(1)
    return None


def match_builtin_datasource(ref: Any) -> Optional[Dict[str, str]]:
    if isinstance(ref, int) and not isinstance(ref, bool) and ref == -100:
        return dict(BUILTIN_DS_CANONICAL["-100"])
    if isinstance(ref, str):
        key = ref.strip().lower()
        if key in BUILTIN_DS_CANONICAL:
            return dict(BUILTIN_DS_CANONICAL[key])
        return None
    if isinstance(ref, dict):
        raw_uid = ref.get("uid")
        if isinstance(raw_uid, int) and not isinstance(raw_uid, bool) and raw_uid == -100:
            return dict(BUILTIN_DS_CANONICAL["-100"])
        uid = str(raw_uid or "").strip()
        ds_type = str(ref.get("type") or "").strip()
        if uid.lower() in BUILTIN_DS_CANONICAL:
            return dict(BUILTIN_DS_CANONICAL[uid.lower()])
        if ds_type.lower() == "grafana" and not uid:
            return dict(BUILTIN_DS_CANONICAL["grafana"])
        if ds_type.lower() == "__expr__":
            return dict(BUILTIN_DS_CANONICAL["__expr__"])
    return None


def compile_grafana_regex(pattern_str: str) -> Tuple[Optional[re.Pattern], Optional[str]]:
    """Convert Grafana JS-style /pattern/flags or plain regex to Python re.Pattern."""
    s = pattern_str.strip()
    if not s:
        return None, None
    flags = 0
    expr = s
    if len(s) >= 2 and s.startswith("/"):
        last_slash = s.rfind("/")
        if last_slash > 0:
            expr = s[1:last_slash]
            flag_str = s[last_slash + 1 :]
            if "i" in flag_str:
                flags |= re.IGNORECASE
            if "m" in flag_str:
                flags |= re.MULTILINE
            if "s" in flag_str:
                flags |= re.DOTALL
    try:
        return re.compile(expr, flags), None
    except re.error as exc:
        return None, str(exc)


class DatasourceResolver:
    """Resolves Grafana 8.1.7 datasource refs to verified Grafana 9.5.3 targets."""

    def __init__(
        self,
        source_datasources: List[Dict[str, Any]],
        target_datasources: List[Dict[str, Any]],
        mapping_cfg: Dict[str, Any],
    ) -> None:
        self.source_datasources = source_datasources
        self.target_datasources = target_datasources
        self.mapping_cfg = mapping_cfg or {}
        options = self.mapping_cfg.get("options")
        if not isinstance(options, dict):
            options = {}
        self.allow_type_change_global = bool(options.get("allow_type_change", False))
        self.allow_exact_uid_passthrough = bool(
            options.get("allow_exact_uid_passthrough", False)
        )

        # Index source datasources
        self.src_by_uid: Dict[str, Dict[str, Any]] = {}
        self.src_by_name: Dict[str, List[Dict[str, Any]]] = {}
        self.src_defaults: List[Dict[str, Any]] = []
        for ds in source_datasources:
            uid = str(ds.get("uid") or "")
            name = str(ds.get("name") or "")
            if uid:
                self.src_by_uid[uid] = ds
            if name:
                self.src_by_name.setdefault(name, []).append(ds)
            if ds.get("isDefault"):
                self.src_defaults.append(ds)

        # Index target datasources
        self.tgt_by_uid: Dict[str, Dict[str, Any]] = {}
        self.tgt_by_name: Dict[str, List[Dict[str, Any]]] = {}
        self.tgt_by_type: Dict[str, List[Dict[str, Any]]] = {}
        for ds in target_datasources:
            uid = str(ds.get("uid") or "")
            name = str(ds.get("name") or "")
            ds_type = str(ds.get("type") or "")
            if uid:
                self.tgt_by_uid[uid] = ds
            if name:
                self.tgt_by_name.setdefault(name, []).append(ds)
            if ds_type:
                self.tgt_by_type.setdefault(ds_type, []).append(ds)

        # Mapping tables
        self.by_uid_rules: Dict[str, Any] = self._dict_section("by_uid")
        self.by_name_rules: Dict[str, Any] = self._dict_section("by_name")
        self.by_input_rules: Dict[str, Any] = self._dict_section("by_input")
        self.by_type_rules: Dict[str, Any] = self._dict_section("by_type")
        self.default_source_target = self.mapping_cfg.get("default_source_target")

        # Validate static mapping rules eagerly so errors are caught clearly
        self.static_rule_errors: List[str] = []
        self.static_rule_warnings: List[str] = []
        self._validate_all_rules()

    def _dict_section(self, key: str) -> Dict[str, Any]:
        val = self.mapping_cfg.get(key)
        return val if isinstance(val, dict) else {}

    def _normalize_rule(self, rule: Any) -> Optional[Dict[str, Any]]:
        if isinstance(rule, str):
            return {"target_uid": rule}
        if isinstance(rule, dict):
            return rule
        return None

    def _resolve_rule_to_target(
        self, rule_raw: Any, rule_label: str
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str], bool]:
        """Resolve a mapping rule to a verified live target datasource."""
        rule = self._normalize_rule(rule_raw)
        if rule is None:
            return None, "Invalid mapping rule for %s (expected string or object)" % rule_label, False

        allow_type_change = bool(
            rule.get("allow_type_change", self.allow_type_change_global)
        )
        t_uid = str(rule.get("target_uid") or "").strip()
        t_name = str(rule.get("target_name") or "").strip()
        t_type = str(rule.get("target_type") or "").strip()

        target_ds: Optional[Dict[str, Any]] = None
        if t_uid:
            target_ds = self.tgt_by_uid.get(t_uid)
            if target_ds is None:
                return (
                    None,
                    "Mapping %s references target_uid=%r which does not exist in target Grafana"
                    % (rule_label, t_uid),
                    allow_type_change,
                )
            if t_name and target_ds.get("name") != t_name:
                return (
                    None,
                    "Mapping %s target_uid=%r has target_name=%r, but live target name is %r"
                    % (rule_label, t_uid, t_name, target_ds.get("name")),
                    allow_type_change,
                )
            if t_type and target_ds.get("type") != t_type:
                return (
                    None,
                    "Mapping %s target_uid=%r has target_type=%r, but live target type is %r"
                    % (rule_label, t_uid, t_type, target_ds.get("type")),
                    allow_type_change,
                )
        elif t_name:
            matches = self.tgt_by_name.get(t_name, [])
            if t_type:
                matches = [m for m in matches if m.get("type") == t_type]
            if not matches:
                return (
                    None,
                    "Mapping %s references target_name=%r (type=%r) which does not exist in target Grafana"
                    % (rule_label, t_name, t_type or "*"),
                    allow_type_change,
                )
            if len(matches) > 1:
                return (
                    None,
                    "Mapping %s target_name=%r is ambiguous on target (%d matches); specify target_uid"
                    % (rule_label, t_name, len(matches)),
                    allow_type_change,
                )
            target_ds = matches[0]
        else:
            return (
                None,
                "Mapping %s must specify target_uid (recommended) or target_name" % rule_label,
                allow_type_change,
            )

        return target_ds, None, allow_type_change

    def _validate_all_rules(self) -> None:
        sections = [
            ("by_uid", self.by_uid_rules),
            ("by_name", self.by_name_rules),
            ("by_input", self.by_input_rules),
            ("by_type", self.by_type_rules),
        ]
        for sec_name, table in sections:
            for k, v in table.items():
                tgt, err, _allow = self._resolve_rule_to_target(v, "%s.%s" % (sec_name, k))
                if err:
                    self.static_rule_errors.append(err)
                elif tgt and sec_name == "by_type" and k == "prometheus" and tgt.get("type") != "prometheus":
                    self.static_rule_warnings.append(
                        "by_type.prometheus maps to target type %r instead of 'prometheus'; "
                        "prefer target 'prometheus' datasource pointing at VictoriaMetrics to preserve PromQL semantics."
                        % tgt.get("type")
                    )
        if self.default_source_target is not None:
            _tgt, err, _allow = self._resolve_rule_to_target(
                self.default_source_target, "default_source_target"
            )
            if err:
                self.static_rule_errors.append(err)

    def _validate_type_compat(
        self,
        source_type: str,
        target_ds: Dict[str, Any],
        allow_type_change: bool,
        context_label: str,
    ) -> Tuple[Optional[str], Optional[str]]:
        """Returns (error, warning)."""
        t_type = str(target_ds.get("type") or "")
        if source_type and t_type and source_type != t_type:
            if not allow_type_change:
                extra = ""
                if source_type == "prometheus":
                    extra = (
                        " (Prefer mapping to a target 'prometheus' type datasource pointing at VictoriaMetrics "
                        "to preserve PromQL frontend semantics; set allow_type_change=true only if intentional.)"
                    )
                return (
                    "Datasource type mismatch at %s: source type=%r -> target uid=%r type=%r%s"
                    % (context_label, source_type, target_ds.get("uid"), t_type, extra),
                    None,
                )
            return (
                None,
                "Type changed at %s (allow_type_change=true): %r -> %r (target uid=%r)"
                % (context_label, source_type, t_type, target_ds.get("uid")),
            )
        return None, None

    def resolve_source_ds_to_target(
        self, source_ds: Dict[str, Any], context_label: str
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
        """Map a known source datasource dict to a verified target datasource dict.
        Returns (target_ds, error, warning)."""
        s_uid = str(source_ds.get("uid") or "")
        s_name = str(source_ds.get("name") or "")
        s_type = str(source_ds.get("type") or "")

        chosen_rule: Optional[Tuple[str, Any]] = None
        if s_uid and s_uid in self.by_uid_rules:
            chosen_rule = ("by_uid.%s" % s_uid, self.by_uid_rules[s_uid])
        elif s_name and s_name in self.by_name_rules:
            chosen_rule = ("by_name.%s" % s_name, self.by_name_rules[s_name])
        elif source_ds.get("isDefault") and self.default_source_target is not None:
            chosen_rule = ("default_source_target", self.default_source_target)
        elif s_type and s_type in self.by_type_rules:
            chosen_rule = ("by_type.%s" % s_type, self.by_type_rules[s_type])

        if chosen_rule is not None:
            rule_label, rule_raw = chosen_rule
            tgt, err, allow_tc = self._resolve_rule_to_target(rule_raw, rule_label)
            if err or tgt is None:
                return None, err or "Unresolved rule %s" % rule_label, None
            type_err, type_warn = self._validate_type_compat(
                s_type, tgt, allow_tc, context_label
            )
            if type_err:
                return None, type_err, None
            return tgt, None, type_warn

        # Optional exact UID+type passthrough
        if self.allow_exact_uid_passthrough and s_uid and s_uid in self.tgt_by_uid:
            tgt = self.tgt_by_uid[s_uid]
            if not s_type or tgt.get("type") == s_type:
                return (
                    tgt,
                    None,
                    "Matched source datasource %r (%s) to target by exact UID+type passthrough"
                    % (s_name, s_uid),
                )

        return (
            None,
            "Unmapped source datasource at %s: name=%r uid=%r type=%r. "
            "Add an entry to datasource-mapping.json under by_uid[%r] or by_name[%r]."
            % (context_label, s_name, s_uid, s_type, s_uid or s_name, s_name or s_uid),
            None,
        )

    def resolve_implicit_default(
        self, context_label: str
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
        if len(self.src_defaults) == 1:
            return self.resolve_source_ds_to_target(
                self.src_defaults[0], "%s (implicit source default)" % context_label
            )
        if len(self.src_defaults) > 1:
            return (
                None,
                "Ambiguous source default datasource at %s (%d source datasources marked isDefault=true)"
                % (context_label, len(self.src_defaults)),
                None,
            )
        if self.default_source_target is not None:
            tgt, err, _allow = self._resolve_rule_to_target(
                self.default_source_target, "default_source_target"
            )
            if err or tgt is None:
                return None, err, None
            return (
                tgt,
                None,
                "Source has no isDefault datasource; resolved implicit default at %s via default_source_target -> %r"
                % (context_label, tgt.get("uid")),
            )
        return (
            None,
            "Unresolved implicit default datasource at %s: source Grafana has no isDefault datasource "
            "and datasource-mapping.json has no default_source_target."
            % context_label,
            None,
        )

    def resolve_input_placeholder(
        self,
        placeholder_name: str,
        declared_inputs: Dict[str, Dict[str, Any]],
        context_label: str,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[str]]:
        inp = declared_inputs.get(placeholder_name)
        plugin_id = str((inp or {}).get("pluginId") or "").strip()

        chosen_rule: Optional[Tuple[str, Any]] = None
        if placeholder_name in self.by_input_rules:
            chosen_rule = ("by_input.%s" % placeholder_name, self.by_input_rules[placeholder_name])
        elif "${%s}" % placeholder_name in self.by_input_rules:
            key = "${%s}" % placeholder_name
            chosen_rule = ("by_input.%s" % key, self.by_input_rules[key])
        elif plugin_id and plugin_id in self.by_type_rules:
            chosen_rule = ("by_type.%s" % plugin_id, self.by_type_rules[plugin_id])

        if chosen_rule is not None:
            rule_label, rule_raw = chosen_rule
            tgt, err, allow_tc = self._resolve_rule_to_target(rule_raw, rule_label)
            if err or tgt is None:
                return None, err, None
            type_err, type_warn = self._validate_type_compat(
                plugin_id, tgt, allow_tc, context_label
            )
            if type_err:
                return None, type_err, None
            return tgt, None, type_warn

        # If pluginId is declared and target has a single unambiguous datasource of that pluginId
        if plugin_id:
            candidates = self.tgt_by_type.get(plugin_id, [])
            if len(candidates) == 1:
                return (
                    candidates[0],
                    None,
                    "Resolved declared input ${%s} (pluginId=%s) at %s to unique target datasource %r (%s)"
                    % (
                        placeholder_name,
                        plugin_id,
                        context_label,
                        candidates[0].get("name"),
                        candidates[0].get("uid"),
                    ),
                )
            if len(candidates) > 1:
                return (
                    None,
                    "Ambiguous declared input ${%s} (pluginId=%s) at %s: target has %d datasources of type %r; "
                    "add by_input[%r] in datasource-mapping.json."
                    % (placeholder_name, plugin_id, context_label, len(candidates), plugin_id, placeholder_name),
                    None,
                )

        return (
            None,
            "Unresolved datasource input placeholder ${%s} at %s; add by_input[%r] in datasource-mapping.json."
            % (placeholder_name, context_label, placeholder_name),
            None,
        )

    def resolve_ref(
        self,
        ref: Any,
        declared_vars: Dict[str, Dict[str, Any]],
        declared_inputs: Dict[str, Dict[str, Any]],
        context_label: str,
        allow_implicit_default: bool = True,
    ) -> Tuple[Any, Optional[str], Optional[str], Optional[Dict[str, Any]]]:
        """
        Resolve any Grafana datasource ref (string, object, null/empty, variable, built-in).
        Returns (new_ref, error, warning, rewrite_record_or_None).
        """
        # 1. Built-in datasource
        builtin = match_builtin_datasource(ref)
        if builtin is not None:
            # Preserve built-in cleanly (keep object form or original if already valid)
            return builtin, None, None, None

        # 2. Implicit default (None or empty string or empty dict)
        is_empty_ref = (
            ref is None
            or (isinstance(ref, str) and ref.strip() == "")
            or (isinstance(ref, dict) and not str(ref.get("uid") or "").strip() and not str(ref.get("type") or "").strip())
        )
        if is_empty_ref:
            if not allow_implicit_default:
                return ref, None, None, None
            tgt, err, warn = self.resolve_implicit_default(context_label)
            if err or tgt is None:
                return ref, err, warn, None
            new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
            rec = {
                "location": context_label,
                "from": ref,
                "to": new_ref,
                "target_name": tgt["name"],
                "reason": "implicit_source_default",
            }
            return new_ref, None, warn, rec

        # 3. Variable or declared __inputs placeholder (either bare string or object.uid)
        raw_str: Optional[str] = None
        obj_type: str = ""
        if isinstance(ref, str):
            raw_str = ref.strip()
        elif isinstance(ref, dict):
            raw_str = str(ref.get("uid") or "").strip()
            obj_type = str(ref.get("type") or "").strip()
        else:
            return (
                ref,
                "Unsupported datasource ref type %s at %s" % (type(ref).__name__, context_label),
                None,
                None,
            )

        var_name = extract_var_name(raw_str) if raw_str else None
        if var_name is not None:
            # Check declared __inputs first
            if var_name in declared_inputs:
                tgt, err, warn = self.resolve_input_placeholder(
                    var_name, declared_inputs, context_label
                )
                if err or tgt is None:
                    return ref, err, warn, None
                new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
                rec = {
                    "location": context_label,
                    "from": ref,
                    "to": new_ref,
                    "target_name": tgt["name"],
                    "reason": "declared_input_placeholder",
                }
                return new_ref, None, warn, rec

            # Check declared dashboard variables
            if var_name in declared_vars:
                var_obj = declared_vars[var_name]
                var_type = str(var_obj.get("type") or "")
                warn_msg = None
                if var_type != "datasource":
                    warn_msg = (
                        "Datasource ref %r at %s references non-datasource variable %r (type=%r); preserved as-is."
                        % (raw_str, context_label, var_name, var_type)
                    )
                # Preserve variable reference cleanly
                if isinstance(ref, dict):
                    preserved = dict(ref)
                    if var_type == "datasource" and var_obj.get("query"):
                        preserved["type"] = str(var_obj["query"])
                    return preserved, None, warn_msg, None
                return raw_str, None, warn_msg, None

            # Check if user explicitly mapped an undeclared ${DS_...} placeholder in by_input
            if var_name in self.by_input_rules or "${%s}" % var_name in self.by_input_rules:
                tgt, err, warn = self.resolve_input_placeholder(
                    var_name, declared_inputs, context_label
                )
                if err or tgt is None:
                    return ref, err, warn, None
                new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
                rec = {
                    "location": context_label,
                    "from": ref,
                    "to": new_ref,
                    "target_name": tgt["name"],
                    "reason": "explicit_input_mapping",
                }
                return new_ref, None, warn, rec

            return (
                ref,
                "Unresolved variable/placeholder datasource %r at %s (not declared in templating.list or __inputs)"
                % (raw_str, context_label),
                None,
                None,
            )

        # Handle special Grafana 8 string "default"
        if raw_str == "default" and "default" not in self.src_by_uid and "default" not in self.src_by_name:
            tgt, err, warn = self.resolve_implicit_default(context_label)
            if err or tgt is None:
                return ref, err, warn, None
            new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
            rec = {
                "location": context_label,
                "from": ref,
                "to": new_ref,
                "target_name": tgt["name"],
                "reason": "source_default_keyword",
            }
            return new_ref, None, warn, rec

        # 4. Concrete datasource ref (string name/uid, or object {type, uid})
        matched_src: Optional[Dict[str, Any]] = None
        if isinstance(ref, dict):
            uid_val = raw_str or ""
            if uid_val and uid_val in self.src_by_uid:
                matched_src = self.src_by_uid[uid_val]
            elif uid_val and uid_val in self.src_by_name:
                by_n = self.src_by_name[uid_val]
                if len(by_n) == 1:
                    matched_src = by_n[0]
            if matched_src is not None:
                tgt, err, warn = self.resolve_source_ds_to_target(matched_src, context_label)
                if err or tgt is None:
                    return ref, err, warn, None
                # Also validate obj_type if it disagrees with source/target
                if obj_type and obj_type != tgt["type"] and not self.allow_type_change_global:
                    # Already checked against matched_src.type; warn if object had stale type
                    pass
                new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
                rec = {
                    "location": context_label,
                    "from": ref,
                    "to": new_ref,
                    "target_name": tgt["name"],
                    "reason": "mapped_object_ref",
                }
                return new_ref, None, warn, rec

            # Source UID not found in live source inventory (e.g., deleted/imported dashboard ref)
            # Check direct mapping rules by_uid, by_name, or by_type
            direct_rule: Optional[Tuple[str, Any]] = None
            if uid_val in self.by_uid_rules:
                direct_rule = ("by_uid.%s" % uid_val, self.by_uid_rules[uid_val])
            elif uid_val in self.by_name_rules:
                direct_rule = ("by_name.%s" % uid_val, self.by_name_rules[uid_val])
            elif not uid_val and obj_type and obj_type in self.by_type_rules:
                direct_rule = ("by_type.%s" % obj_type, self.by_type_rules[obj_type])

            if direct_rule is not None:
                rlabel, rraw = direct_rule
                tgt, err, allow_tc = self._resolve_rule_to_target(rraw, rlabel)
                if err or tgt is None:
                    return ref, err, None, None
                t_err, t_warn = self._validate_type_compat(
                    obj_type, tgt, allow_tc, context_label
                )
                if t_err:
                    return ref, t_err, None, None
                new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
                rec = {
                    "location": context_label,
                    "from": ref,
                    "to": new_ref,
                    "target_name": tgt["name"],
                    "reason": "mapped_unindexed_object_ref",
                }
                return new_ref, None, t_warn, rec

            return (
                ref,
                "Unresolved datasource object %r at %s (UID not found in source inventory or datasource-mapping.json)"
                % (ref, context_label),
                None,
                None,
            )

        # String ref
        assert raw_str is not None
        uid_match = self.src_by_uid.get(raw_str)
        name_matches = self.src_by_name.get(raw_str, [])
        if uid_match and name_matches and all(m.get("uid") != uid_match.get("uid") for m in name_matches):
            return (
                ref,
                "Ambiguous string datasource ref %r at %s: matches both a source UID and a different source datasource name"
                % (raw_str, context_label),
                None,
                None,
            )
        if len(name_matches) > 1:
            return (
                ref,
                "Ambiguous string datasource ref %r at %s: matches %d source datasources by name"
                % (raw_str, context_label, len(name_matches)),
                None,
                None,
            )
        matched_src = uid_match or (name_matches[0] if len(name_matches) == 1 else None)
        if matched_src is not None:
            tgt, err, warn = self.resolve_source_ds_to_target(matched_src, context_label)
            if err or tgt is None:
                return ref, err, warn, None
            new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
            rec = {
                "location": context_label,
                "from": ref,
                "to": new_ref,
                "target_name": tgt["name"],
                "reason": "mapped_string_ref",
            }
            return new_ref, None, warn, rec

        # Not in source inventory; allow explicit mapping by_name or by_uid
        direct_str_rule: Optional[Tuple[str, Any]] = None
        if raw_str in self.by_name_rules:
            direct_str_rule = ("by_name.%s" % raw_str, self.by_name_rules[raw_str])
        elif raw_str in self.by_uid_rules:
            direct_str_rule = ("by_uid.%s" % raw_str, self.by_uid_rules[raw_str])
        if direct_str_rule is not None:
            rlabel, rraw = direct_str_rule
            tgt, err, _allow_tc = self._resolve_rule_to_target(rraw, rlabel)
            if err or tgt is None:
                return ref, err, None, None
            new_ref = {"type": tgt["type"], "uid": tgt["uid"]}
            rec = {
                "location": context_label,
                "from": ref,
                "to": new_ref,
                "target_name": tgt["name"],
                "reason": "mapped_unindexed_string_ref",
            }
            return (
                new_ref,
                None,
                "Datasource %r at %s was absent from source inventory; mapped via explicit rule %s"
                % (raw_str, context_label, rlabel),
                rec,
            )

        return (
            ref,
            "Unresolved datasource string %r at %s (not in source inventory and not in datasource-mapping.json)"
            % (raw_str, context_label),
            None,
            None,
        )

    def resolve_datasource_variable(
        self, var_obj: Dict[str, Any], context_label: str
    ) -> Tuple[List[str], List[str], List[Dict[str, Any]]]:
        """Validate & rewrite a templating variable with type == 'datasource' in-place."""
        errors: List[str] = []
        warnings: List[str] = []
        rewrites: List[Dict[str, Any]] = []

        plugin_type = str(var_obj.get("query") or "").strip()
        if not plugin_type:
            errors.append(
                "Datasource variable %s has empty 'query' (plugin type)" % context_label
            )
            return errors, warnings, rewrites

        target_plugin_type = plugin_type
        mapped_type_target: Optional[Dict[str, Any]] = None
        if plugin_type in self.by_type_rules:
            tgt, err, allow_tc = self._resolve_rule_to_target(
                self.by_type_rules[plugin_type], "by_type.%s" % plugin_type
            )
            if err:
                errors.append(err)
                return errors, warnings, rewrites
            if tgt is not None:
                t_err, t_warn = self._validate_type_compat(
                    plugin_type, tgt, allow_tc, context_label
                )
                if t_err:
                    errors.append(t_err)
                    return errors, warnings, rewrites
                if t_warn:
                    warnings.append(t_warn)
                mapped_type_target = tgt
                target_plugin_type = str(tgt.get("type") or plugin_type)
                if target_plugin_type != plugin_type:
                    old_q = var_obj.get("query")
                    var_obj["query"] = target_plugin_type
                    rewrites.append(
                        {
                            "location": "%s.query" % context_label,
                            "from": old_q,
                            "to": target_plugin_type,
                            "reason": "datasource_variable_plugin_type",
                        }
                    )

        candidates = self.tgt_by_type.get(target_plugin_type, [])
        if not candidates:
            errors.append(
                "Datasource variable %s requires target datasource plugin type %r, "
                "but target Grafana has none of that type."
                % (context_label, target_plugin_type)
            )
            return errors, warnings, rewrites

        # Validate regex filter if present
        regex_str = str(var_obj.get("regex") or "").strip()
        matching_candidates = list(candidates)
        regex_evaluated = False
        if regex_str:
            compiled, regex_err = compile_grafana_regex(regex_str)
            if regex_err:
                warnings.append(
                    "Datasource variable %s has regex %r that could not be parsed by Python re (%s); verify manually."
                    % (context_label, regex_str, regex_err)
                )
            elif compiled is not None:
                regex_evaluated = True
                matching_candidates = [
                    c for c in candidates if compiled.search(str(c.get("name") or ""))
                ]
                if not matching_candidates:
                    errors.append(
                        "Datasource variable %s regex %r matches 0 target datasources of type %r (available: %s)."
                        % (
                            context_label,
                            regex_str,
                            target_plugin_type,
                            ", ".join(str(c.get("name")) for c in candidates),
                        )
                    )
                    return errors, warnings, rewrites

        matching_uids = {str(c.get("uid") or "") for c in matching_candidates}

        # Rewrite current selection:
        # Grafana 9.5.3 datasource variable options use source.name for BOTH value and text
        # (verified against v9.5.3 public/app/features/variables/datasource/reducer.ts).
        current = var_obj.get("current")
        if isinstance(current, dict) and current:
            cur_val = current.get("value")
            if isinstance(cur_val, list):
                new_vals: List[str] = []
                new_texts: List[str] = []
                for item in cur_val:
                    s_item = str(item)
                    if s_item in ("$__all", "All", ""):
                        new_vals.append(s_item)
                        new_texts.append(s_item)
                        continue
                    mapped_ds, map_err = self._map_var_selected_value(
                        s_item,
                        target_plugin_type,
                        candidates,
                        matching_uids,
                        regex_evaluated,
                        regex_str,
                    )
                    if map_err or mapped_ds is None:
                        errors.append("%s.current.value[%r]: %s" % (context_label, s_item, map_err))
                    else:
                        new_vals.append(mapped_ds["name"])
                        new_texts.append(mapped_ds["name"])
                if not errors and (new_vals != cur_val or current.get("text") != new_texts):
                    old_cur = copy.deepcopy(current)
                    current["value"] = new_vals
                    current["text"] = new_texts
                    rewrites.append(
                        {
                            "location": "%s.current" % context_label,
                            "from": old_cur,
                            "to": copy.deepcopy(current),
                            "reason": "datasource_variable_current",
                        }
                    )
            elif isinstance(cur_val, str) and cur_val.strip() and cur_val not in ("$__all", "All"):
                mapped_ds, map_err = self._map_var_selected_value(
                    cur_val.strip(),
                    target_plugin_type,
                    candidates,
                    matching_uids,
                    regex_evaluated,
                    regex_str,
                )
                if map_err or mapped_ds is None:
                    errors.append("%s.current.value=%r: %s" % (context_label, cur_val, map_err))
                else:
                    if current.get("value") != mapped_ds["name"] or current.get("text") != mapped_ds["name"]:
                        old_cur = copy.deepcopy(current)
                        current["value"] = mapped_ds["name"]
                        current["text"] = mapped_ds["name"]
                        rewrites.append(
                            {
                                "location": "%s.current" % context_label,
                                "from": old_cur,
                                "to": copy.deepcopy(current),
                                "reason": "datasource_variable_current",
                            }
                        )

        # Clear stale pre-populated options so Grafana 9.5.3 populates live target options
        if isinstance(var_obj.get("options"), list) and var_obj["options"]:
            var_obj["options"] = []
            warnings.append(
                "Cleared stale static options[] on datasource variable %s so Grafana 9.5.3 populates live target options."
                % context_label
            )

        return errors, warnings, rewrites

    def _map_var_selected_value(
        self,
        selected: str,
        target_plugin_type: str,
        candidates: List[Dict[str, Any]],
        matching_uids: Set[str],
        regex_evaluated: bool,
        regex_str: str,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        def _check_type_and_regex(
            tgt: Dict[str, Any],
        ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            if tgt.get("type") != target_plugin_type:
                return (
                    None,
                    "Mapped target datasource %r (uid=%r) has type %r, incompatible with variable plugin type %r"
                    % (tgt.get("name"), tgt.get("uid"), tgt.get("type"), target_plugin_type),
                )
            if regex_evaluated and str(tgt.get("uid") or "") not in matching_uids:
                return (
                    None,
                    "Mapped target datasource %r (uid=%r) does not satisfy variable regex %r; "
                    "update the variable regex or datasource-mapping.json (no silent fallback)."
                    % (tgt.get("name"), tgt.get("uid"), regex_str),
                )
            return tgt, None

        # 1. Special "default" -> resolve source default explicitly (never bind to unrelated target default)
        if selected == "default":
            tgt, err, _w = self.resolve_implicit_default("datasource variable 'default'")
            if err or tgt is None:
                return None, err or "Could not resolve 'default' for datasource variable"
            return _check_type_and_regex(tgt)

        # 2. Match known source datasource and map
        src_ds = self.src_by_uid.get(selected)
        if src_ds is None:
            by_n = self.src_by_name.get(selected, [])
            if len(by_n) == 1:
                src_ds = by_n[0]
            elif len(by_n) > 1:
                return (
                    None,
                    "Ambiguous source datasource name %r in datasource variable (%d matches)"
                    % (selected, len(by_n)),
                )
        if src_ds is not None:
            tgt, err, _w = self.resolve_source_ds_to_target(src_ds, "datasource variable")
            if err or tgt is None:
                return None, err
            return _check_type_and_regex(tgt)

        # 3. Explicit direct mapping rule (handles historical/deleted source names/UIDs)
        for table_name, table in (("by_uid", self.by_uid_rules), ("by_name", self.by_name_rules)):
            if selected in table:
                tgt, err, _allow = self._resolve_rule_to_target(
                    table[selected], "%s.%s" % (table_name, selected)
                )
                if err or tgt is None:
                    return None, err
                return _check_type_and_regex(tgt)

        # 4. Already a valid target UID or unique target name of the right plugin type
        if selected in self.tgt_by_uid and self.tgt_by_uid[selected].get("type") == target_plugin_type:
            return _check_type_and_regex(self.tgt_by_uid[selected])
        tgt_by_name_matches = [c for c in candidates if c.get("name") == selected]
        if len(tgt_by_name_matches) == 1:
            return _check_type_and_regex(tgt_by_name_matches[0])

        # 5. Unknown historical selection -> block clearly instead of falling back to unrelated target
        return (
            None,
            "Unknown/unmapped selected value %r in datasource variable (type=%r). "
            "Add an explicit mapping under by_name[%r] or by_uid[%r] in datasource-mapping.json."
            % (selected, target_plugin_type, selected, selected),
        )


def transform_dashboard(
    raw_source_doc: Dict[str, Any],
    target_uid: str,
    resolver: DatasourceResolver,
    legacy_alert_policy: str,
    library_panel_policy: str,
) -> Dict[str, Any]:
    """
    Transform a raw source GET /api/dashboards/uid/{uid} payload for Grafana 9.5.3.
    Returns dict with keys:
      ok: bool
      transformed_dashboard: Optional[dict]
      block_reasons: List[str]
      warnings: List[str]
      rewrites: List[dict]
      stripped_alerts: List[dict]
      library_panels: List[dict]
    """
    src_dash = raw_source_doc.get("dashboard")
    if not isinstance(src_dash, dict):
        return {
            "ok": False,
            "transformed_dashboard": None,
            "block_reasons": ["Source response missing 'dashboard' JSON object"],
            "warnings": [],
            "rewrites": [],
            "stripped_alerts": [],
            "library_panels": [],
        }

    dash = copy.deepcopy(src_dash)
    block_reasons: List[str] = []
    warnings: List[str] = []
    rewrites: List[Dict[str, Any]] = []
    stripped_alerts: List[Dict[str, Any]] = []
    library_panels: List[Dict[str, Any]] = []

    # 1. Collect declared __inputs (type == "datasource")
    declared_inputs: Dict[str, Dict[str, Any]] = {}
    raw_inputs = dash.get("__inputs")
    if isinstance(raw_inputs, list):
        for inp in raw_inputs:
            if isinstance(inp, dict) and inp.get("type") == "datasource" and inp.get("name"):
                declared_inputs[str(inp["name"])] = inp

    # 2. Collect templating variables and process type == "datasource" variables first
    templating = dash.get("templating")
    declared_vars: Dict[str, Dict[str, Any]] = {}
    if isinstance(templating, dict) and isinstance(templating.get("list"), list):
        for idx, var in enumerate(templating["list"]):
            if not isinstance(var, dict):
                continue
            vname = str(var.get("name") or "")
            if vname:
                declared_vars[vname] = var
            if var.get("type") == "datasource":
                errs, warns, rws = resolver.resolve_datasource_variable(
                    var, "templating.list[%d](%s)" % (idx, vname or "unnamed")
                )
                block_reasons.extend(errs)
                warnings.extend(warns)
                rewrites.extend(rws)

        # Now process query / adhoc template variables' datasource refs
        for idx, var in enumerate(templating["list"]):
            if not isinstance(var, dict):
                continue
            vtype = str(var.get("type") or "")
            vname = str(var.get("name") or "unnamed")
            if vtype in ("query", "adhoc") or "datasource" in var:
                if vtype == "datasource":
                    continue
                allow_implicit = vtype in ("query", "adhoc")
                new_ref, err, warn, rw = resolver.resolve_ref(
                    var.get("datasource"),
                    declared_vars,
                    declared_inputs,
                    "templating.list[%d](%s).datasource" % (idx, vname),
                    allow_implicit_default=allow_implicit,
                )
                if err:
                    block_reasons.append(err)
                else:
                    if new_ref is not None or "datasource" in var:
                        var["datasource"] = new_ref
                if warn:
                    warnings.append(warn)
                if rw:
                    rewrites.append(rw)

    # 3. Process annotations.list[]
    annotations = dash.get("annotations")
    if isinstance(annotations, dict) and isinstance(annotations.get("list"), list):
        for idx, ann in enumerate(annotations["list"]):
            if not isinstance(ann, dict):
                continue
            ann_name = str(ann.get("name") or "ann_%d" % idx)
            is_builtin_ann = (
                ann.get("builtIn") == 1
                or (
                    ann_name == "Annotations & Alerts"
                    and ann.get("datasource") in (None, "", "-- Grafana --", "grafana")
                )
            )
            if is_builtin_ann:
                if ann.get("datasource") in ("-- Grafana --", "grafana"):
                    ann["datasource"] = {"type": "grafana", "uid": "-- Grafana --"}
                continue
            new_ref, err, warn, rw = resolver.resolve_ref(
                ann.get("datasource"),
                declared_vars,
                declared_inputs,
                "annotations.list[%d](%s).datasource" % (idx, ann_name),
                allow_implicit_default=True,
            )
            if err:
                block_reasons.append(err)
            else:
                ann["datasource"] = new_ref
            if warn:
                warnings.append(warn)
            if rw:
                rewrites.append(rw)

    # 4. Recursive panel processor (handles collapsed row.panels[] and legacy rows[])
    def process_panel_list(panels: List[Any], path_prefix: str) -> None:
        for idx, panel in enumerate(panels):
            if not isinstance(panel, dict):
                continue
            pid = panel.get("id")
            ptitle = str(panel.get("title") or "")
            ptype = str(panel.get("type") or "")
            ploc = "%s[%d](id=%s,title=%r)" % (path_prefix, idx, pid, ptitle)

            # Library panels check
            if "libraryPanel" in panel and panel.get("libraryPanel") is not None:
                lp = panel.get("libraryPanel")
                lp_info = {
                    "location": ploc,
                    "panel_id": pid,
                    "panel_title": ptitle,
                    "library_uid": lp.get("uid") if isinstance(lp, dict) else str(lp),
                    "library_name": lp.get("name") if isinstance(lp, dict) else "",
                }
                library_panels.append(lp_info)
                if library_panel_policy == "block":
                    block_reasons.append(
                        "Unsupported libraryPanel at %s (uid=%r, name=%r): library elements are not migrated "
                        "and must not silently bind unrelated target library content. "
                        "Recreate library element manually or opt in to LIBRARY_PANEL_POLICY=unlink if expanded JSON is complete."
                        % (ploc, lp_info["library_uid"], lp_info["library_name"])
                    )
                elif library_panel_policy == "unlink":
                    # Only safe to unlink if Grafana 8 expanded the panel's own type/model
                    if ptype and ptype != "library-panel-ref":
                        panel.pop("libraryPanel", None)
                        warnings.append(
                            "Unlinked libraryPanel at %s (uid=%r, name=%r) into standalone panel (LIBRARY_PANEL_POLICY=unlink)."
                            % (ploc, lp_info["library_uid"], lp_info["library_name"])
                        )
                    else:
                        block_reasons.append(
                            "Cannot unlink libraryPanel at %s (uid=%r): expanded panel definition missing."
                            % (ploc, lp_info["library_uid"])
                        )

            # Legacy embedded panel alert check
            if "alert" in panel and panel.get("alert") is not None:
                alert_obj = panel.get("alert")
                alert_name = (
                    str(alert_obj.get("name") or "")
                    if isinstance(alert_obj, dict)
                    else ""
                )
                alert_info = {
                    "location": ploc,
                    "panel_id": pid,
                    "panel_title": ptitle,
                    "alert_name": alert_name,
                }
                stripped_alerts.append(alert_info)
                if legacy_alert_policy == "block":
                    block_reasons.append(
                        "Embedded Grafana 8 legacy alert found at %s (alert=%r): legacy panel alerts are not migrated to "
                        "Grafana 9.5.3 Unified Alerting. Retain original in backup and either migrate alert separately "
                        "or re-run with --legacy-alerts=strip to migrate dashboard panels without alert rules."
                        % (ploc, alert_name or ptitle)
                    )
                elif legacy_alert_policy == "strip":
                    panel.pop("alert", None)
                    warnings.append(
                        "Stripped embedded legacy alert at %s (alert=%r); original preserved in source backup."
                        % (ploc, alert_name or ptitle)
                    )

            # Datasource resolution for panel and its targets
            targets = panel.get("targets")
            has_targets = isinstance(targets, list) and len(targets) > 0
            has_ds_key = "datasource" in panel
            is_non_query = ptype in NON_QUERY_PANEL_TYPES and not has_targets

            panel_resolved_ds: Any = None
            panel_is_mixed = False
            panel_is_dashboard_ds = False

            if not is_non_query and (has_targets or (has_ds_key and panel.get("datasource") is not None)):
                new_p_ds, err, warn, rw = resolver.resolve_ref(
                    panel.get("datasource"),
                    declared_vars,
                    declared_inputs,
                    "%s.datasource" % ploc,
                    allow_implicit_default=True,
                )
                if err:
                    block_reasons.append(err)
                else:
                    panel["datasource"] = new_p_ds
                    panel_resolved_ds = new_p_ds
                    if isinstance(new_p_ds, dict):
                        if new_p_ds.get("uid") == "-- Mixed --":
                            panel_is_mixed = True
                        elif new_p_ds.get("uid") == "-- Dashboard --":
                            panel_is_dashboard_ds = True
                if warn:
                    warnings.append(warn)
                if rw:
                    rewrites.append(rw)

            # Process targets[] (never modifying expr / rawSql / query text)
            if has_targets:
                for tidx, target in enumerate(targets):
                    if not isinstance(target, dict):
                        continue
                    tref_id = str(target.get("refId") or tidx)
                    tloc = "%s.targets[%d](refId=%s).datasource" % (ploc, tidx, tref_id)
                    if panel_is_mixed:
                        # Every target in a Mixed panel must resolve independently
                        new_t_ds, err, warn, rw = resolver.resolve_ref(
                            target.get("datasource"),
                            declared_vars,
                            declared_inputs,
                            tloc,
                            allow_implicit_default=True,
                        )
                        if err:
                            block_reasons.append(err)
                        else:
                            target["datasource"] = new_t_ds
                        if warn:
                            warnings.append(warn)
                        if rw:
                            rewrites.append(rw)
                    elif panel_is_dashboard_ds:
                        if target.get("datasource") not in (None, ""):
                            new_t_ds, err, warn, rw = resolver.resolve_ref(
                                target.get("datasource"),
                                declared_vars,
                                declared_inputs,
                                tloc,
                                allow_implicit_default=False,
                            )
                            if err:
                                block_reasons.append(err)
                            else:
                                target["datasource"] = new_t_ds
                            if warn:
                                warnings.append(warn)
                            if rw:
                                rewrites.append(rw)
                    else:
                        if "datasource" in target:
                            t_ds = target.get("datasource")
                            if t_ds is None or t_ds == "":
                                # Explicit null/empty on target: inherit panel's resolved datasource
                                # so Grafana 9 never falls back to target instance default
                                if panel_resolved_ds is not None:
                                    target["datasource"] = copy.deepcopy(panel_resolved_ds)
                                    rewrites.append(
                                        {
                                            "location": tloc,
                                            "from": t_ds,
                                            "to": copy.deepcopy(panel_resolved_ds),
                                            "reason": "inherit_panel_datasource_over_null",
                                        }
                                    )
                            else:
                                new_t_ds, err, warn, rw = resolver.resolve_ref(
                                    t_ds,
                                    declared_vars,
                                    declared_inputs,
                                    tloc,
                                    allow_implicit_default=True,
                                )
                                if err:
                                    block_reasons.append(err)
                                else:
                                    target["datasource"] = new_t_ds
                                if warn:
                                    warnings.append(warn)
                                if rw:
                                    rewrites.append(rw)

            # Recurse into nested collapsed row panels
            if isinstance(panel.get("panels"), list):
                process_panel_list(panel["panels"], "%s.panels" % ploc)

    if isinstance(dash.get("panels"), list):
        process_panel_list(dash["panels"], "panels")
    if isinstance(dash.get("rows"), list):
        for ridx, row in enumerate(dash["rows"]):
            if isinstance(row, dict) and isinstance(row.get("panels"), list):
                process_panel_list(row["panels"], "rows[%d].panels" % ridx)

    # 5. Strip __inputs once resolved (if no errors) so Grafana 9 saves a concrete dashboard
    if declared_inputs and not block_reasons and "__inputs" in dash:
        dash.pop("__inputs", None)

    # 6. Sanitize identity fields for create-only POST
    dash["id"] = None
    dash["uid"] = target_uid
    dash["version"] = 0

    return {
        "ok": len(block_reasons) == 0,
        "transformed_dashboard": dash if len(block_reasons) == 0 else None,
        "block_reasons": block_reasons,
        "warnings": warnings,
        "rewrites": rewrites,
        "stripped_alerts": stripped_alerts,
        "library_panels": library_panels,
    }


# ---------------------------------------------------------------------------
# Folder resolution
# ---------------------------------------------------------------------------


def validate_uid_syntax(uid: str) -> bool:
    if not uid:
        return False
    if uid.lower() == "general":
        return False
    return bool(UID_PATTERN.match(uid))


class FolderPlanner:
    """Resolves source folder destinations on target without creating unnecessary folders."""

    def __init__(
        self,
        source_folders: List[Dict[str, Any]],
        target_folders: List[Dict[str, Any]],
        target_dashboards: List[Dict[str, Any]],
        folder_mapping_cfg: Dict[str, Any],
    ) -> None:
        self.cfg = folder_mapping_cfg or {}
        self.default_strategy = str(self.cfg.get("default_strategy") or "preserve").strip().lower()
        self.auto_match_by_title = bool(self.cfg.get("auto_match_by_title", True))
        self.mappings: Dict[str, Any] = (
            self.cfg.get("mappings") if isinstance(self.cfg.get("mappings"), dict) else {}
        )
        self.by_title_mappings: Dict[str, Any] = (
            self.cfg.get("by_title") if isinstance(self.cfg.get("by_title"), dict) else {}
        )

        self.src_folders_by_uid = {f["uid"]: f for f in source_folders if f.get("uid")}
        self.tgt_folders_by_uid = {f["uid"]: f for f in target_folders if f.get("uid")}
        self.tgt_folders_by_title_norm: Dict[str, List[Dict[str, Any]]] = {}
        for f in target_folders:
            t_norm = str(f.get("title") or "").strip().lower()
            if t_norm:
                self.tgt_folders_by_title_norm.setdefault(t_norm, []).append(f)

        self.tgt_dashboard_uids = {
            str(d.get("uid") or "") for d in target_dashboards if d.get("uid")
        }

        # Planned creations keyed by target_uid
        self.planned_creations: Dict[str, Dict[str, Any]] = {}
        # Track normalized titles of planned creations to catch plan collisions
        self.planned_titles_to_uid: Dict[str, str] = {}

    def resolve_folder(
        self, src_folder_uid: str, src_folder_title: str
    ) -> Dict[str, Any]:
        """
        Resolve a source folder to a target destination descriptor:
          ok: bool
          target_uid: str ("" for General)
          target_title: str ("General" for root)
          action: "general" | "use_existing" | "create" | "blocked"
          resolution: detail tag
          warning: Optional[str]
          error: Optional[str]
        """
        src_uid = (src_folder_uid or "").strip()
        src_title = (src_folder_title or "").strip()
        if src_uid and not src_title and src_uid in self.src_folders_by_uid:
            src_title = str(self.src_folders_by_uid[src_uid].get("title") or "")

        # Look up explicit rule by source UID, then by source title
        rule: Any = None
        if src_uid in self.mappings:
            rule = self.mappings[src_uid]
        elif not src_uid and "general" in self.mappings:
            rule = self.mappings["general"]
        elif src_title and src_title in self.by_title_mappings:
            rule = self.by_title_mappings[src_title]

        if rule is not None:
            return self._apply_explicit_rule(rule, src_uid, src_title)

        # Unmapped root General folder -> General
        if not src_uid:
            return {
                "ok": True,
                "target_uid": "",
                "target_title": "General",
                "action": "general",
                "resolution": "root_general",
                "warning": None,
                "error": None,
            }

        # Default strategy for unmapped non-root folder
        if self.default_strategy == "general":
            return {
                "ok": True,
                "target_uid": "",
                "target_title": "General",
                "action": "general",
                "resolution": "default_strategy_general",
                "warning": "Unmapped source folder %r (%s) routed to General per default_strategy=general"
                % (src_title, src_uid),
                "error": None,
            }

        if self.default_strategy == "block":
            return {
                "ok": False,
                "target_uid": "",
                "target_title": "",
                "action": "blocked",
                "resolution": "unmapped_folder_blocked",
                "warning": None,
                "error": "Source folder %r (uid=%s) is unmapped and default_strategy=block"
                % (src_title, src_uid),
            }

        # default_strategy == "preserve"
        return self._resolve_preserve_or_create(src_uid, src_title, explicit_create=False)

    def _apply_explicit_rule(
        self, rule: Any, src_uid: str, src_title: str
    ) -> Dict[str, Any]:
        if isinstance(rule, str):
            r = rule.strip()
            if r == "" or r.lower() == "general":
                return {
                    "ok": True,
                    "target_uid": "",
                    "target_title": "General",
                    "action": "general",
                    "resolution": "mapped_to_general",
                    "warning": None,
                    "error": None,
                }
            # Shorthand string -> must match existing target folder UID
            if r in self.tgt_folders_by_uid:
                tf = self.tgt_folders_by_uid[r]
                return {
                    "ok": True,
                    "target_uid": r,
                    "target_title": tf["title"],
                    "action": "use_existing",
                    "resolution": "mapped_existing_uid",
                    "warning": None,
                    "error": None,
                }
            return {
                "ok": False,
                "target_uid": r,
                "target_title": "",
                "action": "blocked",
                "resolution": "mapped_target_folder_missing",
                "warning": None,
                "error": "Folder mapping for %r (%s) points to target_uid=%r which does not exist on target "
                "(use mode='create' with target_title to create it)."
                % (src_title, src_uid or "General", r),
            }

        if not isinstance(rule, dict):
            return {
                "ok": False,
                "target_uid": "",
                "target_title": "",
                "action": "blocked",
                "resolution": "invalid_folder_rule",
                "warning": None,
                "error": "Invalid folder mapping entry for %r (%s)" % (src_title, src_uid),
            }

        mode = str(rule.get("mode") or "existing").strip().lower()
        if mode == "general":
            return {
                "ok": True,
                "target_uid": "",
                "target_title": "General",
                "action": "general",
                "resolution": "mapped_mode_general",
                "warning": None,
                "error": None,
            }

        t_uid = str(rule.get("target_uid") or "").strip()
        t_title = str(rule.get("target_title") or "").strip()

        if mode == "existing":
            if not t_uid:
                return {
                    "ok": False,
                    "target_uid": "",
                    "target_title": "",
                    "action": "blocked",
                    "resolution": "missing_target_uid",
                    "warning": None,
                    "error": "Folder mapping mode='existing' for %r requires target_uid" % (src_uid or src_title),
                }
            if t_uid not in self.tgt_folders_by_uid:
                return {
                    "ok": False,
                    "target_uid": t_uid,
                    "target_title": "",
                    "action": "blocked",
                    "resolution": "existing_target_folder_not_found",
                    "warning": None,
                    "error": "Target folder target_uid=%r does not exist (mode='existing')" % t_uid,
                }
            tf = self.tgt_folders_by_uid[t_uid]
            warn = None
            if t_title and tf["title"] != t_title:
                warn = (
                    "Target folder uid=%r title is %r (mapping expected %r)"
                    % (t_uid, tf["title"], t_title)
                )
            return {
                "ok": True,
                "target_uid": t_uid,
                "target_title": tf["title"],
                "action": "use_existing",
                "resolution": "mapped_mode_existing",
                "warning": warn,
                "error": None,
            }

        if mode == "create":
            desired_uid = t_uid or src_uid
            desired_title = t_title or src_title
            return self._resolve_preserve_or_create(
                desired_uid, desired_title, explicit_create=True
            )

        return {
            "ok": False,
            "target_uid": "",
            "target_title": "",
            "action": "blocked",
            "resolution": "unsupported_folder_mode",
            "warning": None,
            "error": "Unsupported folder mapping mode %r (expected existing|create|general)" % mode,
        }

    def _resolve_preserve_or_create(
        self, desired_uid: str, desired_title: str, explicit_create: bool
    ) -> Dict[str, Any]:
        # 1. Existing target folder with same UID -> reuse idempotently
        if desired_uid and desired_uid in self.tgt_folders_by_uid:
            tf = self.tgt_folders_by_uid[desired_uid]
            warn = None
            if desired_title and tf["title"] != desired_title:
                warn = (
                    "Reusing existing target folder uid=%r whose title is %r (planned title was %r)"
                    % (desired_uid, tf["title"], desired_title)
                )
            return {
                "ok": True,
                "target_uid": desired_uid,
                "target_title": tf["title"],
                "action": "use_existing",
                "resolution": "existing_target_uid",
                "warning": warn,
                "error": None,
            }

        # 2. Global UID collision: desired folder UID already taken by a target dashboard!
        if desired_uid and desired_uid in self.tgt_dashboard_uids:
            return {
                "ok": False,
                "target_uid": desired_uid,
                "target_title": desired_title,
                "action": "blocked",
                "resolution": "folder_uid_collides_with_target_dashboard",
                "warning": None,
                "error": "Cannot create folder uid=%r (%r): a dashboard with the same UID already exists on target. "
                "Map this folder to a different target_uid in folder-mapping.json."
                % (desired_uid, desired_title),
            }

        if not desired_title:
            return {
                "ok": False,
                "target_uid": desired_uid,
                "target_title": "",
                "action": "blocked",
                "resolution": "missing_folder_title",
                "warning": None,
                "error": "Cannot infer folder title for source folder uid=%r; specify target_title in folder-mapping.json."
                % desired_uid,
            }

        # 3. Check existing target folder by title (Grafana requires unique folder titles per org)
        norm_title = desired_title.strip().lower()
        same_title_folders = self.tgt_folders_by_title_norm.get(norm_title, [])
        if same_title_folders:
            if not explicit_create and self.auto_match_by_title and len(same_title_folders) == 1:
                tf = same_title_folders[0]
                return {
                    "ok": True,
                    "target_uid": tf["uid"],
                    "target_title": tf["title"],
                    "action": "use_existing",
                    "resolution": "inferred_existing_by_title",
                    "warning": (
                        "Target already has folder titled %r with uid=%r (source uid=%r); "
                        "reusing existing target folder to avoid duplicate-title conflict."
                        % (tf["title"], tf["uid"], desired_uid)
                    ),
                    "error": None,
                }
            return {
                "ok": False,
                "target_uid": desired_uid,
                "target_title": desired_title,
                "action": "blocked",
                "resolution": "folder_title_conflict_on_target",
                "warning": None,
                "error": "Cannot create folder uid=%r title=%r: target already has folder(s) with that title (%s). "
                "Map explicitly with mode='existing' or choose a distinct target_title."
                % (
                    desired_uid,
                    desired_title,
                    ", ".join("%s (%s)" % (f["title"], f["uid"]) for f in same_title_folders),
                ),
            }

        # 4. Validate desired UID syntax (or safely infer UID from title if missing)
        if desired_uid and not validate_uid_syntax(desired_uid):
            return {
                "ok": False,
                "target_uid": desired_uid,
                "target_title": desired_title,
                "action": "blocked",
                "resolution": "invalid_folder_uid",
                "warning": None,
                "error": "Folder UID %r is invalid for Grafana (must match [A-Za-z0-9_-]{1,40} and not be 'general')."
                % desired_uid,
            }
        if not desired_uid:
            slug = re.sub(r"[^A-Za-z0-9_-]+", "-", desired_title.strip().lower()).strip("-")
            digest = hashlib.sha256(desired_title.encode("utf-8")).hexdigest()[:8]
            desired_uid = ("%s-%s" % (slug[:28] or "folder", digest))[:40]

        # 5. Check plan-internal collisions among planned new folders
        if desired_uid in self.planned_creations:
            prev = self.planned_creations[desired_uid]
            if prev["title"].strip().lower() != norm_title:
                return {
                    "ok": False,
                    "target_uid": desired_uid,
                    "target_title": desired_title,
                    "action": "blocked",
                    "resolution": "plan_folder_uid_collision",
                    "warning": None,
                    "error": "Plan collision: folder uid=%r requested with conflicting titles %r and %r."
                    % (desired_uid, prev["title"], desired_title),
                }
        if norm_title in self.planned_titles_to_uid:
            other_uid = self.planned_titles_to_uid[norm_title]
            if other_uid != desired_uid:
                return {
                    "ok": False,
                    "target_uid": desired_uid,
                    "target_title": desired_title,
                    "action": "blocked",
                    "resolution": "plan_folder_title_collision",
                    "warning": None,
                    "error": "Plan collision: folder title=%r requested with conflicting UIDs %r and %r."
                    % (desired_title, other_uid, desired_uid),
                }

        self.planned_creations[desired_uid] = {
            "uid": desired_uid,
            "title": desired_title,
            "needed_by_dashboards": [],
        }
        self.planned_titles_to_uid[norm_title] = desired_uid

        return {
            "ok": True,
            "target_uid": desired_uid,
            "target_title": desired_title,
            "action": "create",
            "resolution": "plan_create_folder",
            "warning": None,
            "error": None,
        }


# ---------------------------------------------------------------------------
# Content comparison & normalization (for idempotent rerun & verification)
# ---------------------------------------------------------------------------


def extract_dashboard_bindings(dash: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized datasource refs and query expressions for comparison/verification."""
    bindings: List[Dict[str, Any]] = []
    queries: List[Dict[str, Any]] = []
    ds_vars: List[Dict[str, Any]] = []

    templating = dash.get("templating")
    if isinstance(templating, dict) and isinstance(templating.get("list"), list):
        for var in templating["list"]:
            if not isinstance(var, dict):
                continue
            vname = str(var.get("name") or "")
            vtype = str(var.get("type") or "")
            if vtype == "datasource":
                cur = var.get("current") if isinstance(var.get("current"), dict) else {}
                ds_vars.append(
                    {
                        "name": vname,
                        "query": var.get("query"),
                        "regex": var.get("regex", ""),
                        "current_value": cur.get("value"),
                    }
                )
            elif vtype in ("query", "adhoc") or "datasource" in var:
                bindings.append(
                    {
                        "scope": "templating:%s" % vname,
                        "datasource": normalize_ds_ref_for_compare(var.get("datasource")),
                    }
                )

    annotations = dash.get("annotations")
    if isinstance(annotations, dict) and isinstance(annotations.get("list"), list):
        for ann in annotations["list"]:
            if not isinstance(ann, dict):
                continue
            bindings.append(
                {
                    "scope": "annotation:%s" % str(ann.get("name") or ""),
                    "datasource": normalize_ds_ref_for_compare(ann.get("datasource")),
                }
            )

    def walk_panels(panels: List[Any], prefix: str) -> None:
        for idx, p in enumerate(panels):
            if not isinstance(p, dict):
                continue
            pid = p.get("id")
            ptype = str(p.get("type") or "")
            loc = "%s[%d](id=%s,type=%s)" % (prefix, idx, pid, ptype)
            if "datasource" in p and p.get("datasource") is not None:
                bindings.append(
                    {
                        "scope": "panel:%s" % loc,
                        "datasource": normalize_ds_ref_for_compare(p.get("datasource")),
                    }
                )
            targets = p.get("targets")
            if isinstance(targets, list):
                for tidx, t in enumerate(targets):
                    if not isinstance(t, dict):
                        continue
                    tref = str(t.get("refId") or tidx)
                    if "datasource" in t and t.get("datasource") is not None:
                        bindings.append(
                            {
                                "scope": "target:%s:%s" % (loc, tref),
                                "datasource": normalize_ds_ref_for_compare(t.get("datasource")),
                            }
                        )
                    q_summary: Dict[str, Any] = {"scope": "%s:%s" % (loc, tref)}
                    for qk in ("expr", "rawSql", "query", "legendFormat"):
                        if qk in t:
                            q_summary[qk] = t.get(qk)
                    queries.append(q_summary)
            if isinstance(p.get("panels"), list):
                walk_panels(p["panels"], "%s.panels" % loc)

    if isinstance(dash.get("panels"), list):
        walk_panels(dash["panels"], "panels")
    if isinstance(dash.get("rows"), list):
        for ridx, row in enumerate(dash["rows"]):
            if isinstance(row, dict) and isinstance(row.get("panels"), list):
                walk_panels(row["panels"], "rows[%d].panels" % ridx)

    return {
        "title": str(dash.get("title") or ""),
        "uid": str(dash.get("uid") or ""),
        "panel_count": count_panels_recursive(dash),
        "bindings": bindings,
        "queries": queries,
        "datasource_vars": ds_vars,
    }


def count_panels_recursive(dash: Dict[str, Any]) -> int:
    total = 0

    def walk(panels: List[Any]) -> None:
        nonlocal total
        for p in panels:
            if not isinstance(p, dict):
                continue
            total += 1
            if isinstance(p.get("panels"), list):
                walk(p["panels"])

    if isinstance(dash.get("panels"), list):
        walk(dash["panels"])
    if isinstance(dash.get("rows"), list):
        for r in dash["rows"]:
            if isinstance(r, dict) and isinstance(r.get("panels"), list):
                walk(r["panels"])
    return total


def normalize_ds_ref_for_compare(ref: Any) -> Any:
    builtin = match_builtin_datasource(ref)
    if builtin is not None:
        return builtin
    if isinstance(ref, dict):
        out: Dict[str, Any] = {}
        if "type" in ref and ref["type"] is not None:
            out["type"] = str(ref["type"])
        if "uid" in ref and ref["uid"] is not None:
            out["uid"] = str(ref["uid"])
        return out
    return ref


def compare_planned_vs_live_target(
    planned_dash: Dict[str, Any],
    expected_folder_uid: str,
    live_doc: Dict[str, Any],
    live_target_ds_by_uid: Dict[str, Dict[str, Any]],
    allow_valid_string_refs: bool = False,
) -> List[str]:
    """Return list of mismatch descriptions (empty list means verified match)."""
    diffs: List[str] = []
    live_dash = live_doc.get("dashboard")
    live_meta = live_doc.get("meta")
    if not isinstance(live_dash, dict) or not isinstance(live_meta, dict):
        return ["Live target response missing dashboard/meta object"]

    expected_uid = str(planned_dash.get("uid") or "")
    live_uid = str(live_dash.get("uid") or "")
    if live_uid != expected_uid:
        diffs.append("UID mismatch: expected=%r live=%r" % (expected_uid, live_uid))

    expected_title = str(planned_dash.get("title") or "")
    live_title = str(live_dash.get("title") or "")
    if live_title != expected_title:
        diffs.append("Title mismatch: expected=%r live=%r" % (expected_title, live_title))

    live_folder_uid = str(live_meta.get("folderUid") or "")
    if int(live_meta.get("folderId") or 0) == 0:
        live_folder_uid = ""
    if live_folder_uid != expected_folder_uid:
        diffs.append(
            "Folder UID mismatch: expected=%r live=%r"
            % (expected_folder_uid or "General", live_folder_uid or "General")
        )

    planned_sig = extract_dashboard_bindings(planned_dash)
    live_sig = extract_dashboard_bindings(live_dash)

    if planned_sig["panel_count"] != live_sig["panel_count"]:
        diffs.append(
            "Panel count mismatch: expected=%d live=%d"
            % (planned_sig["panel_count"], live_sig["panel_count"])
        )

    if planned_sig["queries"] != live_sig["queries"]:
        diffs.append("Query expressions/targets differ between planned and live dashboard")

    if planned_sig["bindings"] != live_sig["bindings"]:
        diffs.append("Datasource bindings differ between planned and live dashboard")

    if planned_sig["datasource_vars"] != live_sig["datasource_vars"]:
        diffs.append("Datasource template variables differ between planned and live dashboard")

    # Verify every concrete datasource ref in live dashboard actually exists on target
    declared_var_names: Set[str] = set()
    templating = live_dash.get("templating")
    if isinstance(templating, dict) and isinstance(templating.get("list"), list):
        for v in templating["list"]:
            if isinstance(v, dict) and v.get("name"):
                declared_var_names.add(str(v["name"]))

    live_names_set: Dict[str, int] = {}
    for _ds in live_target_ds_by_uid.values():
        nm = str(_ds.get("name") or "")
        if nm:
            live_names_set[nm] = live_names_set.get(nm, 0) + 1

    for b in live_sig["bindings"]:
        ref = b["datasource"]
        if match_builtin_datasource(ref) is not None:
            continue
        if isinstance(ref, str):
            vn = extract_var_name(ref)
            if vn and vn in declared_var_names:
                continue
            if allow_valid_string_refs and (
                ref in live_target_ds_by_uid or live_names_set.get(ref, 0) == 1
            ):
                continue
            diffs.append(
                "Live binding at %s uses unnormalized/unresolved string %r" % (b["scope"], ref)
            )
        elif isinstance(ref, dict):
            uid = str(ref.get("uid") or "")
            ds_type = str(ref.get("type") or "")
            vn = extract_var_name(uid)
            if vn and vn in declared_var_names:
                continue
            if uid not in live_target_ds_by_uid:
                diffs.append(
                    "Live binding at %s points to non-existent target datasource uid=%r"
                    % (b["scope"], uid)
                )
            elif ds_type and live_target_ds_by_uid[uid].get("type") != ds_type:
                diffs.append(
                    "Live binding at %s has type=%r but target datasource uid=%r has type=%r"
                    % (b["scope"], ds_type, uid, live_target_ds_by_uid[uid].get("type"))
                )

    return diffs


# ---------------------------------------------------------------------------
# Commands: check, migrate (dry-run / apply), verify
# ---------------------------------------------------------------------------


def cmd_check(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    base_dir = config_path.parent
    cfg, cfg_warnings = load_config(config_path)

    page_size = parse_int(cfg.get("PAGE_SIZE"), DEFAULT_PAGE_SIZE, 1, MAX_SEARCH_LIMIT)
    reports_root = resolve_path_relative_to(base_dir, cfg.get("REPORTS_DIR", "reports"))

    src_client, tgt_client, client_warnings = build_clients(
        cfg, need_source=True, need_target=True, target_read_only=True
    )
    assert src_client is not None and tgt_client is not None

    run_id = make_run_id("check")
    report_dir = reports_root / run_id
    ensure_private_dir(report_dir)

    all_warnings = list(cfg_warnings) + list(client_warnings)

    source_inv = fetch_instance_inventory(src_client, page_size=page_size)
    target_inv = fetch_instance_inventory(tgt_client, page_size=page_size)
    all_warnings.extend(source_inv["warnings"])
    all_warnings.extend(target_inv["warnings"])

    # Check whether target has prometheus-type datasource (recommended for VictoriaMetrics)
    tgt_prom_ds = [d for d in target_inv["datasources"] if d.get("type") == "prometheus"]
    if not tgt_prom_ds:
        all_warnings.append(
            "Target Grafana has no 'prometheus' type datasource. For VictoriaMetrics, configure a "
            "Grafana 'prometheus' datasource pointing at VictoriaMetrics to preserve PromQL frontend semantics."
        )

    # Optionally validate datasource mapping file if present
    ds_map_warnings: List[str] = []
    ds_map_errors: List[str] = []
    ds_map_raw = args.datasource_mapping or cfg.get("DATASOURCE_MAPPING_FILE", "")
    if ds_map_raw:
        ds_map_path = resolve_path_relative_to(base_dir, ds_map_raw)
        if ds_map_path.is_file():
            ds_map_cfg = load_json_mapping_file(ds_map_path, required=True, label="datasource mapping")
            resolver = DatasourceResolver(
                source_inv["datasources"], target_inv["datasources"], ds_map_cfg
            )
            ds_map_errors.extend(resolver.static_rule_errors)
            ds_map_warnings.extend(resolver.static_rule_warnings)
            # Check each source datasource mapping readiness
            for sds in source_inv["datasources"]:
                _t, err, warn = resolver.resolve_source_ds_to_target(
                    sds, "source datasource %r" % sds.get("name")
                )
                if err:
                    ds_map_warnings.append(err)
                if warn:
                    ds_map_warnings.append(warn)
        else:
            ds_map_warnings.append(
                "Datasource mapping file not found yet (%s); create it from datasource-mapping.example.json before migrate."
                % ds_map_path
            )

    report = {
        "tool_version": TOOL_VERSION,
        "command": "check",
        "run_id": run_id,
        "checked_at": utc_now_iso(),
        "source": {
            "url": source_inv["base_url"],
            "version": source_inv["health"].get("version"),
            "database": source_inv["health"].get("database"),
            "org": source_inv["org"],
            "folder_count": len(source_inv["folders"]),
            "dashboard_count": len(source_inv["dashboards"]),
            "datasources": source_inv["datasources"],
            "folders": source_inv["folders"],
        },
        "target": {
            "url": target_inv["base_url"],
            "version": target_inv["health"].get("version"),
            "database": target_inv["health"].get("database"),
            "org": target_inv["org"],
            "folder_count": len(target_inv["folders"]),
            "dashboard_count": len(target_inv["dashboards"]),
            "datasources": target_inv["datasources"],
            "folders": target_inv["folders"],
        },
        "warnings": all_warnings + ds_map_warnings,
        "mapping_errors": ds_map_errors,
    }

    report_json_path = report_dir / "check-report.json"
    summary_path = report_dir / "summary.txt"
    write_private_json(report_json_path, report)

    lines = [
        "=== Grafana 迁移只读预检报告 (check) ===",
        "Run ID: %s" % run_id,
        "时间 (UTC): %s" % report["checked_at"],
        "",
        "[源端 Source]",
        "  URL: %s" % report["source"]["url"],
        "  版本: %s (DB: %s)" % (report["source"]["version"], report["source"]["database"]),
        "  可访问目录数: %d | 可访问面板数(含 provisioned): %d"
        % (report["source"]["folder_count"], report["source"]["dashboard_count"]),
        "  数据源清单:",
    ]
    for ds in source_inv["datasources"]:
        lines.append(
            "    - name=%r | uid=%r | type=%r | isDefault=%s | readOnly=%s"
            % (ds["name"], ds["uid"], ds["type"], ds["isDefault"], ds["readOnly"])
        )
    lines.extend(
        [
            "",
            "[目标端 Target]",
            "  URL: %s" % report["target"]["url"],
            "  版本: %s (DB: %s)" % (report["target"]["version"], report["target"]["database"]),
            "  可访问目录数: %d | 现有面板数(全部受保护): %d"
            % (report["target"]["folder_count"], report["target"]["dashboard_count"]),
            "  数据源清单:",
        ]
    )
    for ds in target_inv["datasources"]:
        lines.append(
            "    - name=%r | uid=%r | type=%r | isDefault=%s | readOnly=%s"
            % (ds["name"], ds["uid"], ds["type"], ds["isDefault"], ds["readOnly"])
        )

    if ds_map_errors:
        lines.append("")
        lines.append("[数据源映射配置错误]")
        for e in ds_map_errors:
            lines.append("  ERROR: %s" % e)
    if report["warnings"]:
        lines.append("")
        lines.append("[提醒与告警]")
        for w in report["warnings"]:
            lines.append("  WARN: %s" % w)
    lines.extend(
        [
            "",
            "报告文件:",
            "  JSON: %s" % report_json_path,
            "  摘要: %s" % summary_path,
        ]
    )
    summary_text = "\n".join(lines) + "\n"
    write_private_text(summary_path, summary_text)
    sys.stdout.write(summary_text)
    return EXIT_PARTIAL_OR_BLOCKED if ds_map_errors else EXIT_OK


def _write_migration_reports(
    report_dir: Path,
    run_id: str,
    mode: str,
    backup_dir: Path,
    plan: Dict[str, Any],
    items: List[Dict[str, Any]],
    folder_results: List[Dict[str, Any]],
    global_warnings: List[str],
) -> Tuple[Path, Path, Path]:
    counts: Dict[str, int] = {}
    for it in items:
        st = it["status"]
        counts[st] = counts.get(st, 0) + 1

    report = {
        "tool_version": TOOL_VERSION,
        "command": "migrate",
        "mode": mode,
        "run_id": run_id,
        "generated_at": utc_now_iso(),
        "backup_dir": str(backup_dir),
        "plan_file": str(backup_dir / "planned" / "plan.json"),
        "source_version": plan.get("source_version"),
        "target_version": plan.get("target_version"),
        "counts": counts,
        "total_dashboards": len(items),
        "folders": folder_results,
        "warnings": global_warnings,
        "dashboards": items,
    }
    json_path = report_dir / "migration-report.json"
    csv_path = report_dir / "migration-report.csv"
    summary_path = report_dir / "summary.txt"

    write_private_json(json_path, report)

    # Write CSV
    csv_rows: List[List[str]] = [
        [
            "source_uid",
            "target_uid",
            "title",
            "source_folder_uid",
            "source_folder_title",
            "target_folder_uid",
            "target_folder_title",
            "source_provisioned",
            "status",
            "rewrites_count",
            "stripped_alerts_count",
            "library_panels_count",
            "reasons",
            "warnings",
        ]
    ]
    for it in items:
        csv_rows.append(
            [
                str(it.get("source_uid") or ""),
                str(it.get("target_uid") or ""),
                str(it.get("title") or ""),
                str(it.get("source_folder_uid") or ""),
                str(it.get("source_folder_title") or "General"),
                str(it.get("target_folder_uid") or ""),
                str(it.get("target_folder_title") or "General"),
                str(it.get("source_provisioned", False)),
                str(it.get("status") or ""),
                str(len(it.get("rewrites") or [])),
                str(len(it.get("stripped_alerts") or [])),
                str(len(it.get("library_panels") or [])),
                " ; ".join(it.get("reasons") or []),
                " ; ".join(it.get("warnings") or []),
            ]
        )
    ensure_private_dir(csv_path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(csv_path), flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerows(csv_rows)
        fh.flush()
        os.fsync(fh.fileno())

    # Write human-readable Chinese summary
    lines = [
        "=== Grafana 仪表盘迁移报告 (%s) ===" % ("APPLY 正式执行" if mode == "apply" else "DRY-RUN 演练，无远程写入"),
        "Run ID: %s" % run_id,
        "时间 (UTC): %s" % report["generated_at"],
        "源版本: %s -> 目标版本: %s" % (plan.get("source_version"), plan.get("target_version")),
        "备份目录: %s" % backup_dir,
        "",
        "[汇总统计] 总计: %d" % len(items),
    ]
    for k in sorted(counts.keys()):
        lines.append("  - %s: %d" % (k, counts[k]))

    if folder_results:
        lines.append("")
        lines.append("[目录处理]")
        for fr in folder_results:
            lines.append(
                "  - uid=%r title=%r status=%s detail=%s"
                % (fr.get("uid"), fr.get("title"), fr.get("status"), fr.get("detail", ""))
            )

    problem_items = [
        it
        for it in items
        if it["status"] not in ("planned", "created", "created_confirmed_after_timeout", "skipped_already_migrated")
    ]
    if problem_items:
        lines.append("")
        lines.append("[阻塞 / 冲突 / 失败项明细 (%d)]" % len(problem_items))
        for it in problem_items:
            lines.append(
                "  * [%s] uid=%r title=%r (folder: %r -> %r)"
                % (
                    it["status"],
                    it["source_uid"],
                    it["title"],
                    it.get("source_folder_title", "General"),
                    it.get("target_folder_title", "General"),
                )
            )
            for r in it.get("reasons") or []:
                lines.append("      原因: %s" % r)

    alert_items = [it for it in items if it.get("stripped_alerts")]
    if alert_items:
        lines.append("")
        lines.append("[含旧版嵌入式告警(panel.alert)的面板 (%d)]" % len(alert_items))
        for it in alert_items:
            lines.append(
                "  - uid=%r title=%r status=%s alerts=%d"
                % (it["source_uid"], it["title"], it["status"], len(it["stripped_alerts"]))
            )

    lp_items = [it for it in items if it.get("library_panels")]
    if lp_items:
        lines.append("")
        lines.append("[含 Library Panel 的面板 (%d)]" % len(lp_items))
        for it in lp_items:
            lines.append(
                "  - uid=%r title=%r status=%s library_panels=%d"
                % (it["source_uid"], it["title"], it["status"], len(it["library_panels"]))
            )

    if global_warnings:
        lines.append("")
        lines.append("[全局告警]")
        for w in global_warnings:
            lines.append("  WARN: %s" % w)

    lines.extend(
        [
            "",
            "输出文件:",
            "  JSON 报告: %s" % json_path,
            "  CSV 报告:  %s" % csv_path,
            "  摘要文件:  %s" % summary_path,
            "  计划清单:  %s" % (backup_dir / "planned" / "plan.json"),
        ]
    )
    summary_text = "\n".join(lines) + "\n"
    write_private_text(summary_path, summary_text)
    return json_path, csv_path, summary_path


def _backup_target_dashboards(
    tgt_client: GrafanaClient,
    target_dashboards: List[Dict[str, Any]],
    collision_uids: Set[str],
    backup_target_scope: str,
    target_dash_dir: Path,
) -> Dict[str, Dict[str, Any]]:
    """
    Back up target dashboard originals.
    Fails safely (raises MigrationError) if any required target dashboard backup fails.
    Returns map uid -> raw GET doc.
    """
    ensure_private_dir(target_dash_dir)
    uids_to_backup: List[str] = []
    if backup_target_scope == "all":
        uids_to_backup = [str(d["uid"]) for d in target_dashboards if d.get("uid")]
    else:
        # "collisions": back up all collisions + any provisioned/VM/VL/vmagent dashboards
        protected_keywords = ("victoriametrics", "victorialogs", "vmagent", "vmalert", "vmauth", "vmselect", "vminsert", "vmstorage")
        seen: Set[str] = set()
        for d in target_dashboards:
            uid = str(d.get("uid") or "")
            if not uid or uid in seen:
                continue
            title_low = str(d.get("title") or "").lower()
            tags_low = " ".join(str(t).lower() for t in (d.get("tags") or []))
            if (
                uid in collision_uids
                or any(k in title_low or k in tags_low or k in uid.lower() for k in protected_keywords)
            ):
                uids_to_backup.append(uid)
                seen.add(uid)
        for uid in sorted(collision_uids):
            if uid and uid not in seen:
                uids_to_backup.append(uid)
                seen.add(uid)

    target_originals: Dict[str, Dict[str, Any]] = {}
    for uid in uids_to_backup:
        doc = tgt_client.get_dashboard_by_uid(uid)
        if doc is None:
            # Dashboard disappeared between search and GET -> abort safely (inventory inconsistent)
            raise MigrationError(
                "Target dashboard uid=%r appeared in /api/search but returned 404 during backup; "
                "aborting due to changing/incomplete target inventory." % uid
            )
        out_path = safe_child_path(target_dash_dir, safe_filename_for_uid(uid))
        write_private_json(out_path, doc)
        if not verify_json_file(out_path):
            raise MigrationError("Failed to verify written target backup file: %s" % out_path)
        target_originals[uid] = doc

    return target_originals


def _build_fresh_plan(
    run_id: str,
    mode: str,
    src_client: GrafanaClient,
    tgt_client: GrafanaClient,
    page_size: int,
    ds_map_cfg: Dict[str, Any],
    folder_map_cfg: Dict[str, Any],
    backup_dir: Path,
    backup_target_scope: str,
    legacy_alert_policy: str,
    library_panel_policy: str,
    only_uids: Optional[Set[str]],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Dict[str, Any]], List[str]]:
    """Fetch inventories, back up source & target originals, resolve folders & transform dashboards."""
    global_warnings: List[str] = []

    src_inv_dir = backup_dir / "source"
    src_dash_dir = src_inv_dir / "dashboards"
    tgt_inv_dir = backup_dir / "target"
    tgt_dash_dir = tgt_inv_dir / "dashboards"
    planned_dir = backup_dir / "planned"
    planned_dash_dir = planned_dir / "dashboards"
    for d in (src_inv_dir, src_dash_dir, tgt_inv_dir, tgt_dash_dir, planned_dir, planned_dash_dir):
        ensure_private_dir(d)

    # 1. Fetch COMPLETE source and target inventories (fails safely if anything fails)
    source_inv = fetch_instance_inventory(src_client, page_size=page_size)
    target_inv = fetch_instance_inventory(tgt_client, page_size=page_size)
    global_warnings.extend(source_inv["warnings"])
    global_warnings.extend(target_inv["warnings"])

    # Save inventories immediately and verify
    inv_files = [
        (src_inv_dir / "datasources.json", source_inv["datasources"]),
        (src_inv_dir / "folders.json", source_inv["folders"]),
        (src_inv_dir / "search_dashboards.json", source_inv["dashboards"]),
        (tgt_inv_dir / "datasources.json", target_inv["datasources"]),
        (tgt_inv_dir / "folders.json", target_inv["folders"]),
        (tgt_inv_dir / "search_dashboards.json", target_inv["dashboards"]),
    ]
    for path, data in inv_files:
        write_private_json(path, data)
        if not verify_json_file(path):
            raise MigrationError("Failed to verify backup inventory file: %s" % path)

    # 2. Initialize datasource resolver & folder planner
    resolver = DatasourceResolver(
        source_inv["datasources"], target_inv["datasources"], ds_map_cfg
    )
    if resolver.static_rule_errors:
        raise MigrationError(
            "Invalid datasource-mapping.json against live target datasources:\n  - "
            + "\n  - ".join(resolver.static_rule_errors)
        )
    global_warnings.extend(resolver.static_rule_warnings)

    folder_planner = FolderPlanner(
        source_inv["folders"],
        target_inv["folders"],
        target_inv["dashboards"],
        folder_map_cfg,
    )

    # Index target dashboards and folders for global UID and title-in-folder collision detection
    tgt_dash_by_uid: Dict[str, Dict[str, Any]] = {
        str(d["uid"]): d for d in target_inv["dashboards"] if d.get("uid")
    }
    tgt_folder_by_uid: Dict[str, Dict[str, Any]] = {
        str(f["uid"]): f for f in target_inv["folders"] if f.get("uid")
    }
    tgt_title_in_folder: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for td in target_inv["dashboards"]:
        f_uid = str(td.get("folderUid") or "")
        if int(td.get("folderId") or 0) == 0:
            f_uid = ""
        t_norm = str(td.get("title") or "").strip().lower()
        tgt_title_in_folder.setdefault((f_uid, t_norm), []).append(td)

    tgt_ds_by_uid = {str(d["uid"]): d for d in target_inv["datasources"] if d.get("uid")}

    # 3. Filter source dashboards if --only-uid given
    source_search_list = source_inv["dashboards"]
    if only_uids is not None:
        source_search_list = [d for d in source_search_list if str(d.get("uid") or "") in only_uids]

    # Pre-identify collision target UIDs for backup
    collision_uids: Set[str] = set()
    for sd in source_search_list:
        uid = str(sd.get("uid") or "")
        if uid in tgt_dash_by_uid:
            collision_uids.add(uid)
    # Also back up any target dashboard whose title matches a source dashboard title
    src_titles_norm = {str(d.get("title") or "").strip().lower() for d in source_search_list}
    for td in target_inv["dashboards"]:
        if str(td.get("title") or "").strip().lower() in src_titles_norm:
            collision_uids.add(str(td.get("uid") or ""))

    # Back up target originals BEFORE planning/applying (fails safely on error)
    target_originals = _backup_target_dashboards(
        tgt_client=tgt_client,
        target_dashboards=target_inv["dashboards"],
        collision_uids=collision_uids,
        backup_target_scope=backup_target_scope,
        target_dash_dir=tgt_dash_dir,
    )

    # 4. Fetch each source dashboard (with per-item error isolation), back up raw JSON, resolve & transform
    plan_items: List[Dict[str, Any]] = []
    planned_payloads: Dict[str, Dict[str, Any]] = {}

    # Track plan-internal collisions
    seen_plan_uids: Dict[str, str] = {}  # target_uid -> first source_uid
    seen_plan_title_in_folder: Dict[Tuple[str, str], str] = {}  # (target_folder_uid, title_norm) -> first source_uid

    for sd in source_search_list:
        src_uid = str(sd.get("uid") or "")
        search_title = str(sd.get("title") or "")
        search_folder_uid = str(sd.get("folderUid") or "")
        if int(sd.get("folderId") or 0) == 0:
            search_folder_uid = ""
        search_folder_title = str(sd.get("folderTitle") or ("General" if not search_folder_uid else ""))

        item: Dict[str, Any] = {
            "source_uid": src_uid,
            "target_uid": src_uid,
            "title": search_title,
            "source_folder_uid": search_folder_uid,
            "source_folder_title": search_folder_title or "General",
            "target_folder_uid": "",
            "target_folder_title": "General",
            "folder_action": "",
            "source_provisioned": False,
            "source_provisioned_external_id": "",
            "source_backup_file": "",
            "planned_payload_file": "",
            "status": "pending",
            "reasons": [],
            "warnings": [],
            "rewrites": [],
            "stripped_alerts": [],
            "library_panels": [],
        }

        if not src_uid:
            item["status"] = "blocked_invalid_source_uid"
            item["reasons"].append("Source search hit missing dashboard UID")
            plan_items.append(item)
            continue

        # Fetch full source dashboard JSON (with meta) — isolated per item
        try:
            raw_src_doc = src_client.get_dashboard_by_uid(src_uid)
        except (HttpRequestError, MigrationError) as exc:
            item["status"] = "failed_source_fetch"
            item["reasons"].append("Failed to fetch source dashboard: %s" % exc)
            plan_items.append(item)
            continue

        if raw_src_doc is None:
            item["status"] = "failed_source_fetch"
            item["reasons"].append("Source dashboard uid=%r returned HTTP 404" % src_uid)
            plan_items.append(item)
            continue

        # Save raw source JSON with meta and verify on disk
        src_backup_path = safe_child_path(src_dash_dir, safe_filename_for_uid(src_uid))
        write_private_json(src_backup_path, raw_src_doc)
        if not verify_json_file(src_backup_path):
            raise MigrationError("Failed to verify source backup file: %s" % src_backup_path)
        item["source_backup_file"] = str(src_backup_path)

        meta = raw_src_doc.get("meta") if isinstance(raw_src_doc.get("meta"), dict) else {}
        dash = raw_src_doc.get("dashboard") if isinstance(raw_src_doc.get("dashboard"), dict) else {}

        # Authoritative metadata from GET dashboard
        title = str(dash.get("title") or search_title)
        item["title"] = title
        meta_folder_id = int(meta.get("folderId") or 0)
        src_folder_uid = str(meta.get("folderUid") or "") if meta_folder_id > 0 else ""
        if not src_folder_uid and search_folder_uid and meta_folder_id != 0:
            src_folder_uid = search_folder_uid
        src_folder_title = (
            str(meta.get("folderTitle") or search_folder_title or "General")
            if src_folder_uid
            else "General"
        )
        item["source_folder_uid"] = src_folder_uid
        item["source_folder_title"] = src_folder_title
        prov_ext = str(meta.get("provisionedExternalId") or "")
        item["source_provisioned"] = bool(meta.get("provisioned") or prov_ext)
        item["source_provisioned_external_id"] = prov_ext

        target_uid = src_uid
        item["target_uid"] = target_uid

        # Validate UID syntax
        if not validate_uid_syntax(target_uid):
            item["status"] = "blocked_invalid_uid"
            item["reasons"].append("Dashboard UID %r is invalid for Grafana" % target_uid)
            plan_items.append(item)
            continue

        # Global UID check: collides with an existing target FOLDER?
        if target_uid in tgt_folder_by_uid:
            item["status"] = "blocked_uid_collides_with_folder"
            item["reasons"].append(
                "Target already has a FOLDER with uid=%r (title=%r); Grafana shares UID namespace between folders and dashboards."
                % (target_uid, tgt_folder_by_uid[target_uid].get("title"))
            )
            plan_items.append(item)
            continue

        # Resolve target folder
        f_res = folder_planner.resolve_folder(src_folder_uid, src_folder_title)
        if f_res.get("warning"):
            item["warnings"].append(f_res["warning"])
        if not f_res["ok"]:
            item["status"] = "blocked_folder"
            item["folder_action"] = "blocked"
            item["reasons"].append(str(f_res.get("error") or "Folder resolution blocked"))
            plan_items.append(item)
            continue

        target_folder_uid = str(f_res["target_uid"])
        target_folder_title = str(f_res["target_title"])
        item["target_folder_uid"] = target_folder_uid
        item["target_folder_title"] = target_folder_title
        item["folder_action"] = str(f_res["action"])

        # Transform dashboard (datasources, alerts, library panels)
        xform = transform_dashboard(
            raw_source_doc=raw_src_doc,
            target_uid=target_uid,
            resolver=resolver,
            legacy_alert_policy=legacy_alert_policy,
            library_panel_policy=library_panel_policy,
        )
        item["warnings"].extend(xform["warnings"])
        item["rewrites"] = xform["rewrites"]
        item["stripped_alerts"] = xform["stripped_alerts"]
        item["library_panels"] = xform["library_panels"]

        # Check if target UID ALREADY EXISTS as a dashboard (protect ALL existing dashboards!)
        if target_uid in tgt_dash_by_uid:
            live_orig = target_originals.get(target_uid)
            if live_orig is None:
                live_orig = tgt_client.get_dashboard_by_uid(target_uid)
                if live_orig is not None:
                    out_p = safe_child_path(tgt_dash_dir, safe_filename_for_uid(target_uid))
                    write_private_json(out_p, live_orig)
                    target_originals[target_uid] = live_orig

            if xform["ok"] and xform["transformed_dashboard"] is not None and live_orig is not None:
                diffs = compare_planned_vs_live_target(
                    xform["transformed_dashboard"],
                    target_folder_uid,
                    live_orig,
                    tgt_ds_by_uid,
                )
                if not diffs:
                    # Also persist planned payload so independent verify can detect later drift!
                    payload_path = safe_child_path(
                        planned_dash_dir, safe_filename_for_uid(target_uid)
                    )
                    write_private_json(payload_path, xform["transformed_dashboard"])
                    if not verify_json_file(payload_path):
                        raise MigrationError(
                            "Failed to verify planned payload file: %s" % payload_path
                        )
                    item["planned_payload_file"] = str(payload_path)
                    item["status"] = "skipped_already_migrated"
                    item["reasons"].append(
                        "Target dashboard uid=%r already exists and matches planned folder, title, bindings, and queries (idempotent skip)."
                        % target_uid
                    )
                else:
                    item["status"] = "skipped_uid_conflict"
                    item["reasons"].append(
                        "Protected existing target dashboard uid=%r differs from planned dashboard (never overwritten): %s"
                        % (target_uid, " | ".join(diffs))
                    )
            else:
                item["status"] = "skipped_uid_conflict"
                item["reasons"].append(
                    "Protected existing target dashboard uid=%r already exists on target (never overwritten)."
                    % target_uid
                )
                if not xform["ok"]:
                    item["reasons"].extend(xform["block_reasons"])
            plan_items.append(item)
            continue

        # Transformation blockers?
        if not xform["ok"] or xform["transformed_dashboard"] is None:
            item["status"] = "blocked_transform"
            item["reasons"].extend(xform["block_reasons"])
            plan_items.append(item)
            continue

        # Check title-in-folder conflict against existing target dashboards
        t_norm = title.strip().lower()
        existing_same_title = [
            td
            for td in tgt_title_in_folder.get((target_folder_uid, t_norm), [])
            if str(td.get("uid") or "") != target_uid
        ]
        if existing_same_title:
            item["status"] = "blocked_title_in_folder_conflict"
            item["reasons"].append(
                "Target folder %r (%s) already contains dashboard titled %r with different UID(s): %s (never overwritten)."
                % (
                    target_folder_title,
                    target_folder_uid or "General",
                    title,
                    ", ".join(str(x.get("uid")) for x in existing_same_title),
                )
            )
            plan_items.append(item)
            continue

        # Check plan-internal collisions:
        # (a) dashboard UID collides with planned new folder UID
        if target_uid in folder_planner.planned_creations:
            item["status"] = "blocked_plan_uid_collides_with_folder"
            item["reasons"].append(
                "Dashboard uid=%r collides with a planned new folder UID in this same migration run."
                % target_uid
            )
            plan_items.append(item)
            continue

        # (b) duplicate target UID in plan
        if target_uid in seen_plan_uids:
            item["status"] = "blocked_plan_uid_collision"
            item["reasons"].append(
                "Plan collision: target_uid=%r already claimed by source dashboard %r"
                % (target_uid, seen_plan_uids[target_uid])
            )
            plan_items.append(item)
            continue

        # (c) duplicate (target_folder_uid, title) in plan
        tf_key = (target_folder_uid, t_norm)
        if tf_key in seen_plan_title_in_folder:
            item["status"] = "blocked_plan_title_collision"
            item["reasons"].append(
                "Plan collision: folder %r (%s) already has planned dashboard titled %r from source uid=%r"
                % (
                    target_folder_title,
                    target_folder_uid or "General",
                    title,
                    seen_plan_title_in_folder[tf_key],
                )
            )
            plan_items.append(item)
            continue

        # Passed all checks! Mark planned & save transformed payload
        seen_plan_uids[target_uid] = src_uid
        seen_plan_title_in_folder[tf_key] = src_uid

        payload_path = safe_child_path(planned_dash_dir, safe_filename_for_uid(target_uid))
        write_private_json(payload_path, xform["transformed_dashboard"])
        if not verify_json_file(payload_path):
            raise MigrationError("Failed to verify planned payload file: %s" % payload_path)

        item["planned_payload_file"] = str(payload_path)
        item["status"] = "planned"
        planned_payloads[target_uid] = xform["transformed_dashboard"]
        if item["folder_action"] == "create" and target_folder_uid in folder_planner.planned_creations:
            folder_planner.planned_creations[target_folder_uid]["needed_by_dashboards"].append(
                target_uid
            )
        plan_items.append(item)

    # Keep ONLY planned folders that actually have at least 1 planned dashboard!
    needed_folders = [
        f
        for f in folder_planner.planned_creations.values()
        if f["needed_by_dashboards"]
    ]
    needed_folders.sort(key=lambda x: (x["title"].lower(), x["uid"]))

    write_private_json(planned_dir / "folders.json", needed_folders)

    target_org_obj = target_inv.get("org")
    target_org_id = (
        target_org_obj.get("id")
        if isinstance(target_org_obj, dict) and target_org_obj.get("id") is not None
        else (int(tgt_client.org_id) if tgt_client.org_id.isdigit() else None)
    )
    source_org_obj = source_inv.get("org")
    source_org_id = (
        source_org_obj.get("id")
        if isinstance(source_org_obj, dict) and source_org_obj.get("id") is not None
        else (int(src_client.org_id) if src_client.org_id.isdigit() else None)
    )

    plan = {
        "tool_version": TOOL_VERSION,
        "run_id": run_id,
        "mode": mode,
        "created_at": utc_now_iso(),
        "source_url": source_inv["base_url"],
        "source_org_id": source_org_id,
        "source_version": source_inv["health"].get("version"),
        "target_url": target_inv["base_url"],
        "target_org_id": target_org_id,
        "target_version": target_inv["health"].get("version"),
        "legacy_alert_policy": legacy_alert_policy,
        "library_panel_policy": library_panel_policy,
        "backup_target_scope": backup_target_scope,
        "planned_folders": needed_folders,
        "dashboards": plan_items,
    }
    plan_path = planned_dir / "plan.json"
    write_private_json(plan_path, plan)
    if not verify_json_file(plan_path):
        raise MigrationError("Failed to verify plan file: %s" % plan_path)

    manifest = {
        "tool_version": TOOL_VERSION,
        "run_id": run_id,
        "mode": mode,
        "created_at": plan["created_at"],
        "source_url": plan["source_url"],
        "source_org_id": source_org_id,
        "source_version": plan["source_version"],
        "target_url": plan["target_url"],
        "target_org_id": target_org_id,
        "target_version": plan["target_version"],
        "source_dashboard_count": len(source_inv["dashboards"]),
        "target_dashboard_count": len(target_inv["dashboards"]),
        "target_originals_backed_up": len(target_originals),
        "backup_verified": True,
    }
    manifest_path = backup_dir / "manifest.json"
    write_private_json(manifest_path, manifest)
    if not verify_json_file(manifest_path):
        raise MigrationError("Failed to verify manifest file: %s" % manifest_path)

    return plan, plan_items, planned_payloads, tgt_ds_by_uid, global_warnings


def cmd_migrate(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    base_dir = config_path.parent
    cfg, cfg_warnings = load_config(config_path)

    apply_mode = bool(args.apply)
    mode = "apply" if apply_mode else "dry-run"
    page_size = parse_int(cfg.get("PAGE_SIZE"), DEFAULT_PAGE_SIZE, 1, MAX_SEARCH_LIMIT)
    backup_root = resolve_path_relative_to(base_dir, cfg.get("BACKUP_DIR", "backup"))
    reports_root = resolve_path_relative_to(base_dir, cfg.get("REPORTS_DIR", "reports"))
    backup_target_scope = (
        args.backup_target_scope or cfg.get("BACKUP_TARGET_SCOPE", "all")
    ).strip().lower()
    if backup_target_scope not in ("all", "collisions"):
        raise MigrationError(
            "BACKUP_TARGET_SCOPE must be 'all' or 'collisions' (got %r)" % backup_target_scope
        )

    legacy_alert_policy = (
        args.legacy_alerts or cfg.get("LEGACY_ALERT_POLICY", "block")
    ).strip().lower()
    if legacy_alert_policy not in ("block", "strip"):
        raise MigrationError(
            "LEGACY_ALERT_POLICY must be 'block' or 'strip' (got %r)" % legacy_alert_policy
        )

    library_panel_policy = (
        args.library_panels or cfg.get("LIBRARY_PANEL_POLICY", "block")
    ).strip().lower()
    if library_panel_policy not in ("block", "unlink"):
        raise MigrationError(
            "LIBRARY_PANEL_POLICY must be 'block' or 'unlink' (got %r)" % library_panel_policy
        )

    only_uids: Optional[Set[str]] = None
    if args.only_uid:
        only_uids = {u.strip() for u in args.only_uid if u.strip()}

    run_id = make_run_id("apply" if apply_mode else "dryrun")
    backup_dir = backup_root / run_id
    report_dir = reports_root / run_id
    ensure_private_dir(backup_dir)
    ensure_private_dir(report_dir)

    src_client, tgt_client, client_warnings = build_clients(
        cfg,
        need_source=True,
        need_target=True,
        target_read_only=(not apply_mode),
    )
    assert src_client is not None and tgt_client is not None

    global_warnings = list(cfg_warnings) + list(client_warnings)

    ds_map_raw = args.datasource_mapping or cfg.get(
        "DATASOURCE_MAPPING_FILE", "datasource-mapping.json"
    )
    folder_map_raw = args.folder_mapping or cfg.get(
        "FOLDER_MAPPING_FILE", "folder-mapping.json"
    )
    ds_map_path = resolve_path_relative_to(base_dir, ds_map_raw)
    folder_map_path = resolve_path_relative_to(base_dir, folder_map_raw)

    ds_map_cfg = load_json_mapping_file(
        ds_map_path, required=True, label="datasource mapping"
    )
    folder_map_cfg = load_json_mapping_file(
        folder_map_path, required=False, label="folder mapping"
    )

    plan, items, planned_payloads, tgt_ds_by_uid, build_warnings = _build_fresh_plan(
        run_id=run_id,
        mode=mode,
        src_client=src_client,
        tgt_client=tgt_client,
        page_size=page_size,
        ds_map_cfg=ds_map_cfg,
        folder_map_cfg=folder_map_cfg,
        backup_dir=backup_dir,
        backup_target_scope=backup_target_scope,
        legacy_alert_policy=legacy_alert_policy,
        library_panel_policy=library_panel_policy,
        only_uids=only_uids,
    )
    global_warnings.extend(build_warnings)

    folder_results: List[Dict[str, Any]] = []

    if not apply_mode:
        for f in plan.get("planned_folders") or []:
            folder_results.append(
                {
                    "uid": f["uid"],
                    "title": f["title"],
                    "status": "planned_create",
                    "detail": "needed by %d dashboard(s)" % len(f.get("needed_by_dashboards") or []),
                }
            )
    else:
        # Final pre-write backup verification gate
        if not verify_json_file(backup_dir / "manifest.json") or not verify_json_file(
            backup_dir / "planned" / "plan.json"
        ):
            raise MigrationError(
                "Pre-write safety check failed: backup manifest or plan missing in %s" % backup_dir
            )

        # 1. Create ONLY absent requested folders (never blindly retrying POST; verify exact title on re-read)
        failed_folder_uids: Dict[str, str] = {}
        for f in plan.get("planned_folders") or []:
            f_uid = str(f["uid"])
            f_title = str(f["title"])
            try:
                post_status, created = tgt_client.create_folder(uid=f_uid, title=f_title)
                created_uid = str(created.get("uid") or "")
                created_title = str(created.get("title") or "")
                if post_status == 200 and created_uid == f_uid and created_title == f_title:
                    folder_results.append(
                        {
                            "uid": created_uid,
                            "title": created_title,
                            "status": "created",
                            "detail": "id=%s" % created.get("id"),
                        }
                    )
                else:
                    # Non-standard response -> re-read and verify exact UID + title
                    existing = None
                    try:
                        existing = tgt_client.get_folder_by_uid(f_uid)
                    except HttpRequestError:
                        existing = None
                    if existing is not None and str(existing.get("title") or "") == f_title:
                        folder_results.append(
                            {
                                "uid": f_uid,
                                "title": f_title,
                                "status": "created_confirmed_after_timeout",
                                "detail": "POST returned HTTP %d; re-read confirmed exact folder uid+title"
                                % post_status,
                            }
                        )
                    else:
                        err_msg = (
                            "Folder POST HTTP %d did not confirm uid=%r title=%r (re-read: %r)"
                            % (post_status, f_uid, f_title, existing.get("title") if existing else None)
                        )
                        failed_folder_uids[f_uid] = err_msg
                        folder_results.append(
                            {"uid": f_uid, "title": f_title, "status": "failed", "detail": err_msg}
                        )
            except HttpRequestError as exc:
                # Re-read folder by UID on conflict or timeout instead of blindly retrying POST
                existing = None
                try:
                    existing = tgt_client.get_folder_by_uid(f_uid)
                except HttpRequestError:
                    existing = None

                if existing is not None:
                    existing_title = str(existing.get("title") or "")
                    if existing_title != f_title:
                        err_msg = (
                            "Folder uid=%r appeared on target with conflicting title %r (expected %r); "
                            "blocking dependent dashboards."
                            % (f_uid, existing_title, f_title)
                        )
                        failed_folder_uids[f_uid] = err_msg
                        folder_results.append(
                            {
                                "uid": f_uid,
                                "title": f_title,
                                "status": "failed",
                                "detail": err_msg,
                            }
                        )
                    elif exc.is_timeout or exc.status is None or exc.status in (502, 503, 504):
                        folder_results.append(
                            {
                                "uid": f_uid,
                                "title": existing_title,
                                "status": "created_confirmed_after_timeout",
                                "detail": "POST timed out/errored, re-read confirmed exact folder uid+title",
                            }
                        )
                    else:
                        folder_results.append(
                            {
                                "uid": f_uid,
                                "title": existing_title,
                                "status": "race_exists_reused",
                                "detail": "Folder with matching title appeared concurrently (HTTP %s); reusing"
                                % exc.status,
                            }
                        )
                else:
                    err_msg = str(exc)
                    failed_folder_uids[f_uid] = err_msg
                    folder_results.append(
                        {
                            "uid": f_uid,
                            "title": f_title,
                            "status": "failed",
                            "detail": err_msg,
                        }
                    )

        # 2. Create-only POST /api/dashboards/db for each planned dashboard (per-item isolation)
        def _confirm_dashboard_via_get(
            target_uid: str,
            expected_folder_uid: str,
            expected_dash: Dict[str, Any],
            item_ref: Dict[str, Any],
            trigger_desc: str,
        ) -> None:
            reread_doc = None
            try:
                reread_doc = tgt_client.get_dashboard_by_uid(target_uid)
            except HttpRequestError:
                reread_doc = None
            if reread_doc is None:
                item_ref["status"] = "failed_ambiguous_post"
                item_ref["reasons"].append(
                    "%s and re-read GET found no dashboard uid=%r; safe to re-run migrate --apply idempotently."
                    % (trigger_desc, target_uid)
                )
                return
            diffs = compare_planned_vs_live_target(
                planned_dash=expected_dash,
                expected_folder_uid=expected_folder_uid,
                live_doc=reread_doc,
                live_target_ds_by_uid=tgt_ds_by_uid,
            )
            if not diffs:
                item_ref["status"] = "created_confirmed_after_timeout"
                item_ref["warnings"].append(
                    "%s; re-read GET /api/dashboards/uid/%s verified exact identity, folder, bindings, and queries."
                    % (trigger_desc, target_uid)
                )
            else:
                item_ref["status"] = "failed_post_mismatch"
                item_ref["reasons"].append(
                    "%s; re-read GET /api/dashboards/uid/%s found mismatched target dashboard: %s"
                    % (trigger_desc, target_uid, " | ".join(diffs))
                )

        for it in items:
            if it["status"] != "planned":
                continue
            t_uid = str(it["target_uid"])
            t_folder_uid = str(it.get("target_folder_uid") or "")
            if t_folder_uid and t_folder_uid in failed_folder_uids:
                it["status"] = "failed_folder_creation"
                it["reasons"].append(
                    "Target folder uid=%r creation failed: %s"
                    % (t_folder_uid, failed_folder_uids[t_folder_uid])
                )
                continue

            dash_payload = planned_payloads.get(t_uid)
            if dash_payload is None:
                it["status"] = "failed_missing_payload"
                it["reasons"].append("Internal error: planned payload missing for %r" % t_uid)
                continue

            commit_msg = "Migrated from Grafana 8.1.7 (%s)" % run_id
            try:
                post_status, resp = tgt_client.create_dashboard_only(
                    dashboard=dash_payload,
                    folder_uid=t_folder_uid,
                    message=commit_msg,
                )
                it["apply_response"] = {
                    "http_status": post_status,
                    "id": resp.get("id"),
                    "uid": resp.get("uid"),
                    "url": resp.get("url"),
                    "version": resp.get("version"),
                    "status": resp.get("status"),
                }
                if (
                    post_status == 200
                    and resp.get("status") == "success"
                    and str(resp.get("uid") or "") == t_uid
                ):
                    it["status"] = "created"
                else:
                    # E.g. HTTP 202 pending (gitops observer) or non-matching status/uid -> verify by GET
                    _confirm_dashboard_via_get(
                        target_uid=t_uid,
                        expected_folder_uid=t_folder_uid,
                        expected_dash=dash_payload,
                        item_ref=it,
                        trigger_desc="POST returned HTTP %d (status=%r, uid=%r)"
                        % (post_status, resp.get("status"), resp.get("uid")),
                    )
            except HttpRequestError as exc:
                # NEVER blindly retry POST!
                if exc.status in (409, 412):
                    # Race protection triggered (uid/title collision on target)
                    it["status"] = "race_conflict_protected"
                    it["reasons"].append(
                        "Create-only protection prevented overwrite (HTTP %d): %s"
                        % (exc.status, exc)
                    )
                elif exc.is_timeout or exc.status is None or exc.status in (502, 503, 504):
                    # Ambiguous network outcome -> re-read target by UID and verify full content/bindings
                    _confirm_dashboard_via_get(
                        target_uid=t_uid,
                        expected_folder_uid=t_folder_uid,
                        expected_dash=dash_payload,
                        item_ref=it,
                        trigger_desc="POST returned ambiguous error (%s)" % exc,
                    )
                else:
                    it["status"] = "failed_post"
                    it["reasons"].append("POST /api/dashboards/db failed: %s" % exc)

        # Persist updated plan statuses into backup_dir/planned/plan.json so verify reflects actual apply outcome
        plan["dashboards"] = items
        plan["folder_results"] = folder_results
        plan["applied_at"] = utc_now_iso()
        write_private_json(backup_dir / "planned" / "plan.json", plan)

    _json_p, _csv_p, summary_p = _write_migration_reports(
        report_dir=report_dir,
        run_id=run_id,
        mode=mode,
        backup_dir=backup_dir,
        plan=plan,
        items=items,
        folder_results=folder_results,
        global_warnings=global_warnings,
    )

    sys.stdout.write(summary_p.read_text(encoding="utf-8"))

    clean_statuses = {
        "planned",
        "created",
        "created_confirmed_after_timeout",
        "skipped_already_migrated",
    }
    has_issues = any(it["status"] not in clean_statuses for it in items) or any(
        fr["status"] == "failed" for fr in folder_results
    )
    return EXIT_PARTIAL_OR_BLOCKED if has_issues else EXIT_OK


def _find_latest_plan_file(backup_root: Path) -> Path:
    if not backup_root.is_dir():
        raise MigrationError(
            "Backup directory not found (%s); specify --run-dir or --plan" % backup_root
        )
    # Prefer latest apply run if present, otherwise latest dryrun
    apply_runs = sorted(
        [p for p in backup_root.iterdir() if p.is_dir() and p.name.startswith("apply-") and (p / "planned" / "plan.json").is_file()],
        key=lambda p: (p.stat().st_mtime_ns, p.name),
        reverse=True,
    )
    if apply_runs:
        return apply_runs[0] / "planned" / "plan.json"
    all_runs = sorted(
        [p for p in backup_root.iterdir() if p.is_dir() and (p / "planned" / "plan.json").is_file()],
        key=lambda p: (p.stat().st_mtime_ns, p.name),
        reverse=True,
    )
    if all_runs:
        return all_runs[0] / "planned" / "plan.json"
    raise MigrationError("No migration plan.json found under %s" % backup_root)


def cmd_verify(args: argparse.Namespace) -> int:
    config_path = Path(args.config).resolve()
    base_dir = config_path.parent
    cfg, cfg_warnings = load_config(config_path)

    backup_root = resolve_path_relative_to(base_dir, cfg.get("BACKUP_DIR", "backup"))
    reports_root = resolve_path_relative_to(base_dir, cfg.get("REPORTS_DIR", "reports"))

    if args.plan:
        plan_path = Path(args.plan).resolve()
    elif args.run_dir:
        plan_path = (Path(args.run_dir).resolve() / "planned" / "plan.json")
    else:
        plan_path = _find_latest_plan_file(backup_root)

    if not verify_json_file(plan_path):
        raise MigrationError("Plan file missing or invalid JSON: %s" % plan_path)

    with plan_path.open("r", encoding="utf-8") as fh:
        plan = json.load(fh)
    plan_items = plan.get("dashboards") or []
    plan_run_dir = plan_path.parent.parent

    _src, tgt_client, client_warnings = build_clients(
        cfg, need_source=False, need_target=True, target_read_only=True
    )
    assert tgt_client is not None

    # Bind verification strictly to the plan's target URL and org (when available)
    plan_target_url = str(plan.get("target_url") or "").rstrip("/")
    if plan_target_url and tgt_client.base_url.rstrip("/") != plan_target_url:
        raise MigrationError(
            "Verify target mismatch: config TARGET_URL=%r differs from plan target_url=%r"
            % (tgt_client.base_url, plan_target_url)
        )
    live_org = tgt_client.get_org_best_effort()
    plan_target_org_id = plan.get("target_org_id")
    if (
        plan_target_org_id is not None
        and isinstance(live_org, dict)
        and live_org.get("id") is not None
        and int(live_org["id"]) != int(plan_target_org_id)
    ):
        raise MigrationError(
            "Verify target org mismatch: live org id=%s differs from plan target_org_id=%s"
            % (live_org.get("id"), plan_target_org_id)
        )

    run_id = make_run_id("verify")
    report_dir = reports_root / run_id
    ensure_private_dir(report_dir)

    tgt_ds_list = [
        sanitize_datasource_for_inventory(d)
        for d in tgt_client.get_datasources()
        if isinstance(d, dict)
    ]
    tgt_ds_by_uid = {str(d["uid"]): d for d in tgt_ds_list if d.get("uid")}

    verify_items: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {}

    for it in plan_items:
        src_uid = str(it.get("source_uid") or "")
        t_uid = str(it.get("target_uid") or src_uid)
        title = str(it.get("title") or "")
        exp_folder_uid = str(it.get("target_folder_uid") or "")
        exp_folder_title = str(it.get("target_folder_title") or "General")
        orig_status = str(it.get("status") or "")

        rec: Dict[str, Any] = {
            "source_uid": src_uid,
            "target_uid": t_uid,
            "expected_title": title,
            "expected_folder_uid": exp_folder_uid,
            "expected_folder_title": exp_folder_title,
            "migration_status": orig_status,
            "verify_status": "",
            "diffs": [],
            "notes": [],
        }

        if orig_status == "skipped_uid_conflict":
            rec["verify_status"] = "skipped_existing"
            rec["notes"].append("Protected existing target dashboard skipped during migration (%s)" % orig_status)
            counts[rec["verify_status"]] = counts.get(rec["verify_status"], 0) + 1
            verify_items.append(rec)
            continue

        if orig_status.startswith("failed_") or orig_status == "race_conflict_protected":
            rec["verify_status"] = "failed_in_migration"
            rec["diffs"].extend(it.get("reasons") or ["Migration failed (%s)" % orig_status])
            counts[rec["verify_status"]] = counts.get(rec["verify_status"], 0) + 1
            verify_items.append(rec)
            continue

        if orig_status not in (
            "planned",
            "created",
            "created_confirmed_after_timeout",
            "skipped_already_migrated",
        ):
            rec["verify_status"] = "skipped_blocked"
            rec["notes"].extend(it.get("reasons") or ["Not migrated (%s)" % orig_status])
            counts[rec["verify_status"]] = counts.get(rec["verify_status"], 0) + 1
            verify_items.append(rec)
            continue

        # Load planned dashboard JSON (including skipped_already_migrated to catch post-run drift!)
        payload_path_str = str(it.get("planned_payload_file") or "")
        payload_path = Path(payload_path_str) if payload_path_str else (
            plan_run_dir / "planned" / "dashboards" / safe_filename_for_uid(t_uid)
        )
        if not verify_json_file(payload_path):
            fallback = plan_run_dir / "planned" / "dashboards" / safe_filename_for_uid(t_uid)
            payload_path = fallback
        if not verify_json_file(payload_path):
            rec["verify_status"] = "error"
            rec["diffs"].append("Planned payload file missing: %s" % payload_path)
            counts["error"] = counts.get("error", 0) + 1
            verify_items.append(rec)
            continue

        with payload_path.open("r", encoding="utf-8") as fh:
            planned_dash = json.load(fh)

        try:
            live_doc = tgt_client.get_dashboard_by_uid(t_uid)
        except HttpRequestError as exc:
            rec["verify_status"] = "error"
            rec["diffs"].append("Failed to GET target dashboard: %s" % exc)
            counts["error"] = counts.get("error", 0) + 1
            verify_items.append(rec)
            continue

        if live_doc is None:
            rec["verify_status"] = "missing"
            rec["diffs"].append("Target dashboard uid=%r not found (HTTP 404)" % t_uid)
            counts["missing"] = counts.get("missing", 0) + 1
            verify_items.append(rec)
            continue

        diffs = compare_planned_vs_live_target(
            planned_dash=planned_dash,
            expected_folder_uid=exp_folder_uid,
            live_doc=live_doc,
            live_target_ds_by_uid=tgt_ds_by_uid,
        )
        if diffs:
            rec["verify_status"] = "mismatch"
            rec["diffs"] = diffs
        else:
            rec["verify_status"] = "verified_ok"
            live_meta = live_doc.get("meta") or {}
            note_prefix = "already_migrated_verified_live; " if orig_status == "skipped_already_migrated" else ""
            rec["notes"].append(
                "%sversion=%s url=%s" % (note_prefix, live_meta.get("version"), live_meta.get("url"))
            )

        counts[rec["verify_status"]] = counts.get(rec["verify_status"], 0) + 1
        verify_items.append(rec)

    report = {
        "tool_version": TOOL_VERSION,
        "command": "verify",
        "run_id": run_id,
        "verified_at": utc_now_iso(),
        "plan_file": str(plan_path),
        "target_url": tgt_client.base_url,
        "target_org_id": live_org.get("id") if isinstance(live_org, dict) else plan_target_org_id,
        "counts": counts,
        "total": len(verify_items),
        "warnings": cfg_warnings + client_warnings,
        "dashboards": verify_items,
    }
    json_path = report_dir / "verify-report.json"
    csv_path = report_dir / "verify-report.csv"
    summary_path = report_dir / "summary.txt"
    write_private_json(json_path, report)

    # Write CSV
    ensure_private_dir(csv_path.parent)
    fd = os.open(str(csv_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(
            [
                "source_uid",
                "target_uid",
                "expected_title",
                "expected_folder_uid",
                "expected_folder_title",
                "migration_status",
                "verify_status",
                "diffs",
                "notes",
            ]
        )
        for rec in verify_items:
            w.writerow(
                [
                    rec["source_uid"],
                    rec["target_uid"],
                    rec["expected_title"],
                    rec["expected_folder_uid"],
                    rec["expected_folder_title"],
                    rec["migration_status"],
                    rec["verify_status"],
                    " ; ".join(rec["diffs"]),
                    " ; ".join(rec["notes"]),
                ]
            )
        fh.flush()
        os.fsync(fh.fileno())

    lines = [
        "=== Grafana 迁移校验报告 (verify) ===",
        "Run ID: %s" % run_id,
        "校验时间 (UTC): %s" % report["verified_at"],
        "依据计划: %s" % plan_path,
        "目标端: %s" % tgt_client.base_url,
        "",
        "[汇总统计] 总计: %d" % len(verify_items),
    ]
    for k in sorted(counts.keys()):
        lines.append("  - %s: %d" % (k, counts[k]))

    bad = [
        r
        for r in verify_items
        if r["verify_status"] in ("missing", "mismatch", "error", "failed_in_migration")
    ]
    if bad:
        lines.append("")
        lines.append("[校验未通过明细 (%d)]" % len(bad))
        for r in bad:
            lines.append(
                "  * [%s] uid=%r title=%r (expected folder=%r)"
                % (r["verify_status"], r["target_uid"], r["expected_title"], r["expected_folder_title"])
            )
            for d in r["diffs"]:
                lines.append("      差异: %s" % d)

    lines.extend(
        [
            "",
            "输出文件:",
            "  JSON 报告: %s" % json_path,
            "  CSV 报告:  %s" % csv_path,
            "  摘要文件:  %s" % summary_path,
            "",
            "提示: 接口校验通过仅代表仪表盘定义、目录归属与数据源绑定一致；",
            "      实际图表数据出图请结合 Grafana Explore 检查 VictoriaMetrics 指标/标签与 recording rules（详见 README.md）。",
        ]
    )
    summary_text = "\n".join(lines) + "\n"
    write_private_text(summary_path, summary_text)
    sys.stdout.write(summary_text)

    if bad:
        return EXIT_VERIFY_FAILED
    return EXIT_OK


# ---------------------------------------------------------------------------
# Commands: backup & restore (Grafana 9.5.3 target-only post-migration DR)
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def cmd_backup(args: argparse.Namespace) -> int:
    """Read-only snapshot backup of configured target Grafana 9.5.3 dashboards/folders/datasources."""
    config_path = Path(args.config).resolve()
    base_dir = config_path.parent
    cfg, cfg_warnings = load_config(config_path)

    page_size = parse_int(cfg.get("PAGE_SIZE"), DEFAULT_PAGE_SIZE, 1, MAX_SEARCH_LIMIT)
    backup_root = resolve_path_relative_to(base_dir, cfg.get("BACKUP_DIR", "backup"))
    reports_root = resolve_path_relative_to(base_dir, cfg.get("REPORTS_DIR", "reports"))

    _src, tgt_client, client_warnings = build_clients(
        cfg, need_source=False, need_target=True, target_read_only=True
    )
    assert tgt_client is not None

    run_id = make_run_id("snapshot")
    snapshot_dir = backup_root / run_id
    dash_dir = snapshot_dir / "dashboards"
    report_dir = reports_root / ("backup-" + run_id[len("snapshot-") :])
    ensure_private_dir(snapshot_dir)
    ensure_private_dir(dash_dir)
    ensure_private_dir(report_dir)

    inv = fetch_instance_inventory(tgt_client, page_size=page_size)
    org_obj = inv.get("org")
    org_id = (
        org_obj.get("id")
        if isinstance(org_obj, dict) and org_obj.get("id") is not None
        else (int(tgt_client.org_id) if tgt_client.org_id.isdigit() else None)
    )
    org_name = org_obj.get("name") if isinstance(org_obj, dict) else None

    write_private_json(snapshot_dir / "datasources.json", inv["datasources"])
    write_private_json(snapshot_dir / "folders.json", inv["folders"])
    write_private_json(snapshot_dir / "search_dashboards.json", inv["dashboards"])
    for req_file in ("datasources.json", "folders.json", "search_dashboards.json"):
        if not verify_json_file(snapshot_dir / req_file):
            raise MigrationError("Failed to verify snapshot inventory file: %s" % (snapshot_dir / req_file))

    entries: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    provisioned_count = 0
    custom_count = 0

    for item in inv["dashboards"]:
        uid = str(item.get("uid") or "")
        title = str(item.get("title") or "")
        if not uid:
            errors.append({"uid": "", "title": title, "error": "Search hit missing dashboard UID"})
            continue

        try:
            doc = tgt_client.get_dashboard_by_uid(uid)
        except (HttpRequestError, MigrationError) as exc:
            errors.append({"uid": uid, "title": title, "error": str(exc)})
            continue

        if doc is None:
            errors.append(
                {"uid": uid, "title": title, "error": "Dashboard disappeared during backup (HTTP 404)"}
            )
            continue

        dash = doc.get("dashboard")
        meta = doc.get("meta")
        if not isinstance(dash, dict) or not isinstance(meta, dict):
            errors.append(
                {"uid": uid, "title": title, "error": "Response missing dashboard/meta object"}
            )
            continue

        live_uid = str(dash.get("uid") or "")
        if live_uid != uid:
            errors.append(
                {
                    "uid": uid,
                    "title": title,
                    "error": "Dashboard identity changed mid-backup: expected uid=%r got %r"
                    % (uid, live_uid),
                }
            )
            continue

        rel_name = "dashboards/" + safe_filename_for_uid(uid)
        out_path = safe_child_path(dash_dir, safe_filename_for_uid(uid))
        write_private_json(out_path, doc)
        if not verify_json_file(out_path):
            errors.append({"uid": uid, "title": title, "error": "Failed to verify written JSON file"})
            continue

        folder_id = int(meta.get("folderId") or 0)
        folder_uid = str(meta.get("folderUid") or "") if folder_id > 0 else ""
        folder_title = str(meta.get("folderTitle") or "General") if folder_uid else "General"
        prov_ext = str(meta.get("provisionedExternalId") or "")
        is_prov = bool(meta.get("provisioned") or prov_ext)
        if is_prov:
            provisioned_count += 1
        else:
            custom_count += 1

        entries.append(
            {
                "uid": uid,
                "title": str(dash.get("title") or title),
                "folder_uid": folder_uid,
                "folder_title": folder_title,
                "provisioned": is_prov,
                "provisioned_flag": bool(meta.get("provisioned", False)),
                "provisioned_external_id": prov_ext,
                "file": rel_name,
                "sha256": sha256_file(out_path),
            }
        )

    # Verify target identity did not change mid-backup
    try:
        health_after = tgt_client.get_health()
        org_after = tgt_client.get_org_best_effort()
        if health_after.get("version") != inv["health"].get("version"):
            errors.append(
                {
                    "uid": "",
                    "title": "",
                    "error": "Target version changed during backup (%r -> %r)"
                    % (inv["health"].get("version"), health_after.get("version")),
                }
            )
        if (
            org_id is not None
            and isinstance(org_after, dict)
            and org_after.get("id") is not None
            and int(org_after["id"]) != int(org_id)
        ):
            errors.append(
                {
                    "uid": "",
                    "title": "",
                    "error": "Target org changed during backup (%s -> %s)"
                    % (org_id, org_after.get("id")),
                }
            )
    except (HttpRequestError, MigrationError) as exc:
        errors.append({"uid": "", "title": "", "error": "Post-backup identity check failed: %s" % exc})

    restorable = len(errors) == 0
    manifest = {
        "schema": "grafana-snapshot-v1",
        "tool_version": TOOL_VERSION,
        "run_id": run_id,
        "created_at": utc_now_iso(),
        "restorable": restorable,
        "target": {
            "url": inv["base_url"],
            "version": inv["health"].get("version"),
            "database": inv["health"].get("database"),
            "org_id": org_id,
            "org_name": org_name,
        },
        "files": {
            "datasources": "datasources.json",
            "folders": "folders.json",
            "search_dashboards": "search_dashboards.json",
        },
        "counts": {
            "datasources": len(inv["datasources"]),
            "folders": len(inv["folders"]),
            "dashboards": len(entries),
            "provisioned_dashboards": provisioned_count,
            "custom_dashboards": custom_count,
            "errors": len(errors),
        },
        "dashboards": entries,
        "errors": errors,
        "warnings": cfg_warnings + client_warnings + inv["warnings"],
    }
    manifest_path = snapshot_dir / "snapshot-manifest.json"
    write_private_json(manifest_path, manifest)
    if not verify_json_file(manifest_path):
        raise MigrationError("Failed to verify snapshot manifest: %s" % manifest_path)

    report_json_path = report_dir / "backup-report.json"
    summary_path = report_dir / "summary.txt"
    report_data = dict(manifest)
    report_data["snapshot_dir"] = str(snapshot_dir)
    write_private_json(report_json_path, report_data)

    lines = [
        "=== Grafana 目标端快照备份报告 (backup) ===",
        "Snapshot ID: %s" % run_id,
        "时间 (UTC): %s" % manifest["created_at"],
        "目标端: %s (版本: %s, Org ID: %s)"
        % (manifest["target"]["url"], manifest["target"]["version"], org_id),
        "可恢复标记 (restorable): %s" % ("是 (true)" if restorable else "否 (false - 快照不完整)"),
        "",
        "[备份统计]",
        "  - 数据源清单(无密钥): %d" % manifest["counts"]["datasources"],
        "  - 目录清单: %d" % manifest["counts"]["folders"],
        "  - 仪表盘总数: %d (自定义: %d | file-provisioned: %d)"
        % (manifest["counts"]["dashboards"], custom_count, provisioned_count),
        "  - 错误数: %d" % len(errors),
    ]
    if errors:
        lines.append("")
        lines.append("[备份错误明细]")
        for e in errors:
            lines.append("  ERROR: uid=%r title=%r -> %s" % (e["uid"], e["title"], e["error"]))
    if manifest["warnings"]:
        lines.append("")
        lines.append("[告警]")
        for w in manifest["warnings"]:
            lines.append("  WARN: %s" % w)
    lines.extend(
        [
            "",
            "输出路径:",
            "  快照目录: %s" % snapshot_dir,
            "  快照清单: %s" % manifest_path,
            "  备份报告: %s" % report_json_path,
        ]
    )
    summary_text = "\n".join(lines) + "\n"
    write_private_text(summary_path, summary_text)
    sys.stdout.write(summary_text)
    return EXIT_OK if restorable else EXIT_FATAL


def _validate_restore_dashboard(
    dash: Dict[str, Any],
    live_target_datasources: List[Dict[str, Any]],
    snapshot_datasources: List[Dict[str, Any]],
) -> Tuple[List[str], List[str]]:
    """
    Validate a Grafana 9.5.3 dashboard before same-instance restore without remapping:
      - Block embedded panel.alert and libraryPanel references.
      - Verify all concrete datasource refs, implicit defaults, and datasource variables
        against live target datasources (UID/name/type).
    Returns (block_reasons, warnings).
    """
    block_reasons: List[str] = []
    warnings: List[str] = []

    live_by_uid: Dict[str, Dict[str, Any]] = {
        str(d["uid"]): d for d in live_target_datasources if d.get("uid")
    }
    live_by_name: Dict[str, List[Dict[str, Any]]] = {}
    live_by_type: Dict[str, List[Dict[str, Any]]] = {}
    live_defaults: List[Dict[str, Any]] = []
    for d in live_target_datasources:
        if d.get("name"):
            live_by_name.setdefault(str(d["name"]), []).append(d)
        if d.get("type"):
            live_by_type.setdefault(str(d["type"]), []).append(d)
        if d.get("isDefault"):
            live_defaults.append(d)

    snap_defaults = [d for d in snapshot_datasources if isinstance(d, dict) and d.get("isDefault")]
    snap_by_uid = {str(d["uid"]): d for d in snapshot_datasources if isinstance(d, dict) and d.get("uid")}

    def check_implicit_default(loc: str) -> None:
        if len(live_defaults) != 1:
            block_reasons.append(
                "Implicit default datasource at %s cannot be verified (live target has %d default datasources)."
                % (loc, len(live_defaults))
            )
            return
        if len(snap_defaults) == 1:
            sd = snap_defaults[0]
            ld = live_defaults[0]
            if sd.get("uid") != ld.get("uid") or sd.get("type") != ld.get("type"):
                block_reasons.append(
                    "Implicit default datasource drift at %s: snapshot default was uid=%r type=%r, "
                    "but live target default is uid=%r type=%r."
                    % (loc, sd.get("uid"), sd.get("type"), ld.get("uid"), ld.get("type"))
                )

    declared_vars: Dict[str, Dict[str, Any]] = {}
    templating = dash.get("templating")
    if isinstance(templating, dict) and isinstance(templating.get("list"), list):
        for idx, var in enumerate(templating["list"]):
            if not isinstance(var, dict):
                continue
            vname = str(var.get("name") or "")
            if vname:
                declared_vars[vname] = var
            if var.get("type") == "datasource":
                vloc = "templating.list[%d](%s)" % (idx, vname or "unnamed")
                ptype = str(var.get("query") or "").strip()
                if not ptype:
                    block_reasons.append("Datasource variable %s has empty plugin type 'query'." % vloc)
                    continue
                cands = live_by_type.get(ptype, [])
                if not cands:
                    block_reasons.append(
                        "Datasource variable %s requires plugin type %r, which does not exist on live target."
                        % (vloc, ptype)
                    )
                    continue
                regex_str = str(var.get("regex") or "").strip()
                matching = list(cands)
                regex_eval = False
                if regex_str:
                    comp, rerr = compile_grafana_regex(regex_str)
                    if rerr:
                        warnings.append(
                            "Datasource variable %s regex %r could not be parsed (%s); verify manually."
                            % (vloc, regex_str, rerr)
                        )
                    elif comp is not None:
                        regex_eval = True
                        matching = [c for c in cands if comp.search(str(c.get("name") or ""))]
                        if not matching:
                            block_reasons.append(
                                "Datasource variable %s regex %r matches 0 live target datasources of type %r."
                                % (vloc, regex_str, ptype)
                            )
                            continue
                match_uids = {str(c.get("uid") or "") for c in matching}
                cur = var.get("current")
                if isinstance(cur, dict) and cur.get("value") not in (None, "", "$__all", "All"):
                    vals = cur["value"] if isinstance(cur["value"], list) else [cur["value"]]
                    for raw_v in vals:
                        sv = str(raw_v).strip()
                        if not sv or sv in ("$__all", "All"):
                            continue
                        if sv == "default":
                            if len(live_defaults) != 1 or live_defaults[0].get("type") != ptype:
                                block_reasons.append(
                                    "Datasource variable %s selected 'default', but live target default does not match type %r."
                                    % (vloc, ptype)
                                )
                            elif regex_eval and str(live_defaults[0].get("uid") or "") not in match_uids:
                                block_reasons.append(
                                    "Datasource variable %s selected 'default' (%r), which does not match regex %r."
                                    % (vloc, live_defaults[0].get("name"), regex_str)
                                )
                            continue
                        matched_live: Optional[Dict[str, Any]] = None
                        by_n = [c for c in cands if c.get("name") == sv]
                        if len(by_n) == 1:
                            matched_live = by_n[0]
                        elif sv in live_by_uid and live_by_uid[sv].get("type") == ptype:
                            matched_live = live_by_uid[sv]
                        if matched_live is None:
                            block_reasons.append(
                                "Datasource variable %s references missing/ambiguous target datasource %r (type=%r)."
                                % (vloc, sv, ptype)
                            )
                        elif regex_eval and str(matched_live.get("uid") or "") not in match_uids:
                            block_reasons.append(
                                "Datasource variable %s selected %r does not match regex %r."
                                % (vloc, matched_live.get("name"), regex_str)
                            )

    def check_ref(ref: Any, loc: str, allow_implicit: bool) -> None:
        if match_builtin_datasource(ref) is not None:
            return
        if (
            ref is None
            or (isinstance(ref, str) and ref.strip() == "")
            or (isinstance(ref, dict) and not str(ref.get("uid") or "").strip() and not str(ref.get("type") or "").strip())
        ):
            if allow_implicit:
                check_implicit_default(loc)
            return

        if isinstance(ref, dict):
            uid = str(ref.get("uid") or "").strip()
            ds_type = str(ref.get("type") or "").strip()
            vn = extract_var_name(uid) if uid else None
            if vn is not None:
                if vn not in declared_vars:
                    block_reasons.append(
                        "Undeclared variable datasource ref %r at %s." % (uid, loc)
                    )
                return
            if uid == "default" and uid not in live_by_uid:
                check_implicit_default(loc)
                return
            live_ds = live_by_uid.get(uid)
            if live_ds is None:
                block_reasons.append(
                    "Missing target datasource uid=%r (type=%r) at %s." % (uid, ds_type, loc)
                )
                return
            if ds_type and live_ds.get("type") != ds_type:
                block_reasons.append(
                    "Target datasource type mismatch at %s: dashboard expects type=%r for uid=%r, live target has type=%r."
                    % (loc, ds_type, uid, live_ds.get("type"))
                )
                return
            snap_ds = snap_by_uid.get(uid)
            if snap_ds and snap_ds.get("name") and live_ds.get("name") != snap_ds.get("name"):
                warnings.append(
                    "Target datasource uid=%r name changed since backup (%r -> %r) at %s."
                    % (uid, snap_ds.get("name"), live_ds.get("name"), loc)
                )
            return

        if isinstance(ref, str):
            s = ref.strip()
            vn = extract_var_name(s)
            if vn is not None:
                if vn not in declared_vars:
                    block_reasons.append(
                        "Undeclared variable datasource ref %r at %s." % (s, loc)
                    )
                return
            if s == "default" and s not in live_by_uid and s not in live_by_name:
                check_implicit_default(loc)
                return
            if s in live_by_uid:
                return
            matches = live_by_name.get(s, [])
            if len(matches) == 1:
                return
            if len(matches) > 1:
                block_reasons.append(
                    "Ambiguous string datasource ref %r at %s (%d target datasources share that name)."
                    % (s, loc, len(matches))
                )
            else:
                block_reasons.append(
                    "Missing target datasource %r at %s (not found by UID or name on live target)."
                    % (s, loc)
                )
            return

        block_reasons.append("Unsupported datasource ref type %s at %s." % (type(ref).__name__, loc))

    # Validate query/adhoc template variables
    if isinstance(templating, dict) and isinstance(templating.get("list"), list):
        for idx, var in enumerate(templating["list"]):
            if not isinstance(var, dict):
                continue
            vtype = str(var.get("type") or "")
            if vtype == "datasource":
                continue
            if vtype in ("query", "adhoc") or "datasource" in var:
                check_ref(
                    var.get("datasource"),
                    "templating.list[%d](%s).datasource" % (idx, var.get("name") or "unnamed"),
                    allow_implicit=(vtype in ("query", "adhoc")),
                )

    # Validate annotations
    annotations = dash.get("annotations")
    if isinstance(annotations, dict) and isinstance(annotations.get("list"), list):
        for idx, ann in enumerate(annotations["list"]):
            if not isinstance(ann, dict):
                continue
            ann_name = str(ann.get("name") or "ann_%d" % idx)
            if ann.get("builtIn") == 1 or (
                ann_name == "Annotations & Alerts"
                and ann.get("datasource") in (None, "", "-- Grafana --", "grafana")
            ):
                continue
            check_ref(
                ann.get("datasource"),
                "annotations.list[%d](%s).datasource" % (idx, ann_name),
                allow_implicit=True,
            )

    # Walk panels recursively (including collapsed rows and legacy rows)
    def walk_panels(panels: List[Any], prefix: str) -> None:
        for idx, p in enumerate(panels):
            if not isinstance(p, dict):
                continue
            pid = p.get("id")
            ptitle = str(p.get("title") or "")
            ptype = str(p.get("type") or "")
            ploc = "%s[%d](id=%s,title=%r)" % (prefix, idx, pid, ptitle)

            if "alert" in p and p.get("alert") is not None:
                block_reasons.append(
                    "Embedded alert rule (panel.alert) found at %s: restore skips embedded alerts to avoid modifying alert rules."
                    % ploc
                )
            if "libraryPanel" in p and p.get("libraryPanel") is not None:
                lp = p.get("libraryPanel")
                lp_uid = lp.get("uid") if isinstance(lp, dict) else str(lp)
                block_reasons.append(
                    "Library panel reference (uid=%r) found at %s: restore skips library panels to avoid binding missing or unrelated library elements."
                    % (lp_uid, ploc)
                )

            targets = p.get("targets")
            has_targets = isinstance(targets, list) and len(targets) > 0
            is_non_query = ptype in NON_QUERY_PANEL_TYPES and not has_targets
            p_builtin = match_builtin_datasource(p.get("datasource"))
            p_is_mixed = bool(p_builtin and p_builtin.get("uid") == "-- Mixed --")
            p_is_dash = bool(p_builtin and p_builtin.get("uid") == "-- Dashboard --")

            if not is_non_query and (has_targets or ("datasource" in p and p.get("datasource") is not None)):
                check_ref(p.get("datasource"), "%s.datasource" % ploc, allow_implicit=True)

            if has_targets:
                for tidx, t in enumerate(targets):
                    if not isinstance(t, dict):
                        continue
                    tref = str(t.get("refId") or tidx)
                    tloc = "%s.targets[%d](refId=%s).datasource" % (ploc, tidx, tref)
                    if p_is_mixed:
                        check_ref(t.get("datasource"), tloc, allow_implicit=True)
                    elif p_is_dash:
                        if t.get("datasource") not in (None, ""):
                            check_ref(t.get("datasource"), tloc, allow_implicit=False)
                    elif "datasource" in t and t.get("datasource") not in (None, ""):
                        check_ref(t.get("datasource"), tloc, allow_implicit=False)

            if isinstance(p.get("panels"), list):
                walk_panels(p["panels"], "%s.panels" % ploc)

    if isinstance(dash.get("panels"), list):
        walk_panels(dash["panels"], "panels")
    if isinstance(dash.get("rows"), list):
        for ridx, row in enumerate(dash["rows"]):
            if isinstance(row, dict) and isinstance(row.get("panels"), list):
                walk_panels(row["panels"], "rows[%d].panels" % ridx)

    return block_reasons, warnings


def cmd_restore(args: argparse.Namespace) -> int:
    """Restore missing custom dashboards/folders from a snapshot created by backup.sh (dry-run by default)."""
    config_path = Path(args.config).resolve()
    base_dir = config_path.parent
    cfg, cfg_warnings = load_config(config_path)

    apply_mode = bool(args.apply)
    mode = "apply" if apply_mode else "dry-run"
    page_size = parse_int(cfg.get("PAGE_SIZE"), DEFAULT_PAGE_SIZE, 1, MAX_SEARCH_LIMIT)
    reports_root = resolve_path_relative_to(base_dir, cfg.get("REPORTS_DIR", "reports"))

    snapshot_dir = Path(args.from_backup).resolve()
    manifest_path = snapshot_dir / "snapshot-manifest.json"
    if not verify_json_file(manifest_path):
        raise MigrationError(
            "Invalid or missing snapshot-manifest.json in %s" % snapshot_dir
        )
    with manifest_path.open("r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    if not isinstance(manifest, dict) or manifest.get("schema") != "grafana-snapshot-v1":
        raise MigrationError(
            "Malformed snapshot manifest in %s (expected schema='grafana-snapshot-v1')"
            % snapshot_dir
        )
    if manifest.get("restorable") is not True:
        raise MigrationError(
            "Snapshot %s is marked restorable=false (incomplete backup); refusing restore."
            % snapshot_dir
        )
    snap_dash_list = manifest.get("dashboards")
    snap_target = manifest.get("target")
    if not isinstance(snap_dash_list, list) or not isinstance(snap_target, dict):
        raise MigrationError("Malformed snapshot manifest structure in %s" % snapshot_dir)

    # Validate snapshot inventory files exist & parse cleanly
    snap_ds_path = safe_child_path(snapshot_dir, str((manifest.get("files") or {}).get("datasources") or "datasources.json"))
    snap_folders_path = safe_child_path(snapshot_dir, str((manifest.get("files") or {}).get("folders") or "folders.json"))
    if not verify_json_file(snap_ds_path) or not verify_json_file(snap_folders_path):
        raise MigrationError(
            "Incomplete snapshot %s: missing or corrupt datasources.json / folders.json"
            % snapshot_dir
        )
    with snap_ds_path.open("r", encoding="utf-8") as fh:
        snap_datasources = json.load(fh)
    with snap_folders_path.open("r", encoding="utf-8") as fh:
        snap_folders = json.load(fh)
    if not isinstance(snap_datasources, list) or not isinstance(snap_folders, list):
        raise MigrationError("Malformed datasources.json or folders.json in %s" % snapshot_dir)

    only_uids: Optional[Set[str]] = None
    if args.only_uid:
        only_uids = {u.strip() for u in args.only_uid if u.strip()}

    # Pre-verify all referenced dashboard JSON files & identities BEFORE contacting target or writing
    loaded_docs: Dict[str, Dict[str, Any]] = {}
    selected_entries: List[Dict[str, Any]] = []
    for entry in snap_dash_list:
        if not isinstance(entry, dict) or not entry.get("uid"):
            raise MigrationError("Malformed dashboard entry in snapshot-manifest.json")
        uid = str(entry["uid"])
        if only_uids is not None and uid not in only_uids:
            continue
        rel_file = str(entry.get("file") or ("dashboards/" + safe_filename_for_uid(uid)))
        dash_path = safe_child_path(snapshot_dir, rel_file)
        if not verify_json_file(dash_path):
            raise MigrationError(
                "Snapshot file missing or invalid JSON for uid=%r: %s" % (uid, dash_path)
            )
        expected_sha = str(entry.get("sha256") or "")
        if expected_sha and sha256_file(dash_path) != expected_sha:
            raise MigrationError(
                "Snapshot integrity error: sha256 mismatch for uid=%r (%s)" % (uid, dash_path)
            )
        with dash_path.open("r", encoding="utf-8") as fh:
            doc = json.load(fh)
        if not isinstance(doc, dict) or not isinstance(doc.get("dashboard"), dict) or not isinstance(doc.get("meta"), dict):
            raise MigrationError("Malformed backup JSON (missing dashboard/meta) for uid=%r" % uid)
        if str(doc["dashboard"].get("uid") or "") != uid:
            raise MigrationError(
                "Snapshot identity mismatch in %s: manifest uid=%r != dashboard.uid=%r"
                % (dash_path, uid, doc["dashboard"].get("uid"))
            )
        loaded_docs[uid] = doc
        selected_entries.append(entry)

    # Connect to configured target ONLY and enforce recorded target URL & Org ID
    _src, tgt_client, client_warnings = build_clients(
        cfg, need_source=False, need_target=True, target_read_only=(not apply_mode)
    )
    assert tgt_client is not None

    recorded_url = str(snap_target.get("url") or "").rstrip("/")
    if not recorded_url:
        raise MigrationError("Snapshot manifest missing target.url")
    if tgt_client.base_url.rstrip("/") != recorded_url:
        raise MigrationError(
            "Restore target URL mismatch: config TARGET_URL=%r != snapshot target.url=%r. "
            "restore.sh only restores to the same instance URL/org; for cross-domain/server transfer use migrate.sh."
            % (tgt_client.base_url, recorded_url)
        )

    live_inv = fetch_instance_inventory(tgt_client, page_size=page_size)
    live_org = live_inv.get("org")
    live_org_id = (
        live_org.get("id")
        if isinstance(live_org, dict) and live_org.get("id") is not None
        else (int(tgt_client.org_id) if tgt_client.org_id.isdigit() else None)
    )
    recorded_org_id = snap_target.get("org_id")
    if recorded_org_id is not None and live_org_id is not None and int(live_org_id) != int(recorded_org_id):
        raise MigrationError(
            "Restore target org mismatch: live org id=%s != snapshot org_id=%s."
            % (live_org_id, recorded_org_id)
        )

    live_dash_by_uid = {str(d["uid"]): d for d in live_inv["dashboards"] if d.get("uid")}
    live_folder_by_uid = {str(f["uid"]): f for f in live_inv["folders"] if f.get("uid")}
    live_folder_by_title_norm: Dict[str, List[Dict[str, Any]]] = {}
    for f in live_inv["folders"]:
        tn = str(f.get("title") or "").strip().lower()
        if tn:
            live_folder_by_title_norm.setdefault(tn, []).append(f)
    live_title_in_folder: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for td in live_inv["dashboards"]:
        f_uid = str(td.get("folderUid") or "") if int(td.get("folderId") or 0) > 0 else ""
        live_title_in_folder.setdefault(
            (f_uid, str(td.get("title") or "").strip().lower()), []
        ).append(td)
    live_ds_by_uid = {str(d["uid"]): d for d in live_inv["datasources"] if d.get("uid")}
    snap_folder_by_uid = {str(f["uid"]): f for f in snap_folders if isinstance(f, dict) and f.get("uid")}

    # Plan per-dashboard restore
    restore_items: List[Dict[str, Any]] = []
    planned_dashboards: Dict[str, Dict[str, Any]] = {}
    needed_folders: Dict[str, Dict[str, Any]] = {}
    seen_plan_uids: Set[str] = set()
    seen_plan_titles: Dict[Tuple[str, str], str] = {}

    for entry in selected_entries:
        uid = str(entry["uid"])
        doc = loaded_docs[uid]
        dash = doc["dashboard"]
        meta = doc["meta"]

        title = str(dash.get("title") or entry.get("title") or "")
        folder_id = int(meta.get("folderId") or 0)
        folder_uid = str(meta.get("folderUid") or "") if folder_id > 0 else ""
        folder_title = (
            str(meta.get("folderTitle") or (snap_folder_by_uid.get(folder_uid) or {}).get("title") or "")
            if folder_uid
            else "General"
        )
        prov_ext = str(meta.get("provisionedExternalId") or "")
        is_prov = bool(meta.get("provisioned") or prov_ext or entry.get("provisioned"))

        rec: Dict[str, Any] = {
            "uid": uid,
            "title": title,
            "folder_uid": folder_uid,
            "folder_title": folder_title or "General",
            "provisioned": is_prov,
            "provisioned_external_id": prov_ext,
            "status": "pending",
            "reasons": [],
            "warnings": [],
        }

        # 1. Skip file-provisioned dashboards via API (including allowUiUpdates=true via provisionedExternalId)
        if is_prov:
            rec["status"] = "skipped_provisioned"
            rec["reasons"].append(
                "File-provisioned dashboard (provisioned=%s, provisionedExternalId=%r) is not restored via HTTP API; "
                "restore the original JSON file through Grafana provisioning mounts instead."
                % (bool(meta.get("provisioned")), prov_ext)
            )
            restore_items.append(rec)
            continue

        # 2. Protect ALL pre-existing target dashboards (never overwrite or delete)
        if uid in live_dash_by_uid:
            rec["status"] = "skipped_existing_uid"
            rec["reasons"].append(
                "Dashboard uid=%r already exists on target (protected; never overwritten)." % uid
            )
            restore_items.append(rec)
            continue

        if uid in live_folder_by_uid:
            rec["status"] = "blocked_uid_collides_with_folder"
            rec["reasons"].append(
                "Target already has a folder with uid=%r (title=%r)."
                % (uid, live_folder_by_uid[uid].get("title"))
            )
            restore_items.append(rec)
            continue

        # 3. Validate folder identity & plan folder creation only if missing
        folder_needs_create = False
        if folder_uid:
            if not validate_uid_syntax(folder_uid):
                rec["status"] = "blocked_invalid_folder_uid"
                rec["reasons"].append("Invalid folder UID %r in snapshot." % folder_uid)
                restore_items.append(rec)
                continue
            if folder_uid in live_folder_by_uid:
                live_ftitle = str(live_folder_by_uid[folder_uid].get("title") or "")
                if folder_title and live_ftitle != folder_title:
                    rec["status"] = "blocked_folder_title_conflict"
                    rec["reasons"].append(
                        "Target folder uid=%r exists with conflicting title %r (snapshot expected %r)."
                        % (folder_uid, live_ftitle, folder_title)
                    )
                    restore_items.append(rec)
                    continue
            elif folder_uid in live_dash_by_uid:
                rec["status"] = "blocked_folder_uid_collides_with_dashboard"
                rec["reasons"].append(
                    "Cannot recreate folder uid=%r: target already has a dashboard with that UID."
                    % folder_uid
                )
                restore_items.append(rec)
                continue
            else:
                if not folder_title:
                    rec["status"] = "blocked_missing_folder_title"
                    rec["reasons"].append(
                        "Cannot recreate missing folder uid=%r: title missing in snapshot." % folder_uid
                    )
                    restore_items.append(rec)
                    continue
                same_title = live_folder_by_title_norm.get(folder_title.strip().lower(), [])
                if same_title:
                    rec["status"] = "blocked_folder_title_conflict"
                    rec["reasons"].append(
                        "Cannot recreate folder uid=%r title=%r: live target already has folder(s) with that title (%s)."
                        % (
                            folder_uid,
                            folder_title,
                            ", ".join("%s (%s)" % (f["title"], f["uid"]) for f in same_title),
                        )
                    )
                    restore_items.append(rec)
                    continue
                folder_needs_create = True

        # 4. Check title-in-folder conflict against live target dashboards
        t_norm = title.strip().lower()
        existing_same_title = live_title_in_folder.get((folder_uid, t_norm), [])
        if existing_same_title:
            rec["status"] = "blocked_title_in_folder_conflict"
            rec["reasons"].append(
                "Target folder %r (%s) already contains dashboard titled %r with UID(s): %s."
                % (
                    rec["folder_title"],
                    folder_uid or "General",
                    title,
                    ", ".join(str(x.get("uid")) for x in existing_same_title),
                )
            )
            restore_items.append(rec)
            continue

        # 5. Validate alerts, library panels, and target datasource bindings (no remapping!)
        ds_blocks, ds_warns = _validate_restore_dashboard(
            dash=dash,
            live_target_datasources=live_inv["datasources"],
            snapshot_datasources=snap_datasources,
        )
        rec["warnings"].extend(ds_warns)
        if ds_blocks:
            rec["status"] = "blocked_validation"
            rec["reasons"].extend(ds_blocks)
            restore_items.append(rec)
            continue

        # 6. Plan-internal collision guards
        if uid in seen_plan_uids or (folder_uid, t_norm) in seen_plan_titles:
            rec["status"] = "blocked_plan_collision"
            rec["reasons"].append(
                "Snapshot contains duplicate UID or (folder, title) collision for uid=%r title=%r."
                % (uid, title)
            )
            restore_items.append(rec)
            continue

        seen_plan_uids.add(uid)
        seen_plan_titles[(folder_uid, t_norm)] = uid
        restore_payload = copy.deepcopy(dash)
        restore_payload["id"] = None
        restore_payload["uid"] = uid
        restore_payload["version"] = 0
        planned_dashboards[uid] = restore_payload
        rec["status"] = "planned"

        if folder_needs_create:
            if folder_uid not in needed_folders:
                needed_folders[folder_uid] = {
                    "uid": folder_uid,
                    "title": folder_title,
                    "needed_by": [],
                }
            needed_folders[folder_uid]["needed_by"].append(uid)

        restore_items.append(rec)

    folder_results: List[Dict[str, Any]] = []
    if not apply_mode:
        for f in sorted(needed_folders.values(), key=lambda x: (x["title"].lower(), x["uid"])):
            folder_results.append(
                {
                    "uid": f["uid"],
                    "title": f["title"],
                    "status": "planned_create",
                    "detail": "needed by %d dashboard(s)" % len(f["needed_by"]),
                }
            )
    else:
        # 1. Create missing needed folders only
        failed_folder_uids: Dict[str, str] = {}
        for f in sorted(needed_folders.values(), key=lambda x: (x["title"].lower(), x["uid"])):
            f_uid = f["uid"]
            f_title = f["title"]
            try:
                post_status, created = tgt_client.create_folder(uid=f_uid, title=f_title)
                if (
                    post_status == 200
                    and str(created.get("uid") or "") == f_uid
                    and str(created.get("title") or "") == f_title
                ):
                    folder_results.append(
                        {"uid": f_uid, "title": f_title, "status": "created", "detail": "id=%s" % created.get("id")}
                    )
                else:
                    existing = None
                    try:
                        existing = tgt_client.get_folder_by_uid(f_uid)
                    except HttpRequestError:
                        existing = None
                    if existing is not None and str(existing.get("title") or "") == f_title:
                        folder_results.append(
                            {
                                "uid": f_uid,
                                "title": f_title,
                                "status": "created_confirmed_after_timeout",
                                "detail": "Re-read confirmed exact folder uid+title after HTTP %d" % post_status,
                            }
                        )
                    else:
                        err_msg = "Folder POST HTTP %d did not confirm uid=%r title=%r" % (post_status, f_uid, f_title)
                        failed_folder_uids[f_uid] = err_msg
                        folder_results.append({"uid": f_uid, "title": f_title, "status": "failed", "detail": err_msg})
            except HttpRequestError as exc:
                existing = None
                try:
                    existing = tgt_client.get_folder_by_uid(f_uid)
                except HttpRequestError:
                    existing = None
                if existing is not None and str(existing.get("title") or "") == f_title:
                    folder_results.append(
                        {
                            "uid": f_uid,
                            "title": f_title,
                            "status": "race_exists_reused" if exc.status in (409, 412) else "created_confirmed_after_timeout",
                            "detail": "Re-read confirmed exact folder uid+title after %s" % exc,
                        }
                    )
                else:
                    err_msg = str(exc)
                    if existing is not None:
                        err_msg = "Folder uid=%r appeared with conflicting title %r (expected %r)" % (
                            f_uid,
                            existing.get("title"),
                            f_title,
                        )
                    failed_folder_uids[f_uid] = err_msg
                    folder_results.append({"uid": f_uid, "title": f_title, "status": "failed", "detail": err_msg})

        # 2. Restore missing dashboards (create-only POST + GET confirmation)
        for rec in restore_items:
            if rec["status"] != "planned":
                continue
            uid = rec["uid"]
            f_uid = rec["folder_uid"]
            if f_uid and f_uid in failed_folder_uids:
                rec["status"] = "failed_folder_creation"
                rec["reasons"].append("Folder uid=%r creation failed: %s" % (f_uid, failed_folder_uids[f_uid]))
                continue
            payload = planned_dashboards[uid]
            msg = "Restored from snapshot %s" % manifest.get("run_id")
            try:
                post_status, resp = tgt_client.create_dashboard_only(
                    dashboard=payload,
                    folder_uid=f_uid,
                    message=msg,
                )
                rec["apply_response"] = {
                    "http_status": post_status,
                    "id": resp.get("id"),
                    "uid": resp.get("uid"),
                    "version": resp.get("version"),
                    "status": resp.get("status"),
                }
                # Confirm true POST success and verify by GET
                live_after = tgt_client.get_dashboard_by_uid(uid)
                if live_after is None:
                    rec["status"] = "failed_post_unconfirmed"
                    rec["reasons"].append(
                        "POST returned HTTP %d (status=%r), but GET /api/dashboards/uid/%s returned 404."
                        % (post_status, resp.get("status"), uid)
                    )
                    continue
                diffs = compare_planned_vs_live_target(
                    planned_dash=payload,
                    expected_folder_uid=f_uid,
                    live_doc=live_after,
                    live_target_ds_by_uid=live_ds_by_uid,
                    allow_valid_string_refs=True,
                )
                if diffs:
                    rec["status"] = "failed_post_mismatch"
                    rec["reasons"].append(
                        "Post-restore GET verification failed: %s" % " | ".join(diffs)
                    )
                elif post_status == 200 and resp.get("status") == "success" and str(resp.get("uid") or "") == uid:
                    rec["status"] = "restored"
                else:
                    rec["status"] = "restored_confirmed_via_get"
                    rec["warnings"].append(
                        "POST returned HTTP %d (status=%r), verified exact restored dashboard via GET."
                        % (post_status, resp.get("status"))
                    )
            except HttpRequestError as exc:
                if exc.status in (409, 412):
                    rec["status"] = "race_conflict_protected"
                    rec["reasons"].append("Create-only protection prevented overwrite (HTTP %d): %s" % (exc.status, exc))
                elif exc.is_timeout or exc.status is None or exc.status in (502, 503, 504):
                    reread = None
                    try:
                        reread = tgt_client.get_dashboard_by_uid(uid)
                    except HttpRequestError:
                        reread = None
                    if reread is not None:
                        diffs = compare_planned_vs_live_target(
                            planned_dash=payload,
                            expected_folder_uid=f_uid,
                            live_doc=reread,
                            live_target_ds_by_uid=live_ds_by_uid,
                            allow_valid_string_refs=True,
                        )
                        if not diffs:
                            rec["status"] = "restored_confirmed_via_get"
                            rec["warnings"].append(
                                "POST error (%s) but GET verified exact restored dashboard." % exc
                            )
                        else:
                            rec["status"] = "failed_post_mismatch"
                            rec["reasons"].append(
                                "POST error (%s) and GET found mismatched dashboard: %s"
                                % (exc, " | ".join(diffs))
                            )
                    else:
                        rec["status"] = "failed_ambiguous_post"
                        rec["reasons"].append(
                            "POST error (%s) and GET found no dashboard uid=%r; safe to re-run restore --apply."
                            % (exc, uid)
                        )
                else:
                    rec["status"] = "failed_post"
                    rec["reasons"].append("POST /api/dashboards/db failed: %s" % exc)

    # Write restore report (JSON + CSV + summary)
    run_id = make_run_id("restore-apply" if apply_mode else "restore-dryrun")
    report_dir = reports_root / run_id
    ensure_private_dir(report_dir)

    counts: Dict[str, int] = {}
    for rec in restore_items:
        counts[rec["status"]] = counts.get(rec["status"], 0) + 1

    report = {
        "tool_version": TOOL_VERSION,
        "command": "restore",
        "mode": mode,
        "run_id": run_id,
        "generated_at": utc_now_iso(),
        "from_backup": str(snapshot_dir),
        "target_url": tgt_client.base_url,
        "target_org_id": live_org_id,
        "counts": counts,
        "total_dashboards": len(restore_items),
        "folders": folder_results,
        "warnings": cfg_warnings + client_warnings + live_inv["warnings"],
        "dashboards": restore_items,
    }
    json_path = report_dir / "restore-report.json"
    csv_path = report_dir / "restore-report.csv"
    summary_path = report_dir / "summary.txt"
    write_private_json(json_path, report)

    fd = os.open(str(csv_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["uid", "title", "folder_uid", "folder_title", "provisioned", "status", "reasons", "warnings"])
        for rec in restore_items:
            w.writerow(
                [
                    rec["uid"],
                    rec["title"],
                    rec["folder_uid"],
                    rec["folder_title"],
                    str(rec["provisioned"]),
                    rec["status"],
                    " ; ".join(rec["reasons"]),
                    " ; ".join(rec["warnings"]),
                ]
            )
        fh.flush()
        os.fsync(fh.fileno())

    lines = [
        "=== Grafana 目标端快照恢复报告 (%s) ==="
        % ("APPLY 正式恢复" if apply_mode else "DRY-RUN 演练，无远程写入"),
        "Run ID: %s" % run_id,
        "时间 (UTC): %s" % report["generated_at"],
        "快照来源: %s" % snapshot_dir,
        "目标端: %s (Org ID: %s)" % (tgt_client.base_url, live_org_id),
        "",
        "[汇总统计] 总计: %d" % len(restore_items),
    ]
    for k in sorted(counts.keys()):
        lines.append("  - %s: %d" % (k, counts[k]))

    if folder_results:
        lines.append("")
        lines.append("[目录恢复]")
        for fr in folder_results:
            lines.append("  - uid=%r title=%r status=%s (%s)" % (fr["uid"], fr["title"], fr["status"], fr["detail"]))

    clean_statuses = {
        "planned",
        "restored",
        "restored_confirmed_via_get",
        "skipped_existing_uid",
        "skipped_provisioned",
    }
    issues = [r for r in restore_items if r["status"] not in clean_statuses]
    if issues:
        lines.append("")
        lines.append("[阻塞 / 冲突 / 失败明细 (%d)]" % len(issues))
        for r in issues:
            lines.append("  * [%s] uid=%r title=%r" % (r["status"], r["uid"], r["title"]))
            for reason in r["reasons"]:
                lines.append("      原因: %s" % reason)

    lines.extend(
        [
            "",
            "输出文件:",
            "  JSON 报告: %s" % json_path,
            "  CSV 报告:  %s" % csv_path,
            "  摘要文件:  %s" % summary_path,
        ]
    )
    summary_text = "\n".join(lines) + "\n"
    write_private_text(summary_path, summary_text)
    sys.stdout.write(summary_text)

    has_issues = bool(issues) or any(fr["status"] == "failed" for fr in folder_results)
    return EXIT_PARTIAL_OR_BLOCKED if has_issues else EXIT_OK


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grafana_migrate.py",
        description="Grafana 8.1.7 -> 9.5.3 Classic HTTP API Dashboard Migration Toolkit (stdlib Python 3.8+).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="grafana-migration-toolkit %s (Python %d.%d.%d)"
        % (TOOL_VERSION, sys.version_info[0], sys.version_info[1], sys.version_info[2]),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Read-only preflight check & inventory.")
    p_check.add_argument("--config", default="config.env", help="Path to config.env")
    p_check.add_argument(
        "--datasource-mapping",
        default="",
        help="Optional datasource-mapping.json to validate during check",
    )

    p_mig = sub.add_parser(
        "migrate",
        help="Dry-run (default, no remote writes) or apply (--apply) dashboard migration.",
    )
    p_mig.add_argument("--config", default="config.env", help="Path to config.env")
    p_mig.add_argument("--datasource-mapping", default="", help="Path to datasource-mapping.json")
    p_mig.add_argument("--folder-mapping", default="", help="Path to folder-mapping.json")
    p_mig.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Explicitly execute remote POST writes (default is read-only dry-run).",
    )
    p_mig.add_argument(
        "--backup-target-scope",
        choices=("all", "collisions"),
        default="",
        help="Target backup scope: 'all' (default) or 'collisions'.",
    )
    p_mig.add_argument(
        "--legacy-alerts",
        choices=("block", "strip"),
        default="",
        help="Policy for Grafana 8 embedded panel.alert: 'block' (default) or 'strip'.",
    )
    p_mig.add_argument(
        "--library-panels",
        choices=("block", "unlink"),
        default="",
        help="Policy for libraryPanel references: 'block' (default) or 'unlink'.",
    )
    p_mig.add_argument(
        "--only-uid",
        action="append",
        default=[],
        help="Restrict migration to specific source dashboard UID(s) (repeatable).",
    )

    p_ver = sub.add_parser("verify", help="Read-only verification of migrated dashboards on target.")
    p_ver.add_argument("--config", default="config.env", help="Path to config.env")
    p_ver.add_argument("--run-dir", default="", help="Path to backup/<run_id> directory")
    p_ver.add_argument("--plan", default="", help="Direct path to planned/plan.json")

    p_bak = sub.add_parser(
        "backup",
        help="Read-only post-migration snapshot backup of target Grafana 9.5.3 dashboards/folders/datasources.",
    )
    p_bak.add_argument("--config", default="config.env", help="Path to config.env (TARGET_* only required)")

    p_res = sub.add_parser(
        "restore",
        help="Restore missing custom dashboards/folders to the same Grafana 9.5.3 instance (dry-run by default).",
    )
    p_res.add_argument("--config", default="config.env", help="Path to config.env (TARGET_* only required)")
    p_res.add_argument(
        "--from-backup",
        required=True,
        help="Path to snapshot directory created by backup.sh (backup/snapshot-*)",
    )
    p_res.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Explicitly execute create-only restore POST writes (default is read-only dry-run).",
    )
    p_res.add_argument(
        "--only-uid",
        action="append",
        default=[],
        help="Restrict restore to specific dashboard UID(s) (repeatable).",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE

    try:
        if args.command == "check":
            return cmd_check(args)
        if args.command == "migrate":
            return cmd_migrate(args)
        if args.command == "verify":
            return cmd_verify(args)
        if args.command == "backup":
            return cmd_backup(args)
        if args.command == "restore":
            return cmd_restore(args)
        return EXIT_USAGE
    except (MigrationError, HttpRequestError) as exc:
        sys.stderr.write("ERROR: %s\n" % exc)
        return EXIT_FATAL
    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted by user.\n")
        return EXIT_FATAL


if __name__ == "__main__":
    sys.exit(main())
