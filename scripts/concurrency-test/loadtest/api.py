"""Client for the local open-kritt API only (loopback hosts, no proxies)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Optional
from urllib.parse import urlsplit

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class ApiError(RuntimeError):
    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class Api:
    def __init__(self, base_url: str = "http://127.0.0.1:3002", timeout: float = 15.0, opener=None):
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or (parts.hostname or "") not in LOOPBACK_HOSTS:
            raise ValueError("the API URL must point to this host (127.0.0.1, localhost or ::1)")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        # An empty ProxyHandler ignores *_proxy environment variables: traffic stays local.
        self.opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(self, method: str, path: str, body: Optional[dict] = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(self.base_url + path, data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                text = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise ApiError(f"{method} {path} -> HTTP {exc.code}", exc.code) from None
        except (urllib.error.URLError, OSError) as exc:
            raise ApiError(f"{method} {path} failed: {type(exc).__name__}") from None
        return json.loads(text) if text else None

    def concurrency_status(self) -> dict:
        return self._request("GET", "/api/settings/concurrency") or {}

    def runtime_settings(self) -> dict:
        return self._request("GET", "/api/settings") or {}

    def scan(self, scan_id: int) -> dict:
        return self._request("GET", f"/api/scans/{int(scan_id)}") or {}

    def set_scan_status(self, scan_id: int, status: str) -> dict:
        if status not in ("paused", "pending", "stopped"):
            raise ValueError("unsupported scan status change")
        return self._request("PATCH", f"/api/scans/{int(scan_id)}", {"status": status}) or {}

    def assessment(self, assessment_id: int) -> dict:
        return self._request("GET", f"/api/assessments/{int(assessment_id)}") or {}

    def set_assessment_status(self, assessment_id: int, status: str) -> dict:
        if status not in ("pending", "stopped"):
            raise ValueError("unsupported assessment status change")
        return self._request("PATCH", f"/api/assessments/{int(assessment_id)}", {"status": status}) or {}
