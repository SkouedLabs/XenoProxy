"""Payload of the plugin alerts, shared by the admin page and the sidebar badge."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel


class PluginAlertOut(BaseModel):
    plugin: str
    label: str
    plugin_type: str
    # missing_credentials | credentials | quota | failing | health_probe
    kind: str
    # critical | warning
    severity: str
    message: str
    failures: int
    runs: int
    jobs: int
    last_seen: datetime | None = None
    last_error: str | None = None
    last_job_id: uuid.UUID | None = None


class PluginAlertsOut(BaseModel):
    days: int
    total: int
    critical: int
    items: list[PluginAlertOut]
