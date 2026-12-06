"""Legal notice payloads: the sign-in text, and the banners of the scan pages."""

from __future__ import annotations

from pydantic import BaseModel

from app.services.settings_sections import LegalTone


class LoginNotice(BaseModel):
    """The sign-in notice, shown once an analyst is signed in and has not accepted it."""

    enabled: bool
    title: str
    body: str
    version: str
    pending: bool


class Banner(BaseModel):
    enabled: bool
    tone: LegalTone
    title: str
    body: str


class LegalBanners(BaseModel):
    """Both banners, readable without a session: they only carry public text."""

    scan_banner: Banner
    public_banner: Banner
