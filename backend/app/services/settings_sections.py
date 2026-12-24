"""Declaration of every settings section an administrator edits.

Each section is a Pydantic model: its fields, their bounds and the reason they
exist. `app_settings` stores, seals and serves them; this module only says what
they are, so adding a subsystem is one model and two dictionary entries.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

PEM_HEADER = "-----BEGIN CERTIFICATE-----"
# Each part can match in exactly one way: with the dot excluded from the
# character classes the engine has nothing to backtrack over, so a crafted
# address cannot make this quadratic.
EMAIL_RE = re.compile(r"^[^@\s<>,;]{1,64}@[^@\s<>,;.]{1,63}(\.[^@\s<>,;.]{1,63}){1,8}$")
# httpx speaks HTTP, HTTPS and SOCKS5 (with or without authentication). SOCKS4
# and SOCKS4A are not supported by the client library, so they are refused
# here instead of failing later, inside an analyzer run.
_PROXY_URL = re.compile(r"^(https?|socks5h?)://[^\s]+$")
MAX_PROXY_PROFILES = 32
_SERVER_URL = re.compile(r"^https?://[^\s/]+(/[^\s]*)?$")
LDAP_URL_PATTERN = r"^(?i:ldaps?)://[^\s/]+(:\d{1,5})?/?$"


class ProxyProfile(BaseModel):
    """One named proxy an analysis can be sent through.

    `red_approved` is the only thing that lets a TLP:RED job leave through it.
    Its password is not in this model: it is sealed apart, keyed by name, so a
    profile can be listed and edited without the secret ever being read back.
    """

    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    url: str = Field(min_length=1, max_length=1024)
    username: str = Field("", max_length=256)
    red_approved: bool = False

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        value = value.strip()
        if not _PROXY_URL.match(value):
            raise ValueError(
                "a proxy URL is expected: http://, https://, socks5:// or socks5h://, "
                "for example socks5h://tor.internal:9050 (SOCKS4 and SOCKS4A are not supported)"
            )
        if "@" in value.split("://", 1)[1]:
            raise ValueError("put the credentials in their own fields, not in the URL")
        return value


class NetworkSettings(BaseModel):
    """Outbound access: the proxy to go through, and the authorities to trust.

    Every call an analyzer, a connector or the assistant makes goes through the
    central HTTP client, so what is set here applies to all of them at once.

    The certificate bundle exists because an inspecting TLS proxy, or an
    internal service with a private PKI, presents a certificate no public store
    knows. The alternative an operator reaches for is disabling verification,
    which is why there is no switch for that: trusting your own authority is the
    supported answer.
    """

    http_proxy: str = Field("", max_length=1024)
    https_proxy: str = Field("", max_length=1024)
    no_proxy: str = Field("localhost,127.0.0.1", max_length=2048)
    proxy_username: str = Field("", max_length=256)
    proxy_password: str = Field("", max_length=1024)
    # Named proxies an analysis can be sent through, chosen per analyzer. Each
    # carries a kind of its own (HTTP, SOCKS4A, SOCKS5...), so one instance can
    # reach a Tor relay, a corporate egress and a plain HTTP gateway at once.
    proxy_profiles: list[ProxyProfile] = Field(default_factory=list, max_length=MAX_PROXY_PROFILES)
    # Passwords of the profiles above, sealed as one value, keyed by profile name.
    proxy_passwords: dict[str, str] = Field(default_factory=dict)
    # Profile used by an analyzer with no entry of its own, and by anything that
    # is not an analyzer. Empty means the proxy configured above, or none.
    proxy_default: str = Field("", max_length=64)
    # Analyzer name to profile name. An analyzer with no entry uses the default.
    proxy_assignments: dict[str, str] = Field(default_factory=dict)
    # Additional authorities in PEM form, for an internal root CA or a company
    # TLS-inspecting proxy. Appended to the system store, never replacing it.
    ca_bundle: str = Field("", max_length=1_048_576)

    @field_validator("http_proxy", "https_proxy")
    @classmethod
    def _proxy(cls, value: str) -> str:
        value = value.strip()
        if value and not _PROXY_URL.match(value):
            raise ValueError("a proxy URL is expected, for example http://proxy.internal:3128")
        return value

    @model_validator(mode="after")
    def _proxy_references(self) -> NetworkSettings:
        names = {profile.name for profile in self.proxy_profiles}
        if len(names) != len(self.proxy_profiles):
            raise ValueError("two proxy profiles share a name")
        dangling = {self.proxy_default, *self.proxy_assignments.values()} - names - {""}
        if dangling:
            raise ValueError(f"unknown proxy profile: {', '.join(sorted(dangling))}")
        stray = set(self.proxy_passwords) - names
        if stray:
            raise ValueError("a password is kept for a profile that does not exist")
        return self

    @field_validator("ca_bundle")
    @classmethod
    def _pem(cls, value: str) -> str:
        value = value.strip()
        if value and PEM_HEADER not in value:
            raise ValueError("one or more PEM certificates are expected")
        return value

    @property
    def configured(self) -> bool:
        return bool(self.http_proxy or self.https_proxy or self.ca_bundle)


class AssistantSettings(BaseModel):
    """The in-application assistant: a chatbot answering about the jobs.

    The model runs on a server of your own — Ollama, or anything speaking the
    OpenAI API (vLLM, llama.cpp, LocalAI, TGI). XenoProxy is its only client: the
    browser never calls it, and the connection uses the proxy and the
    certificate authorities of the Network section.
    """

    enabled: bool = False
    # ollama: /api/tags, /api/chat · openai: /v1/models, /v1/chat/completions
    provider: Literal["ollama", "openai"] = "ollama"
    base_url: str = Field("", max_length=1024)
    # Most local inference servers have no authentication at all.
    api_key: str = Field("", max_length=1024)
    # Extra headers for a gateway that wants its own routing or tenant key.
    headers: dict[str, str] = Field(default_factory=dict)
    model: str = Field("", max_length=256)
    timeout: int = Field(120, ge=5, le=900)

    # Generation. A server silently ignores what it does not support, so the
    # interface shows what the chosen API would actually receive.
    temperature: float = Field(0.2, ge=0, le=2)
    top_p: float = Field(0.95, ge=0, le=1)
    # Ollama: num_predict · OpenAI: max_tokens
    max_tokens: int = Field(2048, ge=64, le=32768)
    # Ollama: num_ctx. 0 leaves it to the server, which often means a small
    # window; raise it when the agent reads large tool results.
    context_tokens: int = Field(0, ge=0, le=1_048_576)
    stop: list[str] = Field(default_factory=list)
    history_messages: int = Field(20, ge=2, le=200)

    # Agent mode: the model calls the XenoProxy API through the session of the
    # analyst who is chatting, so it can never do what that analyst could not.
    agent_enabled: bool = False
    max_steps: int = Field(8, ge=1, le=30)
    # Tools that change something: submit a scan, tag a job. They still obey the
    # analyst's permissions, and a write is confirmed before it runs.
    allow_writes: bool = False

    # Who may use the assistant: these groups and these accounts. Everyone when
    # both are empty; administrators always.
    groups: list[str] = Field(default_factory=list, max_length=50)
    # Empty uses the prompt shipped with the application.
    system_prompt: str = Field("", max_length=32_768)
    # Conversations older than this are purged; 0 keeps them.
    retention_days: int = Field(30, ge=0, le=3650)
    rate_per_minute: int = Field(20, ge=1, le=600)

    @field_validator("base_url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value and not _SERVER_URL.match(value):
            raise ValueError(
                "the address of the inference server is expected, for example "
                "http://ollama.internal:11434"
            )
        return value

    @field_validator("stop")
    @classmethod
    def _stop(cls, value: list[str]) -> list[str]:
        kept = [entry for entry in (str(item) for item in value) if entry]
        if len(kept) > 8:
            raise ValueError("at most 8 stop sequences")
        if any(len(entry) > 200 for entry in kept):
            raise ValueError("a stop sequence is at most 200 characters")
        return kept

    @field_validator("headers")
    @classmethod
    def _headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 20:
            raise ValueError("at most 20 headers")
        for name, content in value.items():
            if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name):
                raise ValueError(f"'{name}' is not a valid header name")
            if len(str(content)) > 1024:
                raise ValueError(f"the value of '{name}' is too long")
            # A header XenoProxy sets itself must not be overridable from settings.
            if name.lower() in {"host", "content-length", "authorization"}:
                raise ValueError(f"'{name}' is set by XenoProxy and cannot be overridden")
        return {name: str(content) for name, content in value.items()}

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.model)


class OidcSettings(BaseModel):
    """Single sign-on with OpenID Connect, authorization code flow with PKCE.

    Every field can also be pinned by an environment variable. A value coming
    from the environment wins and is shown read-only in the interface, so a
    headless deployment stays authoritative and nobody can widen it from a
    browser.
    """

    enabled: bool = False
    label: str = Field("Single sign-on", max_length=64)
    issuer: str = Field("", max_length=1024)
    client_id: str = Field("", max_length=256)
    client_secret: str = Field("", max_length=1024)
    scopes: str = Field("openid profile email", max_length=512)
    groups_claim: str = Field("groups", max_length=128)
    admin_group: str = Field("xenoproxy-admins", max_length=256)
    # Create an account on the first successful sign-in.
    auto_provision: bool = True

    @field_validator("issuer")
    @classmethod
    def _issuer(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if value and not value.startswith("https://"):
            # The discovery document and the signing keys are what authenticate
            # the provider; fetching them over plain HTTP authenticates nothing.
            raise ValueError("the issuer must be an https:// address")
        return value

    @property
    def configured(self) -> bool:
        return bool(self.issuer and self.client_id)


class LdapSettings(BaseModel):
    """Authentication against a directory, over LDAPS or StartTLS.

    The filters take `{username}` and `{user_dn}`. The value substituted into
    them is escaped before the query is built, so a user name cannot alter the
    filter it appears in.
    """

    enabled: bool = False
    label: str = Field("Company directory", max_length=64)
    server_url: str = Field("", max_length=1024)
    start_tls: bool = False
    timeout: int = Field(10, ge=1, le=120)
    bind_dn: str = Field("", max_length=1024)
    bind_password: str = Field("", max_length=1024)
    user_base_dn: str = Field("", max_length=1024)
    user_filter: str = Field("(&(objectClass=person)(uid={username}))", max_length=1024)
    username_attr: str = Field("uid", max_length=64)
    display_name_attr: str = Field("cn", max_length=64)
    email_attr: str = Field("mail", max_length=64)
    group_mode: Literal["memberof", "search", "none"] = "memberof"
    group_base_dn: str = Field("", max_length=1024)
    group_filter: str = Field("(&(objectClass=groupOfNames)(member={user_dn}))", max_length=1024)
    group_name_attr: str = Field("cn", max_length=64)
    admin_group: str = Field("", max_length=256)
    # Create an account on the first successful sign-in.
    auto_provision: bool = True

    @field_validator("server_url")
    @classmethod
    def _server(cls, value: str) -> str:
        value = value.strip()
        if value and not re.match(LDAP_URL_PATTERN, value):
            raise ValueError("an ldaps:// or ldap:// address is expected")
        return value

    @field_validator("user_filter", "group_filter")
    @classmethod
    def _filter(cls, value: str) -> str:
        value = value.strip()
        if value and value.count("(") != value.count(")"):
            raise ValueError("unbalanced parentheses in the filter")
        return value

    @model_validator(mode="after")
    def _encrypted(self) -> LdapSettings:
        if self.server_url.lower().startswith("ldap://") and not self.start_tls:
            raise ValueError("an ldap:// address needs StartTLS: the bind sends a password")
        return self

    @property
    def configured(self) -> bool:
        return bool(self.server_url and self.user_base_dn)


class SmtpSettings(BaseModel):
    """Outgoing mail server, used by the notification channels of type e-mail."""

    host: str = Field("", max_length=256)
    port: int = Field(587, ge=1, le=65535)
    # starttls: upgraded in place (587) · tls: TLS from the start (465) ·
    # none: a relay on the local network that offers no encryption.
    security: Literal["starttls", "tls", "none"] = "starttls"
    username: str = Field("", max_length=256)
    password: str = Field("", max_length=1024)
    sender: str = Field("", max_length=320)
    timeout: int = Field(20, ge=1, le=120)

    @field_validator("sender")
    @classmethod
    def _sender(cls, value: str) -> str:
        value = value.strip()
        if value and not EMAIL_RE.match(value):
            raise ValueError("an e-mail address is expected")
        return value

    @property
    def configured(self) -> bool:
        return bool(self.host and self.sender)


class NotificationsSettings(BaseModel):
    """When XenoProxy tells someone that a job finished badly.

    A notification goes out for a finished job whose verdict reaches the floor,
    which is what keeps a quiet instance quiet. The webhook is signed the way
    every outbound webhook is signed, so a receiver can verify it came from
    here.
    """

    enabled: bool = False
    minimum_verdict: Literal["clean", "unknown", "suspicious", "malicious"] = "malicious"
    email_enabled: bool = False
    recipients: list[str] = Field(default_factory=list, max_length=50)
    webhook_enabled: bool = False
    webhook_url: str = Field("", max_length=1024)
    webhook_signing_key: str = Field("", max_length=1024)
    # A burst of malicious verdicts must not become a burst of mail.
    max_per_hour: int = Field(20, ge=1, le=1000)

    @field_validator("recipients")
    @classmethod
    def _recipients(cls, value: list[str]) -> list[str]:
        kept: list[str] = []
        for entry in value:
            address = str(entry).strip()
            if not address:
                continue
            if not EMAIL_RE.match(address):
                raise ValueError(f"'{address}' is not an e-mail address")
            kept.append(address)
        return kept

    @field_validator("webhook_url")
    @classmethod
    def _webhook(cls, value: str) -> str:
        value = value.strip()
        if value and not _SERVER_URL.match(value):
            raise ValueError("an http:// or https:// address is expected")
        return value

    @property
    def configured(self) -> bool:
        return bool(
            (self.email_enabled and self.recipients) or (self.webhook_enabled and self.webhook_url)
        )


class McpSettings(BaseModel):
    """The two MCP servers an AI agent drives XenoProxy through.

    Both are off by default. They are reached with a personal API token, and the
    token is what carries the rights: the user server applies exactly the
    permissions of the account that owns it.

    The administration server does **not** elevate anything. It offers the
    administration tools, and it only accepts a token belonging to an account
    that is already an administrator and is named in `admin_usernames`. An agent
    therefore never gains a right its account does not have, which removes the
    escalation path an elevating server would create.
    """

    user_enabled: bool = False
    admin_enabled: bool = False
    # The administration server offers only the tools that read. Use it to let
    # an agent inspect a configuration without being able to change it.
    read_only: bool = False
    # Accounts allowed on the administration server. Empty means nobody, so
    # enabling the server is not on its own enough to reach it.
    admin_usernames: list[str] = Field(default_factory=list, max_length=20)
    # Groups allowed on the user server. Empty means every account may use it.
    user_groups: list[str] = Field(default_factory=list, max_length=50)
    # Characters of one tool answer. Past this it is cut with a note, because a
    # provider payload is large enough to fill a context window on its own.
    max_result_chars: int = Field(60_000, ge=2_000, le=400_000)

    @field_validator("admin_usernames", "user_groups")
    @classmethod
    def _names(cls, value: list[str]) -> list[str]:
        kept = [str(entry).strip().lower() for entry in value if str(entry).strip()]
        return list(dict.fromkeys(kept))


_ANALYZER_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
IOC_TYPES: tuple[str, ...] = ("ip", "domain", "url", "hash", "file", "phone", "crypto", "generic")
# Initial reliability of the two analyzers the first calibration relied on, in percent.
DEFAULT_RELIABILITY: dict[str, float] = {"virustotal": 90.0, "abuseipdb": 70.0}
# Half-life in days per observable type. An IP changes hands quickly, a domain
# more slowly, and a file hash names the same bytes for ever, so it never decays.
DEFAULT_HALF_LIFE_DAYS: dict[str, float | None] = {
    "ip": 30.0,
    "domain": 180.0,
    "url": 60.0,
    "hash": None,
    "file": None,
    "phone": 365.0,
    "crypto": 365.0,
    "generic": 180.0,
}


def _named_percentages(value: dict[str, float]) -> dict[str, float]:
    if len(value) > 200:
        raise ValueError("at most 200 analyzers can carry a reliability")
    kept: dict[str, float] = {}
    for name, number_value in value.items():
        key = str(name).strip().lower()
        if not _ANALYZER_NAME.fullmatch(key):
            raise ValueError(f"'{name}' is not a valid analyzer name")
        number = float(number_value)
        if not 0 <= number <= 100:
            raise ValueError(f"the reliability of '{key}' must be between 0 and 100")
        kept[key] = number
    return kept


def _observable_type(raw: str) -> str:
    key = str(raw).strip().lower()
    if key not in IOC_TYPES:
        raise ValueError(f"'{raw}' is not an observable type")
    return key


class ScoreListEntry(BaseModel):
    """One observable on an administrator list: the allowlist or the hard-block list.

    `exact` matches the observable as written. `subdomains` also matches every name
    under it, so a domain covers its subdomains, and a URL is matched through its host.
    """

    value: str = Field(min_length=1, max_length=2048)
    match: Literal["exact", "subdomains"] = "exact"
    # Where the entry comes from: NSRL, Tranco, CERT-FR, an internal team...
    label: str = Field(default="internal", min_length=1, max_length=40)
    note: str = Field(default="", max_length=200)

    @field_validator("value")
    @classmethod
    def _value(cls, value: str) -> str:
        cleaned = value.strip().lower().rstrip(".")
        if not cleaned or any(char.isspace() for char in cleaned):
            raise ValueError("an entry is one observable, written without spaces")
        return cleaned


class XenoScoreSettings(BaseModel):
    """How the Xeno-Score is computed, what it is shown beside, and the lists that override it.

    Method `noisy-or-decay-v1`. Each analyzer that gave a definite verdict brings a
    term p x w into a Noisy-OR, S = 1 - product(1 - p x w), where p is the strength
    of its verdict and w its initial reliability for the observable type, decayed by
    the age of its last observation. Two numbers come out: the malicious score, after
    the vetoes, and the confidence, which is the share of the expected reliability that
    actually answered. The job verdict is still the worst verdict any analyzer reported.
    The score never changes it.

    A score covering fewer sources than `min_sources` reads Unknown, unless a veto
    decided it.
    """

    enabled: bool = True
    show_in_results: bool = True
    show_in_exports: bool = True
    # Initial reliability of each analyzer, in percent. Analyzers without an entry use
    # `default_reliability`. Zero leaves the analyzer out of the score and the confidence.
    reliability: dict[str, float] = Field(default_factory=lambda: dict(DEFAULT_RELIABILITY))
    # Per observable type overrides of `reliability`, e.g. {"ip": {"abuseipdb": 85}}.
    reliability_by_type: dict[str, dict[str, float]] = Field(default_factory=dict)
    default_reliability: float = Field(40.0, ge=0, le=100)
    # Strength of a verdict, in percent. A clean verdict is always worth zero.
    strength_suspicious: float = Field(50.0, ge=0, le=100)
    strength_malicious: float = Field(100.0, ge=0, le=100)
    # Half-life in days per observable type. Null means the age never decays a source of
    # that type. A type left out falls back to the built-in half-life.
    half_life_days: dict[str, float | None] = Field(
        default_factory=lambda: dict(DEFAULT_HALF_LIFE_DAYS)
    )
    # Fewer sources with a definite verdict than this: the band reads Unknown.
    min_sources: int = Field(1, ge=1, le=50)
    # From `suspicious_from` the score reads Suspicious, from `malicious_from` Malicious.
    suspicious_from: int = Field(25, ge=0, le=100)
    malicious_from: int = Field(60, ge=0, le=100)
    # A RefExposer referential the operator marked as an override forces the score to 0.
    apply_refexposer_veto: bool = True
    # Imported reference lists (see `external_lists`), each a veto to 0 when switched on.
    # Off by default: they need a list imported from the admin first.
    tranco_veto: bool = False
    nsrl_veto: bool = False
    # Observables forced to 0 (trusted lists such as NSRL or Tranco, or an internal allowlist).
    allowlist: list[ScoreListEntry] = Field(default_factory=list, max_length=5000)
    # Observables forced to 100 (hard matches such as CERT or C2). Wins over the allowlist.
    hardlist: list[ScoreListEntry] = Field(default_factory=list, max_length=5000)

    @field_validator("reliability")
    @classmethod
    def _reliability(cls, value: dict[str, float]) -> dict[str, float]:
        return _named_percentages(value)

    @field_validator("reliability_by_type")
    @classmethod
    def _reliability_by_type(
        cls, value: dict[str, dict[str, float]]
    ) -> dict[str, dict[str, float]]:
        return {
            _observable_type(kind): _named_percentages(weights) for kind, weights in value.items()
        }

    @field_validator("half_life_days")
    @classmethod
    def _half_life(cls, value: dict[str, float | None]) -> dict[str, float | None]:
        kept: dict[str, float | None] = {}
        for kind, days in value.items():
            key = _observable_type(kind)
            if days is None:
                kept[key] = None
                continue
            number = float(days)
            if not 0 < number <= 36500:
                raise ValueError(f"the half-life of '{key}' must be between 0 and 36500 days")
            kept[key] = number
        return kept

    @model_validator(mode="after")
    def _ordered(self) -> XenoScoreSettings:
        if self.strength_suspicious > self.strength_malicious:
            raise ValueError("a Suspicious verdict cannot be stronger than a Malicious one")
        if self.suspicious_from > self.malicious_from:
            raise ValueError("the Suspicious band must start at or below the Malicious band")
        return self


LegalTone = Literal["info", "warning", "danger"]


class LegalSettings(BaseModel):
    """Legal notices: terms shown at sign-in, and banners on the scan pages.

    The login notice is a gate. Each analyst must accept it, and the acceptance
    is remembered for 24 hours; refusing it signs the analyst out. Editing the
    title or the body raises the notice version, so everyone is asked again.
    The body is Markdown, links included.

    The banners are informational and never block anything. Each is one line
    stretched across the top of the page; it may carry bold text and links.
    """

    login_enabled: bool = False
    login_title: str = Field("", max_length=200)
    login_body: str = Field("", max_length=8000)

    scan_banner_enabled: bool = False
    scan_banner_tone: LegalTone = "info"
    scan_banner_text: str = Field("", max_length=300)

    public_banner_enabled: bool = False
    public_banner_tone: LegalTone = "warning"
    public_banner_text: str = Field("", max_length=300)

    @model_validator(mode="after")
    def _filled(self) -> LegalSettings:
        if self.login_enabled and not self.login_body.strip():
            raise ValueError("the sign-in notice needs a body to be shown")
        for label, enabled, text in (
            ("scan", self.scan_banner_enabled, self.scan_banner_text),
            ("public", self.public_banner_enabled, self.public_banner_text),
        ):
            if "\n" in text or "\r" in text:
                raise ValueError(f"the {label} banner is a single line")
            if enabled and not text.strip():
                raise ValueError(f"the {label} banner needs a text to be shown")
        return self


class InvestigationSettings(BaseModel):
    """Investigations (experimental): relational graphs grown scan by scan.

    An analyst places assets on a canvas, right-clicks one and picks a scanner; what
    the scanner finds is added as new nodes linked to it. The menu stays hidden and
    the routes answer 404 while this is off.

    Passive scanners only read what a provider already knows (DNS, RDAP, certificate
    logs, reputation feeds). Active scanners reach the target itself, for instance a
    headless browser loading the page, so the target can see the instance's address.
    Local scanners never leave the server.

    The keys below open the providers that ask for an account. A graph scanner whose key
    is empty stays listed in the menu, greyed out, with the reason.
    """

    enabled: bool = False
    passive_scans: bool = True
    active_scans: bool = False
    max_nodes: int = Field(1500, ge=50, le=10000)
    whoxy_key: str = Field("", max_length=256, title="Whoxy API key")
    whoisxml_key: str = Field("", max_length=256, title="WhoisXML API key")
    dehashed_key: str = Field("", max_length=256, title="DeHashed API key")
    scamalytics_user: str = Field("", max_length=128, title="Scamalytics user name")
    scamalytics_key: str = Field("", max_length=256, title="Scamalytics API key")
    scamalytics_host: str = Field(
        "api11", max_length=64, pattern=r"^[a-z0-9-]+$", title="Scamalytics API host"
    )
    shodan_key: str = Field(
        "",
        max_length=256,
        title="Shodan API key",
        description="Opens the pivots on favicon, certificate, JARM and other fingerprints. "
        "The search needs a paid Shodan membership.",
    )
    urlscan_key: str = Field(
        "",
        max_length=256,
        title="urlscan.io API key",
        description="Optional: the pivots on urlscan.io work without it, with a lower quota.",
    )
    webhook_url: str = Field(
        "",
        max_length=1024,
        title="Workflow webhook URL",
        description="An n8n (or any HTTP) workflow offered on every node. It receives the "
        "node and answers the entities to add.",
    )
    webhook_token: str = Field("", max_length=512, title="Workflow webhook bearer token")
    webhook_allow_private: bool = Field(
        False,
        title="Workflow webhook on a private address",
        description="Allow the workflow URL to be on the internal network.",
    )

    @model_validator(mode="after")
    def _webhook(self) -> InvestigationSettings:
        if self.webhook_url and not self.webhook_url.startswith(("https://", "http://")):
            raise ValueError("the workflow webhook must be an http or https URL")
        return self


SECTIONS: dict[str, type[BaseModel]] = {
    "legal": LegalSettings,
    "investigations": InvestigationSettings,
    "network": NetworkSettings,
    "assistant": AssistantSettings,
    "oidc": OidcSettings,
    "ldap": LdapSettings,
    "smtp": SmtpSettings,
    "notifications": NotificationsSettings,
    "mcp": McpSettings,
    "xeno_score": XenoScoreSettings,
}

# *Names* of the sealed fields of each section, never their values, so this
# mapping is safe to log.
SECRET_FIELDS: dict[str, tuple[str, ...]] = {
    "legal": (),
    "investigations": (
        "whoxy_key",
        "whoisxml_key",
        "dehashed_key",
        "scamalytics_key",
        "shodan_key",
        "urlscan_key",
        "webhook_url",
        "webhook_token",
    ),
    "network": ("proxy_password", "proxy_passwords"),
    "assistant": ("api_key", "headers"),
    "oidc": ("client_secret",),
    "ldap": ("bind_password",),
    "smtp": ("password",),
    "notifications": ("webhook_signing_key",),
    "mcp": (),
}


def describe(name: str) -> dict[str, Any]:
    """The JSON schema of a section, so the interface can render it generically."""
    return SECTIONS[name].model_json_schema()
