"""Configuration of the THOR Cloud collector.

/etc/thor-cloud/collector.ini has one section, [thor_cloud], with three keys:

  url       the THOR Cloud API endpoint (https)
  proxy     optional, http://host:port or http://user:password@host:port (HTTPS is tunnelled with CONNECT;
            https:// proxy addresses are not supported)
  ca_file   optional CA bundle; it replaces the system CA store (for example for a TLS-inspecting proxy)

Every other setting is a constant of the module that uses it. An unknown section or key is an error.
The API key is never part of the file: it is the systemd credential ``thor_cloud_api_key``. Error messages
never quote a value or a line of the file: the proxy setting may contain a password.
"""
from __future__ import annotations

import configparser
import os
import re
import ssl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

DEFAULT_CONFIG = "/etc/thor-cloud/collector.ini"
DEFAULT_URL = "https://thor-cloud.nextron-services.com/api"
# Fixed paths, also used by the systemd units, install.sh, the agent <localfile> and rules 115000/115090.
STATE_DIR = "/var/lib/thor-cloud/state"
SPOOL_DIR = "/var/lib/thor-cloud/spool"
CREDENTIAL_NAME = "thor_cloud_api_key"
SECTION = "thor_cloud"
# allow_insecure_http is for the lab only (the mock THOR Cloud API speaks plain HTTP).
KEYS = ("url", "proxy", "ca_file", "allow_insecure_http")
_DURATION = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


class ConfigError(Exception):
    """Invalid or incomplete configuration."""


def parse_duration(text: str) -> int:
    """'30s', '5m', '24h', '7d' or plain seconds -> seconds."""
    match = _DURATION.match(str(text))
    if not match:
        raise ConfigError(f"invalid duration: {text!r}")
    return int(match.group(1)) * _UNITS[match.group(2)]


@dataclass
class Config:
    url: str = DEFAULT_URL
    proxy: Optional[str] = field(default=None, repr=False)        # may contain a password
    ca_file: Optional[str] = None
    allow_insecure_http: bool = False
    api_key: str = field(default="", repr=False)


def load(path: str = DEFAULT_CONFIG, environ=os.environ, need_key: bool = True) -> Config:
    # empty_lines_in_values=False: a comment or blank line ends a value, so an indented key after it
    # (an uncommented example line) is a key of its own.
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=(";", "#"),
                                       empty_lines_in_values=False)
    try:
        if not parser.read(path, encoding="utf-8-sig"):
            raise ConfigError(f"configuration file not readable: {path}")
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: not UTF-8 text") from None
    except configparser.MissingSectionHeaderError as exc:
        raise ConfigError(f"{path}: line {exc.lineno}: the file must start with [{SECTION}]") from None
    except configparser.ParsingError as exc:
        lines = ", ".join(str(number) for number, _ in exc.errors)
        raise ConfigError(f"{path}: line {lines}: not 'key = value'") from None
    except configparser.Error as exc:                # a duplicate section or key: names no value
        raise ConfigError(f"{path}: {exc}") from None
    unknown = [s for s in parser.sections() if s != SECTION] + (["DEFAULT"] if parser.defaults() else [])
    if unknown:
        raise ConfigError(f"{path}: unknown section(s) {', '.join(unknown)}: only [{SECTION}] is used")
    values = dict(parser[SECTION]) if parser.has_section(SECTION) else {}
    unknown = sorted(set(values) - set(KEYS))
    if unknown:
        raise ConfigError(f"{path}: unknown key(s) {', '.join(unknown)}: [{SECTION}] takes url, proxy and ca_file")
    for key, value in values.items():
        if "\n" in value:
            raise ConfigError(f"{path}: {key}: the value goes on over an indented line; start every key at the "
                              "beginning of its line")
    insecure = values.get("allow_insecure_http", "false").strip().lower()
    if insecure not in ("true", "false"):
        raise ConfigError("allow_insecure_http must be true or false")
    cfg = Config(url=values.get("url", DEFAULT_URL).strip().rstrip("/"),
                 proxy=values.get("proxy", "").strip() or None,
                 ca_file=values.get("ca_file", "").strip() or None,
                 allow_insecure_http=insecure == "true")
    validate(cfg)
    if need_key:
        cfg.api_key = read_api_key(environ)
    return cfg


def validate(cfg: Config) -> None:
    base = _url(cfg.url, "url")
    if base.scheme not in ("https", "http") or not base.hostname:
        raise ConfigError("url must be an absolute https URL")
    if base.scheme == "http" and not cfg.allow_insecure_http:
        raise ConfigError("url must use https")
    if base.username or base.password or base.query or base.fragment:
        raise ConfigError("url must not contain credentials, a query or a fragment")
    if cfg.proxy:
        proxy = _url(cfg.proxy, "proxy")
        if proxy.scheme == "https":
            raise ConfigError("https:// proxies are not supported: use the proxy's http:// address; HTTPS to THOR "
                              "Cloud runs inside its CONNECT tunnel and stays encrypted end to end")
        if (proxy.scheme != "http" or not proxy.hostname or not proxy.port or proxy.path not in ("", "/")
                or proxy.query or proxy.fragment):
            raise ConfigError("proxy must look like http://host:port or http://user:password@host:port "
                              "(HTTPS is tunnelled with CONNECT)")
    if cfg.ca_file:
        try:
            ssl.create_default_context(cafile=cfg.ca_file)
        except (OSError, ValueError):
            raise ConfigError(f"ca_file {cfg.ca_file}: not a readable PEM CA bundle") from None


def _url(value: str, name: str):
    """urlsplit of printable ASCII without spaces, with a valid port; the value is never echoed."""
    if not (value.isascii() and value.isprintable()) or " " in value:
        raise ConfigError(f"{name} must be one URL in printable ASCII without spaces (percent-encode other "
                          "characters)")
    try:
        parts = urlsplit(value)
        parts.port
    except ValueError:
        raise ConfigError(f"{name} is not a valid URL") from None
    return parts


def read_api_key(environ=os.environ) -> str:
    """The THOR Cloud API key from the systemd credential ($CREDENTIALS_DIRECTORY/thor_cloud_api_key)."""
    directory = environ.get("CREDENTIALS_DIRECTORY")
    path = Path(directory) / CREDENTIAL_NAME if directory else None
    if path is None or not path.is_file():
        raise ConfigError(f"no API key: the systemd credential '{CREDENTIAL_NAME}' is missing "
                          "(LoadCredentialEncrypted= or LoadCredential= in the service unit)")
    try:
        key = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"the systemd credential '{CREDENTIAL_NAME}' is not readable: {exc}") from exc
    if not key:
        raise ConfigError(f"the systemd credential '{CREDENTIAL_NAME}' is empty")
    if not (key.isascii() and key.isprintable()):
        raise ConfigError("the API key must be printable ASCII")
    return key
