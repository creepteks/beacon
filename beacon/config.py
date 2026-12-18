"""Runtime configuration, read from environment variables (optionally an env file).

Secrets (Telegram token, Discord webhook, API keys) only ever live in the
environment / env file - never in source and never in the database.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def load_env_file(path: str) -> None:
    """Load KEY=VALUE lines into os.environ (existing variables win)."""
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            if key.startswith("export "):
                key = key[7:].strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            os.environ.setdefault(key, value)


@dataclass
class Config:
    host: str = "127.0.0.1"
    port: int = 8080
    db_path: str = "data/beacon.db"
    auth_user: str = ""
    auth_password: str = ""
    public_url: str = ""
    telegram_token: str = ""
    telegram_chat_id: str = ""
    telegram_thread_id: str = ""
    telegram_api_base: str = "https://api.telegram.org"
    discord_webhook_url: str = ""
    nvd_api_key: str = ""
    github_token: str = ""
    log_level: str = "INFO"
    # seconds between two requests to the same rate-limited source (None = auto)
    nvd_delay: float | None = None
    notify_pause: float = 1.1  # seconds between two outgoing messages
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls, env=None) -> "Config":
        e = os.environ if env is None else env
        cfg = cls(
            host=e.get("BEACON_HOST", "127.0.0.1"),
            port=int(e.get("BEACON_PORT", "8080")),
            db_path=e.get("BEACON_DB", "data/beacon.db"),
            auth_user=e.get("BEACON_USER", ""),
            auth_password=e.get("BEACON_PASSWORD", ""),
            public_url=e.get("BEACON_PUBLIC_URL", "").rstrip("/"),
            telegram_token=e.get("TELEGRAM_BOT_TOKEN", ""),
            telegram_chat_id=e.get("TELEGRAM_CHAT_ID", ""),
            telegram_thread_id=e.get("TELEGRAM_THREAD_ID", ""),
            telegram_api_base=e.get("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/"),
            discord_webhook_url=e.get("DISCORD_WEBHOOK_URL", ""),
            nvd_api_key=e.get("NVD_API_KEY", ""),
            github_token=e.get("GITHUB_TOKEN", ""),
            log_level=e.get("BEACON_LOG_LEVEL", "INFO"),
        )
        if e.get("BEACON_NVD_DELAY"):
            cfg.nvd_delay = float(e["BEACON_NVD_DELAY"])
        if e.get("BEACON_NOTIFY_PAUSE"):
            cfg.notify_pause = float(e["BEACON_NOTIFY_PAUSE"])
        return cfg

    @property
    def effective_nvd_delay(self) -> float:
        if self.nvd_delay is not None:
            return self.nvd_delay
        # NVD: 5 req / 30 s without a key, 50 req / 30 s with one; NVD
        # recommends sleeping ~6 s between requests.
        return 0.7 if self.nvd_api_key else 6.5

    def secrets(self) -> list[str]:
        return [s for s in (self.telegram_token, self.discord_webhook_url,
                            self.nvd_api_key, self.github_token, self.auth_password) if s]
