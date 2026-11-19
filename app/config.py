"""Application settings, read from environment / .env (never hard-coded).

Layer: none (configuration). Secrets such as the Gmail app password and JWT
secret live only in .env, which is git-ignored.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    jwt_secret: str = "dev-only-change-me"
    token_hours: int = 8
    cookie_secure: bool = False  # set COOKIE_SECURE=1 once the app is served over HTTPS
    scan_offline: bool = False  # SCAN_OFFLINE=1: worker skips live network checks (demos, tests)
    database_url: str = "sqlite:///./data/scamshield.db"

    gmail_address: str = ""
    gmail_app_password: str = ""
    pop3_host: str = "pop.gmail.com"
    pop3_port: int = 995
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587

    # forward-to-check mail loop
    mail_loop_enabled: bool = True
    mail_poll_seconds: int = 45  # Gmail may throttle POP clients that poll too often
    forward_allowed_domains: str = ""  # comma-separated; empty = anyone who passes e-mail authentication
    forward_allow_self_reply: bool = False  # TESTING ONLY: lets the Gmail account reply to itself
    forward_max_age_hours: int = 48  # ignore older mail (e.g. what `recent:` re-lists)
    reply_per_sender_per_hour: int = 10
    reply_per_day: int = 200  # Gmail SMTP allows about 500 messages/day

    # FTP drop folder (bulk .eml scanning for admins)
    ftp_enabled: bool = True
    ftp_host: str = "127.0.0.1"  # local only by default: plain FTP sends passwords in clear text
    ftp_port: int = 2121
    ftp_passive_start: int = 30000
    ftp_passive_end: int = 30009
    ftp_masquerade_address: str = ""  # public/host address advertised in passive mode (needed behind Docker/NAT)
    ftp_drop_dir: str = "./ftp_drop"
    ftp_max_file_mb: int = 10
    ftp_per_hour: int = 200
    ftp_offline: bool = False  # True: bulk scans skip live network checks (fast, deterministic)

    safe_browsing_api_key: str = ""
    abusech_auth_key: str = ""
    maxmind_account_id: str = ""
    maxmind_license_key: str = ""
    geolite2_db_path: str = "./data/GeoLite2-City.mmdb"


settings = Settings()
