"""Application settings, read from environment / .env (never hard-coded).

Layer: none (configuration). Secrets such as the Gmail app password and JWT
secret live only in .env, which is git-ignored.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    jwt_secret: str = "dev-only-change-me"
    database_url: str = "sqlite:///./data/scamshield.db"

    gmail_address: str = ""
    gmail_app_password: str = ""
    pop3_host: str = "pop.gmail.com"
    pop3_port: int = 995
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587

    safe_browsing_api_key: str = ""
    abusech_auth_key: str = ""
    maxmind_account_id: str = ""
    maxmind_license_key: str = ""
    geolite2_db_path: str = "./data/GeoLite2-City.mmdb"


settings = Settings()
