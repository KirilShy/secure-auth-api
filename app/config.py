from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    secret_key: str = "dev-insecure-secret-replace-this-in-production"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    database_url: str = "sqlite:///./auth.db"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
