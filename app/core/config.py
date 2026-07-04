import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import ConfigDict, Field

try:
    from pydantic_settings import BaseSettings, SettingsConfigDict
except ImportError:  # pragma: no cover - used only in minimal local test environments
    from pydantic import BaseModel

    SettingsConfigDict = ConfigDict

    class BaseSettings(BaseModel):
        def __init__(self, **data):
            config = getattr(self.__class__, "model_config", {})
            env_file = config.get("env_file")
            raw_env = _read_env_file(env_file) if env_file else {}
            raw_env.update(os.environ)
            env_data = {
                name: raw_env[env_name]
                for name in self.__class__.model_fields
                if (env_name := name.upper()) in raw_env and raw_env[env_name] != ""
            }
            env_data.update(data)
            super().__init__(**env_data)


def _read_env_file(path: str | Path | None) -> dict[str, str]:
    if not path:
        return {}
    env_path = Path(path)
    if not env_path.exists():
        return {}
    values: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Metasploit Framework RAG"
    environment: str = "development"
    log_level: str = "INFO"

    database_url: str = "postgresql+psycopg://app:app@db:5432/metasploit_rag"
    auto_create_tables: bool = False

    enable_startup_sync: bool = False
    metasploit_repo_url: str = "https://github.com/rapid7/metasploit-framework.git"
    metasploit_branch: str = "master"
    metasploit_local_path: Path = Path("./data/metasploit-framework")
    sync_nvd_on_metasploit: bool = True

    nvd_api_key: str | None = None
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_request_interval_seconds: float | None = None
    nvd_timeout_seconds: float = 30.0
    nvd_max_retries: int = 3

    embedding_provider: Literal["dummy", "openai"] = "dummy"
    embedding_model: str = "text-embedding-3-small"
    embedding_dimensions: int = Field(default=1536, ge=1)
    openai_api_key: str | None = None

    rag_candidate_limit: int = 500

    @property
    def effective_nvd_interval_seconds(self) -> float:
        if self.nvd_request_interval_seconds is not None:
            return self.nvd_request_interval_seconds
        return 0.7 if self.nvd_api_key else 6.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
