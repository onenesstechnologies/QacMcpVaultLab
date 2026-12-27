"""Environment-only configuration.

Every knob is read once, at construction time, from the process
environment.  Nothing is read from a file, so the same image behaves
identically on a laptop, in compose and on Render.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, Tuple


def _s(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None:
        return default
    raw = raw.strip()
    return raw if raw else default


def _i(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _f(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _b(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "y", "on"}


def _csv(name: str, default: Tuple[str, ...] = ()) -> Tuple[str, ...]:
    raw = os.environ.get(name) or ""
    parts = tuple(p.strip() for p in raw.split(",") if p.strip())
    return parts if parts else default


def _port() -> int:
    """The port to listen on.

    QACVL_PORT wins when it is set.  Otherwise the platform's PORT is
    used, because that is what a managed host routes to.  Only when
    neither is present does the default apply.
    """
    explicit = os.environ.get("QACVL_PORT", "").strip()
    if explicit:
        try:
            return int(explicit)
        except ValueError:
            pass
    platform = os.environ.get("PORT", "").strip()
    if platform:
        try:
            return int(platform)
        except ValueError:
            pass
    return 8000


@dataclass(frozen=True)
class Config:
    # --- service identity -------------------------------------------------
    service_name: str = "qac-vault-lab"
    version: str = "0.1.0"
    host: str = "0.0.0.0"
    port: int = 8000
    mcp_path: str = "/mcp"
    data_dir: str = "/var/data"
    auth_token: Optional[str] = None
    log_level: str = "info"

    # --- transport security ------------------------------------------------
    # The Host header a client is allowed to use.  Empty means the
    # guard is off, which is what a public deployment on a platform
    # that routes to any hostname needs.
    allowed_hosts: Tuple[str, ...] = ()
    allowed_origins: Tuple[str, ...] = ()

    # --- agent fleet ------------------------------------------------------
    max_agents: int = 8
    execution_mode: str = "local"          # local | docker | external
    agent_image: str = "qacvl-agent:latest"
    agent_role_pool: Tuple[str, ...] = ()
    agent_lease_seconds: int = 900
    agent_idle_timeout: float = 180.0
    agent_python: str = "python"
    docker_network: str = "qacvl"
    docker_binary: str = "docker"

    # --- models -----------------------------------------------------------
    ollama_base_url: str = ""
    ollama_api_key: str = ""
    model_a: str = "deepseek-v4.1-flash:cloud"
    model_b: str = "glm-5.3-flash:cloud"
    workers_per_model: int = 4
    max_workers_per_model: int = 4
    max_total_workers: int = 8

    # --- chain ------------------------------------------------------------
    chain: str = "bsc"
    rpc_urls: Tuple[str, ...] = ()
    quorum: int = 2
    pinned_block: Optional[int] = None
    rpc_timeout: float = 12.0

    # --- explorer ---------------------------------------------------------
    # Etherscan V2, used to find vaults and to read verified source.
    etherscan_api_key: str = ""
    etherscan_base_url: str = "https://api.etherscan.io/v2/api"
    etherscan_timeout: float = 30.0
    etherscan_calls_per_second: float = 3.0
    etherscan_as_provider: bool = False

    # --- workspace --------------------------------------------------------
    repo_root: str = ""
    allowed_roots: Tuple[str, ...] = ()
    toolchain_timeout: float = 900.0
    openclaw_binary: str = "openclaw"

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "vaultlab.sqlite3")

    @property
    def report_dir(self) -> str:
        return os.path.join(self.data_dir, "reports")

    @classmethod
    def from_env(cls) -> "Config":
        pinned = os.environ.get("QACVL_PINNED_BLOCK", "").strip()
        return cls(
            service_name=_s("QACVL_SERVICE_NAME", "qac-vault-lab"),
            version=_s("QACVL_VERSION", "0.1.0"),
            host=_s("QACVL_HOST", "0.0.0.0"),
            port=_port(),
            mcp_path=_s("QACVL_MCP_PATH", "/mcp"),
            data_dir=_s("QACVL_DATA_DIR", "/var/data"),
            auth_token=os.environ.get("QACVL_AUTH_TOKEN") or None,
            log_level=_s("QACVL_LOG_LEVEL", "info"),
            allowed_hosts=_csv("QACVL_ALLOWED_HOSTS"),
            allowed_origins=_csv("QACVL_ALLOWED_ORIGINS"),
            max_agents=_i("QACVL_MAX_AGENTS", 8),
            execution_mode=_s("QACVL_EXECUTION_MODE", "local").lower(),
            agent_image=_s("QACVL_AGENT_IMAGE", "qacvl-agent:latest"),
            agent_role_pool=_csv("QACVL_AGENT_ROLES"),
            agent_lease_seconds=_i("QACVL_AGENT_LEASE_SECONDS", 900),
            agent_idle_timeout=_f("QACVL_AGENT_IDLE_TIMEOUT", 180.0),
            agent_python=_s("QACVL_AGENT_PYTHON", "python"),
            docker_network=_s("QACVL_DOCKER_NETWORK", "qacvl"),
            docker_binary=_s("QACVL_DOCKER_BINARY", "docker"),
            ollama_base_url=_s("QACVL_OLLAMA_BASE_URL", ""),
            ollama_api_key=os.environ.get("QACVL_OLLAMA_API_KEY", "") or "",
            model_a=_s("QACVL_MODEL_A", "deepseek-v4.1-flash:cloud"),
            model_b=_s("QACVL_MODEL_B", "glm-5.3-flash:cloud"),
            workers_per_model=_i("QACVL_WORKERS_PER_MODEL", 4),
            max_workers_per_model=_i("QACVL_MAX_WORKERS_PER_MODEL", 4),
            max_total_workers=_i("QACVL_MAX_TOTAL_WORKERS", 8),
            chain=_s("QACVL_CHAIN", "bsc"),
            rpc_urls=_csv("QACVL_RPC_URLS"),
            quorum=_i("QACVL_QUORUM", 2),
            pinned_block=int(pinned) if pinned.isdigit() else None,
            rpc_timeout=_f("QACVL_RPC_TIMEOUT", 12.0),
            etherscan_api_key=os.environ.get("QACVL_ETHERSCAN_API_KEY") or "",
            etherscan_base_url=_s("QACVL_ETHERSCAN_BASE_URL",
                                  "https://api.etherscan.io/v2/api"),
            etherscan_timeout=_f("QACVL_ETHERSCAN_TIMEOUT", 30.0),
            etherscan_calls_per_second=_f("QACVL_ETHERSCAN_CALLS_PER_SECOND", 3.0),
            etherscan_as_provider=_b("QACVL_ETHERSCAN_AS_PROVIDER", False),
            repo_root=_s("QACVL_REPO_ROOT", ""),
            allowed_roots=_csv("QACVL_ALLOWED_ROOTS"),
            toolchain_timeout=_f("QACVL_TOOLCHAIN_TIMEOUT", 900.0),
            openclaw_binary=_s("QACVL_OPENCLAW_BINARY", "openclaw"),
        )
