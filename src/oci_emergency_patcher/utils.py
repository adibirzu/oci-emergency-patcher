from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

OCID_RE = re.compile(r"ocid1\.[A-Za-z0-9._-]+")


def expand_vars(value: Any) -> Any:
    if isinstance(value, str):
        return _expand_string(value)
    if isinstance(value, list):
        return [expand_vars(item) for item in value]
    if isinstance(value, dict):
        return {key: expand_vars(item) for key, item in value.items()}
    return value


def _expand_string(value: str) -> str:
    pattern = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

    def repl(match: re.Match[str]) -> str:
        key = match.group(1)
        default = match.group(2) or ""
        return os.environ.get(key, default)

    return os.path.expanduser(pattern.sub(repl, value))


def list_items(payload: Any) -> list[Any]:
    if payload is None:
        return []
    if isinstance(payload, list):
        return payload
    return list(getattr(payload, "items", None) or [])


def list_call_items(call: Any, *args: Any, **kwargs: Any) -> list[Any]:
    try:
        import oci

        response = oci.pagination.list_call_get_all_results(call, *args, **kwargs)
    except Exception:
        response = call(*args, **kwargs)
    return list_items(response.data)


def mask_ocid(value: str) -> str:
    if isinstance(value, str) and value.startswith("ocid1.") and len(value) > 30:
        return f"{value[:18]}...{value[-8:]}"
    return value


def mask_text(value: str) -> str:
    return OCID_RE.sub(lambda match: mask_ocid(match.group(0)), value)


def ensure_local_dir(path: str | Path) -> Path:
    directory = Path(path).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    return directory
