from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class OciAuth:
    config: dict[str, Any]
    signer: Any | None
    mode: str


def resolve_oci_auth(*, auth: str, profile: str, config_file: str, region: str) -> OciAuth:
    import oci

    auth = (auth or "auto").lower().replace("-", "_")
    if auth == "auto":
        if os.environ.get("OCI_RESOURCE_PRINCIPAL_VERSION"):
            auth = "resource_principal"
        elif os.environ.get("OCI_CLI_AUTH") == "instance_principal" or os.environ.get("OCI_AUTH_MODE") == "instance_principal":
            auth = "instance_principal"
        else:
            auth = "config"

    if auth == "resource_principal":
        signer = oci.auth.signers.get_resource_principals_signer()
        return OciAuth(config={"region": region}, signer=signer, mode=auth)

    if auth == "instance_principal":
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        return OciAuth(config={"region": region}, signer=signer, mode=auth)

    if auth == "config":
        config = oci.config.from_file(file_location=str(Path(config_file).expanduser()), profile_name=profile)
        config["region"] = region
        return OciAuth(config=config, signer=None, mode=auth)

    raise ValueError(f"Unsupported OCI auth mode: {auth}")

