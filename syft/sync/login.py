from pathlib import Path

from syft.sync.utils.syftbox_utils import check_env
from syft.sync.environments.environment import Environment
from syft.sync.peers.peer_store import datasite_crypto_keys_path, import_key_file
from syft.sync.syftbox_manager import SyftboxManager, SyftboxManagerConfig
from syft.sync.utils.print_utils import (
    print_client_connected,
    print_client_connecting,
)
from syft.sync.utils.syftbox_utils import get_email_colab, lowercase_email
from syft.sync.connections.s3.config import (
    GoogleBinding,
    Participant,
    S3ConnectionConfig,
)
from syft.sync.version.local_version import read_local_version
from syft.sync.version.version_info import VersionInfo
from syft.version import VERSION_FILE_NAME
from syft.sync.config.config import settings
from syft.sync.login_utils import handle_potential_version_mismatches_on_login


def _verify_token_matches_email(client: SyftboxManager) -> None:
    """Raise if the email login was called with doesn't match the token's account."""
    actual = client._connection_router.get_authenticated_email()
    if lowercase_email(actual) != client.email:
        raise ValueError(
            f"Token/email mismatch: login was called with email={client.email!r} "
            f"but the provided token authenticates as {actual!r}. "
            f"Check that the token file matches the email."
        )


def _init_client_login(
    client: SyftboxManager,
    sync: bool,
    load_peers: bool,
    repair_pending: bool = False,
) -> SyftboxManager:
    """Common post-creation initialization: write version, sync, load peers.

    `repair_pending` says that a version mismatch kept the data, so the state
    still needs a repair. The repair is lazy: the client adopts a Drive folder
    when it first looks that folder up, and a cache resets when it is read. A
    sync does all of that at once, so this function reports whether one runs.
    """
    _verify_token_matches_email(client)
    peering = client.peer_manager.authenticated_peering
    if peering is not None:
        local_version = read_local_version(client.syftbox_folder)
        if (
            local_version is None
            and (client.syftbox_folder / VERSION_FILE_NAME).exists()
        ):
            raise ValueError(
                "The local S3 datasite was written by an unsupported Syft release"
            )
        remote_info = peering.read_own_peer_info()
        remote_version = remote_info.version_info if remote_info else None
        current = VersionInfo.current()
        if any(
            not current.is_compatible_with(version, compatible_if_unknown=True)
            for version in (local_version, remote_version)
        ):
            raise ValueError(
                "The S3 datasite requires a compatible Syft client version"
            )
    print_client_connecting(client.email)
    # Write the version file on both sides. A local-only write leaves the remote
    # file at the version that first created it. Two things then break: the
    # login mismatch check reads that stale file and prompts at every login, and
    # a peer reads it to select a job or dataset protocol version for us.
    client.peer_manager.write_own_peer_info()

    if repair_pending:
        if sync:
            print(
                "Repairing the state now. Drive folders of an earlier client "
                "version are adopted, and caches and checkpoints rebuild "
                "themselves.\n"
            )
        else:
            print(
                "Warning: the state is not repaired yet, because this login "
                "does not sync. Drive folders of an earlier client version are "
                "adopted, and caches and checkpoints rebuild themselves, at the "
                "first sync. Call client.sync() to do it now.\n"
            )

    if sync:
        client.sync()
    if load_peers:
        client.load_peers()
    print_client_connected(client)
    return client


def _resolve_login_params(
    email: str | None, token_path: str | Path | None
) -> tuple[str, str | Path | None]:
    """Resolve email and token_path based on environment."""
    env = check_env()

    if env == Environment.COLAB:
        if email is None:
            email = get_email_colab()
        if email is None:
            raise ValueError("Email is required for Colab login")
    elif env == Environment.JUPYTER:
        token_path = token_path or settings.token_path
        if not token_path:
            raise NotImplementedError(
                "Running outside Colab: pass token_path=... to login_do()/login_ds(). "
                "See docs/auth.md to create a token (about 15 minutes)."
            )
        if email is None:
            raise ValueError("Email is required for Jupyter login")
    else:
        raise ValueError(f"Environment {env} not supported")

    return lowercase_email(email), token_path


def _resolve_storage_login(
    participant: Participant | None,
    token_path: str | Path | None,
    storage: S3ConnectionConfig | None,
) -> tuple[str, str | Path | None]:
    """Authenticate using the chosen transport's local identity configuration."""
    if storage is not None:
        if token_path is not None:
            raise ValueError("A Google token cannot be used with S3 storage")
        if participant is None:
            raise ValueError("An enrolled participant is required for S3 login")
        return storage.load_roster().resolve(participant).id, None
    if isinstance(participant, dict):
        participant = GoogleBinding.model_validate(participant).id
    return _resolve_login_params(participant, token_path)


def _import_key_file(
    key_file: str | Path | None, syftbox_folder: Path, email: str
) -> None:
    """Copy ``key_file``, the key file of an earlier session, into the datasite of ``email``.

    Call it before the client is built, so that the client loads these keys.
    """
    if key_file is not None:
        import_key_file(
            key_file, datasite_crypto_keys_path(syftbox_folder, email), email
        )


def login(
    email: Participant | None = None,
    sync: bool = True,
    load_peers: bool = True,
    token_path: str | Path | None = None,
    skip_peer_on_patch_version_diff: bool
    | None = None,  # None: value is determined by the role
    encryption: bool | None = None,  # True: required; None: the datasite's policy
    key_file: str | Path | None = None,  # crypto_keys.json of an earlier session
    *,
    storage: S3ConnectionConfig | None = None,
):
    return login_ds(
        email,
        sync,
        load_peers,
        token_path,
        skip_peer_on_patch_version_diff=skip_peer_on_patch_version_diff,
        encryption=encryption,
        key_file=key_file,
        storage=storage,
    )


def login_ds(
    email: Participant | None = None,
    sync: bool = True,
    load_peers: bool = True,
    token_path: str | Path | None = None,
    skip_peer_on_patch_version_diff: bool
    | None = None,  # None: value is determined by the role
    encryption: bool | None = None,  # True: required; None: the datasite's policy
    key_file: str | Path | None = None,  # crypto_keys.json of an earlier session
    *,
    storage: S3ConnectionConfig | None = None,
):
    env = check_env()
    email, token_path = _resolve_storage_login(email, token_path, storage)
    repair_pending = storage is None and handle_potential_version_mismatches_on_login(
        email, token_path
    )

    if env == Environment.COLAB:
        config = SyftboxManagerConfig.for_colab(
            email=email,
            has_ds_role=True,
            skip_peer_on_patch_version_diff=skip_peer_on_patch_version_diff,
            encryption=encryption,
            storage=storage,
        )
    else:
        config = SyftboxManagerConfig.for_jupyter(
            email=email,
            has_ds_role=True,
            token_path=Path(token_path) if token_path is not None else None,
            skip_peer_on_patch_version_diff=skip_peer_on_patch_version_diff,
            encryption=encryption,
            storage=storage,
        )
    _import_key_file(key_file, config.syftbox_folder, email)
    client = SyftboxManager.from_config(config)

    return _init_client_login(client, sync, load_peers, repair_pending)


def login_do(
    email: Participant | None = None,
    sync: bool = True,
    load_peers: bool = True,
    token_path: str | Path | None = None,
    skip_peer_on_patch_version_diff: bool
    | None = None,  # None: value is determined by the role
    encryption: bool | None = None,  # True: required; None: the datasite's policy
    key_file: str | Path | None = None,  # crypto_keys.json of an earlier session
    *,
    storage: S3ConnectionConfig | None = None,
):
    env = check_env()
    email, token_path = _resolve_storage_login(email, token_path, storage)
    repair_pending = storage is None and handle_potential_version_mismatches_on_login(
        email, token_path
    )

    if env == Environment.COLAB:
        config = SyftboxManagerConfig.for_colab(
            email=email,
            has_do_role=True,
            skip_peer_on_patch_version_diff=skip_peer_on_patch_version_diff,
            encryption=encryption,
            storage=storage,
        )
    else:
        config = SyftboxManagerConfig.for_jupyter(
            email=email,
            has_do_role=True,
            token_path=Path(token_path) if token_path is not None else None,
            skip_peer_on_patch_version_diff=skip_peer_on_patch_version_diff,
            encryption=encryption,
            storage=storage,
        )
    _import_key_file(key_file, config.syftbox_folder, email)
    client = SyftboxManager.from_config(config)

    return _init_client_login(client, sync, load_peers, repair_pending)
