"""The login each connection of the router uses, as plain config."""

from typing import Self

from pydantic import BaseModel

from syft.sync.connections.base_connection import ConnectionConfig
from syft.sync.connections.protocols import CONNECTION_FIELDS
from syft.sync.connections.drive.grdrive_config import GdriveConnectionConfig
from syft.sync.connections.s3.config import S3ConnectionConfig

StorageConfig = S3ConnectionConfig | GdriveConnectionConfig | ConnectionConfig


class ConnectionRouterConfig(BaseModel):
    """The login each connection of the router uses.
    ``SyftboxManager.from_config`` builds the ``Connections`` from it; only one
    storage configuration is supported across its five connections."""

    p2p_con: StorageConfig
    owner_store_con: StorageConfig
    watcher_store_con: StorageConfig
    collections_con: StorageConfig
    peering_con: StorageConfig

    @classmethod
    def one_connection(cls, connection_config: ConnectionConfig) -> Self:
        """Every component over the same connection."""
        return cls(**{name: connection_config for name in CONNECTION_FIELDS})

    def connection_configs(self) -> list[ConnectionConfig]:
        return [getattr(self, name) for name in CONNECTION_FIELDS]

    def uses_one_connection(self) -> bool:
        return all(config == self.p2p_con for config in self.connection_configs())
