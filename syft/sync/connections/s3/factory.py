"""Connect a locally enrolled Syft identity using refreshable SDK credentials."""

from importlib import import_module

from syft.sync.connections.protocols import Connections
from syft.sync.connections.s3.collections import S3CollectionsConnection
from syft.sync.connections.s3.config import S3ConnectionConfig
from syft.sync.connections.s3.owner_store import S3OwnerStoreConnection
from syft.sync.connections.s3.p2p import S3P2PConnection
from syft.sync.connections.s3.peering import S3PeeringConnection
from syft.sync.connections.s3.storage import S3Storage
from syft.sync.connections.s3.watcher_store import S3WatcherStoreConnection
from syft.sync.peers.peer_store import PeerStore
from syft.sync.platforms.base_platform import BasePlatform
from syft.sync.sync.collection_spec import CollectionSyncSpec


class S3Platform(BasePlatform):
    name: str = "Amazon S3"
    module_path: str = "aws.s3"


def s3_connections(
    config: S3ConnectionConfig, peer_store: PeerStore, specs: list[CollectionSyncSpec]
) -> Connections:
    """Build all five adapters after verifying the SDK session's enrolled role."""
    try:
        sdk = import_module("boto3")
    except ModuleNotFoundError as error:
        raise ImportError("Install the aws extra to use S3 storage") from error
    session = sdk.Session(profile_name=config.profile, region_name=config.region)
    roster = config.load_roster()
    member = roster.aws_members[peer_store.email]
    member.verify_caller(session.client("sts").get_caller_identity())
    storage = S3Storage(
        session.client("s3"), config.bucket, member.id, tuple(roster.aws_members)
    )
    peering = S3PeeringConnection(storage, roster, peer_store, config.roster_path)
    collections = S3CollectionsConnection(
        storage, peer_store, specs, peering.current_approval
    )
    peering.withdraw_collection_grants = collections.revoke_peer
    return Connections(
        p2p_con=S3P2PConnection(storage),
        owner_store_con=S3OwnerStoreConnection(storage),
        watcher_store_con=S3WatcherStoreConnection(storage),
        collections_con=collections,
        peering_con=peering,
        platform=S3Platform(),
    )
