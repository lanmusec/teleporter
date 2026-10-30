-- +goose Up
-- T4-B1: independent vnet placement and same-team peering.
--
-- vnet_placement NULL = legacy network (keeps the in-network vnet_space reuse semantics; cannot peer).
-- placement is globally unique (partial unique index), and the application also checks for non-overlap (the index only prevents
-- identical CIDRs). Peerings are normalized as (network_a_uid, network_b_uid) with a<b,
-- status pending/active/rejected/revoked; deleting a network cascades to its peerings.

ALTER TABLE teleporter_networks ADD COLUMN vnet_placement CIDR;

CREATE UNIQUE INDEX teleporter_networks_vnet_placement
    ON teleporter_networks (vnet_placement) WHERE vnet_placement IS NOT NULL;

-- placement_locked: set to true on the first node registration; afterwards the network's placement can no longer change.
-- Registration takes the lock atomically first (BeginNetworkRegistration), serializing with UpdateNetworkPlacement
-- to avoid races between vnet allocation and placement changes. Networks that already have nodes (including legacy) are backfilled as locked.
ALTER TABLE teleporter_networks ADD COLUMN placement_locked BOOL NOT NULL DEFAULT false;

UPDATE teleporter_networks n SET placement_locked = true
 WHERE EXISTS (SELECT 1 FROM teleporter_nodes nd WHERE nd.network_uid = n.uid);

CREATE TABLE teleporter_peerings (
    id             BIGSERIAL PRIMARY KEY,
    network_a_uid  BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    network_b_uid  BIGINT NOT NULL REFERENCES teleporter_networks (uid) ON DELETE CASCADE,
    status         TEXT NOT NULL CHECK (status IN ('pending', 'active', 'rejected', 'revoked')),
    requested_by   BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    approved_by    BIGINT REFERENCES teleporter_users (id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (network_a_uid < network_b_uid),
    UNIQUE (network_a_uid, network_b_uid)
);

CREATE INDEX teleporter_peerings_a_status ON teleporter_peerings (network_a_uid, status);
CREATE INDEX teleporter_peerings_b_status ON teleporter_peerings (network_b_uid, status);

-- +goose Down
DROP TABLE IF EXISTS teleporter_peerings;
DROP INDEX IF EXISTS teleporter_networks_vnet_placement;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS placement_locked;
ALTER TABLE teleporter_networks DROP COLUMN IF EXISTS vnet_placement;
