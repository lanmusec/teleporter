-- +goose Up
-- T4-B2: cross-team peering.
--
-- requested_network_uid records the "requesting network" (request direction). Same-team peerings have no
-- direction but still set it on creation for uniform semantics; existing rows are backfilled to network_a_uid (same team,
-- no behavior change). Cross-team approval/rejection is performed by the team that does not own the requesting network (the target team).
-- When the requesting network is deleted this becomes NULL (the peering row itself is removed by the network_a/b cascade).
ALTER TABLE teleporter_peerings
    ADD COLUMN requested_network_uid BIGINT
        REFERENCES teleporter_networks (uid) ON DELETE SET NULL;

UPDATE teleporter_peerings SET requested_network_uid = network_a_uid
 WHERE requested_network_uid IS NULL;

-- ON DELETE SET NULL requires looking up peering rows by the foreign-key column; it is also used for direction queries.
CREATE INDEX teleporter_peerings_requested_network
    ON teleporter_peerings (requested_network_uid)
    WHERE requested_network_uid IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS teleporter_peerings_requested_network;
ALTER TABLE teleporter_peerings DROP COLUMN IF EXISTS requested_network_uid;
