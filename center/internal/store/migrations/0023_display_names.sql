-- +goose Up
-- Human-readable names for center-managed relays/gateways. Names are display-only and do not affect routing or authorization:
--   * relay names are globally unique (case-insensitive);
--   * gateway names are unique within their network (case-insensitive);
--   * an empty string means unnamed; the API/console fall back to region + short PeerID.
ALTER TABLE teleporter_relays
    ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX teleporter_relays_display_name_unique
    ON teleporter_relays (lower(display_name))
    WHERE display_name <> '';

ALTER TABLE teleporter_gateway_invites
    ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX teleporter_gateway_invites_display_name_unique
    ON teleporter_gateway_invites (network_uid, lower(display_name))
    WHERE display_name <> '';

ALTER TABLE teleporter_known_peers
    ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX teleporter_known_peers_display_name_unique
    ON teleporter_known_peers (network_uid, lower(display_name))
    WHERE display_name <> '';

-- +goose Down
DROP INDEX teleporter_known_peers_display_name_unique;
ALTER TABLE teleporter_known_peers DROP COLUMN display_name;
DROP INDEX teleporter_gateway_invites_display_name_unique;
ALTER TABLE teleporter_gateway_invites DROP COLUMN display_name;
DROP INDEX teleporter_relays_display_name_unique;
ALTER TABLE teleporter_relays DROP COLUMN display_name;
