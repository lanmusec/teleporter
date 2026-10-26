package overlayapi

import "time"

// Stats is an aggregate read-only view of the overlay control plane. It is
// used by center metrics and the public health endpoint; it intentionally
// contains no peers, addresses or access grant names.
type Stats struct {
	Networks               int    `json:"networks"`
	Clients                int    `json:"clients"`
	Sites                  int    `json:"sites"`
	OnlineSites            int    `json:"online_sites"`
	ConflictGroups         int    `json:"conflict_groups"`
	ConflictPrefixes       int    `json:"conflict_prefixes"`
	AccessGrants           int    `json:"access_grants"`
	UnmappableAccessGrants int    `json:"unmappable_access_grants"`
	Revision               uint64 `json:"revision"`
}

// Stats returns aggregate state. A site counts as online when its last
// register/sync is at or after onlineSince; a zero onlineSince counts every
// registered site as online. Conflict groups and prefixes are derived from the
// current site table, exactly like gateway snapshots.
func (c *Controller) Stats(onlineSince time.Time) Stats {
	c.mu.Lock()
	defer c.mu.Unlock()

	stats := Stats{
		Clients:  len(c.clients),
		Revision: c.revision,
	}
	networks := make(map[uint64]struct{}, len(c.gateways)+len(c.accessGrants)+len(c.clients))
	for networkUID := range c.gateways {
		networks[networkUID] = struct{}{}
	}
	for networkUID := range c.accessGrants {
		networks[networkUID] = struct{}{}
	}
	for _, binding := range c.clients {
		for _, networkUID := range binding.networks {
			networks[networkUID] = struct{}{}
		}
	}
	stats.Networks = len(networks)

	for networkUID, byPeer := range c.gateways {
		stats.Sites += len(byPeer)
		for _, gw := range byPeer {
			if onlineSince.IsZero() || !gw.lastSeen.Before(onlineSince) {
				stats.OnlineSites++
			}
		}
		groups := make(map[string]struct{})
		for _, mode := range c.sitePrefixModesLocked(networkUID) {
			if mode.conflictGroup == "" {
				continue
			}
			groups[mode.conflictGroup] = struct{}{}
			stats.ConflictPrefixes++
		}
		stats.ConflictGroups += len(groups)
	}

	for networkUID, grants := range c.accessGrants {
		stats.AccessGrants += len(grants)
		for _, grant := range grants {
			if _, reason := c.accessGrantAvailabilityLocked(networkUID, grant); reason != "" {
				stats.UnmappableAccessGrants++
			}
		}
	}
	return stats
}
