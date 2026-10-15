package store

import (
	"context"
	"sort"
	"sync"
	"time"
)

type Mem struct {
	mu       sync.RWMutex
	nodes    map[string]Node
	relays   map[string]Relay
	revision uint64
}

func NewMem() *Mem {
	return &Mem{nodes: make(map[string]Node), relays: make(map[string]Relay)}
}

func (m *Mem) PutNode(_ context.Context, n Node) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nodes[n.PeerID] = n
	m.revision++
	return m.revision, nil
}

func (m *Mem) TouchNode(_ context.Context, peerID string, lastSeen time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[peerID]
	if !ok {
		return ErrNotFound
	}
	n.LastSeen = lastSeen
	m.nodes[peerID] = n
	return nil
}

func (m *Mem) ExpireNodes(_ context.Context, before time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expired []string
	for id, n := range m.nodes {
		if n.LastSeen.Before(before) {
			expired = append(expired, id)
			delete(m.nodes, id)
		}
	}
	if len(expired) > 0 {
		m.revision++
		sort.Strings(expired)
	}
	return expired, nil
}

func (m *Mem) GetNode(_ context.Context, peerID string) (Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.nodes[peerID]
	if !ok {
		return Node{}, ErrNotFound
	}
	return cloneNode(n), nil
}

func (m *Mem) ListNodes(_ context.Context) ([]Node, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Node, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

func (m *Mem) Routes(_ context.Context) ([]Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Route
	for id, n := range m.nodes {
		for _, v := range n.Vnets {
			out = append(out, Route{VnetCIDR: v.Cidr, Subnet: v.RealSubnet, PeerID: id})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VnetCIDR < out[j].VnetCIDR })
	return out, nil
}

func (m *Mem) Revision(_ context.Context) (uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revision, nil
}

func (m *Mem) Close() error { return nil }

func (m *Mem) PutRelay(_ context.Context, r Relay) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.Addrs = append([]string(nil), r.Addrs...)
	m.relays[r.PeerID] = r
	return nil
}

func (m *Mem) ExpireRelays(_ context.Context, before time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expired []string
	for id, r := range m.relays {
		if r.LastSeen.Before(before) {
			expired = append(expired, id)
			delete(m.relays, id)
		}
	}
	sort.Strings(expired)
	return expired, nil
}

func (m *Mem) ListRelays(_ context.Context) ([]Relay, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Relay, 0, len(m.relays))
	for _, r := range m.relays {
		r.Addrs = append([]string(nil), r.Addrs...)
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out, nil
}

func cloneNode(n Node) Node {
	n.Addrs = append([]string(nil), n.Addrs...)
	n.RelayAddrs = append([]string(nil), n.RelayAddrs...)
	n.ReachableSubnets = append([]string(nil), n.ReachableSubnets...)
	n.Vnets = append([]Vnet(nil), n.Vnets...)
	return n
}
