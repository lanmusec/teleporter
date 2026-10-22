// Package registrytest exposes test-only helpers for running a real registry
// server from integration tests in other components. It is a narrow public
// bridge over center/internal so those tests do not import center internals.
package registrytest

import (
	"context"

	"github.com/lanmusec/teleporter/center/internal/server"
	"github.com/lanmusec/teleporter/center/internal/store"
)

type (
	Store         = store.Store
	Network       = store.Network
	NetworkMember = store.NetworkMember
	Token         = store.Token
	User          = store.User
	ClientDevice  = store.ClientDevice
	Options       = server.Options
)

var ErrNotFound = store.ErrNotFound

func NewMemStore() Store { return store.NewMem() }

// Server is the subset of the registry server used by integration tests.
type Server interface {
	Start()
	Run(context.Context)
}

func NewServer(opts Options) (Server, error) {
	srv, err := server.New(opts)
	if err != nil {
		return nil, err
	}
	return srv, nil
}
