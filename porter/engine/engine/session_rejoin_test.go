package engine

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	libp2pprotocol "github.com/libp2p/go-libp2p/core/protocol"

	"github.com/lanmusec/teleporter/porter/engine/transport"
	proto "github.com/lanmusec/teleporter/proto"
	"github.com/lanmusec/teleporter/shared/devicecred"
	"github.com/lanmusec/teleporter/shared/overlayclient"
	"github.com/lanmusec/teleporter/shared/p2p"
	"github.com/lanmusec/teleporter/shared/sessionauth"
)

const rejoinTestVIP = "10.240.0.9"

func rejoinTestTag(seed byte) [sessionauth.TagSize]byte {
	var tag [sessionauth.TagSize]byte
	for i := range tag {
		tag[i] = seed
	}
	return tag
}

// rejoinCenter is a scripted overlay center for the rejoin/stale-tag race. It
// holds the first Sync until the engine rejoins (which mints a new tag on the
// Join), then answers the delayed Sync with CODE_SESSION_SUPERSEDED exactly as
// tcenter does for a request carrying a replaced tag.
type rejoinCenter struct {
	node *p2p.Node
	priv libp2pcrypto.PrivKey
	pub  libp2pcrypto.PubKey
	pubB []byte

	mu    sync.Mutex
	joins int
	tag   [sessionauth.TagSize]byte

	firstSync    atomic.Bool
	supersedeAll atomic.Bool
	joinHeld     atomic.Bool

	syncSeen       sync.Once
	syncSeenCh     chan struct{}
	syncCurrent    sync.Once
	currentCh      chan struct{}
	joinMinted     sync.Once
	joinMintedCh   chan struct{}
	releaseJoin    sync.Once
	releaseJoinCh  chan struct{}
	oldSyncAgain   sync.Once
	oldSyncAgainCh chan struct{}
}

func newRejoinCenter(t *testing.T) *rejoinCenter {
	t.Helper()
	priv, pub, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := libp2pcrypto.MarshalPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	node, err := p2p.New(p2p.Options{
		IdentityKey: priv,
		ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"},
		Logger:      testPumpLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &rejoinCenter{
		node: node, priv: priv, pub: pub, pubB: pubB,
		syncSeenCh: make(chan struct{}), currentCh: make(chan struct{}),
		joinMintedCh: make(chan struct{}), releaseJoinCh: make(chan struct{}),
		oldSyncAgainCh: make(chan struct{}),
	}
	node.Host.SetStreamHandler(libp2pprotocol.ID(proto.OverlayID), c.handle)
	t.Cleanup(func() { _ = node.Close() })
	return c
}

func (c *rejoinCenter) endpoint() string {
	return c.node.Host.Addrs()[0].String() + "/p2p/" + c.node.Host.ID().String()
}

func (c *rejoinCenter) mintTag() [sessionauth.TagSize]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.joins++
	tag := rejoinTestTag(byte(c.joins))
	c.tag = tag
	return tag
}

func (c *rejoinCenter) currentTag() [sessionauth.TagSize]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tag
}

func (c *rejoinCenter) rejoined() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.joins >= 2
}

// releaseHeldJoin lets the rejoin Join handler write its response.
func (c *rejoinCenter) releaseHeldJoin() {
	c.releaseJoin.Do(func() { close(c.releaseJoinCh) })
}

func (c *rejoinCenter) handle(stream network.Stream) {
	defer stream.Close()
	var req proto.OverlayRequest
	if err := proto.ReadMsg(stream, &req); err != nil {
		return
	}
	var resp proto.OverlayResponse
	fail := func(code proto.OverlayError_Code, msg string) {
		resp.Kind = &proto.OverlayResponse_Error{Error: &proto.OverlayError{Code: code, Message: msg}}
	}
	switch k := req.GetKind().(type) {
	case *proto.OverlayRequest_Join:
		tag := c.mintTag()
		if c.rejoined() {
			// Withhold the rejoin response so the in-flight old-tag Sync is
			// answered while the engine's join() has not yet installed the new
			// tag. This is the window the rejoin-in-progress marker covers.
			c.joinHeld.Store(true)
			c.joinMinted.Do(func() { close(c.joinMintedCh) })
			<-c.releaseJoinCh
			c.joinHeld.Store(false)
		}
		resp.Kind = &proto.OverlayResponse_Join{Join: &proto.OverlayJoinResponse{
			VirtualIp: rejoinTestVIP, PolicyRevision: 1, RenewIntervalSec: 1,
			CenterPublicKey: c.pubB, SessionTag: append([]byte(nil), tag[:]...),
		}}
	case *proto.OverlayRequest_Sync:
		first := c.firstSync.CompareAndSwap(false, true)
		if first {
			// Model a Sync that was already in flight when the rejoin reached
			// the center: answer it once the rejoin has minted the new tag,
			// while the Join response is still withheld.
			c.syncSeen.Do(func() { close(c.syncSeenCh) })
			<-c.joinMintedCh
		}
		if c.supersedeAll.Load() {
			fail(proto.OverlayError_CODE_SESSION_SUPERSEDED, "session replaced")
			break
		}
		tag := c.currentTag()
		if !bytes.Equal(k.Sync.GetSessionTag(), tag[:]) {
			if !first && c.joinHeld.Load() {
				// The engine is still sending the replaced tag while the Join
				// response is withheld: it survived the earlier supersede.
				c.oldSyncAgain.Do(func() { close(c.oldSyncAgainCh) })
			}
			fail(proto.OverlayError_CODE_SESSION_SUPERSEDED, "session replaced")
			break
		}
		c.syncCurrent.Do(func() { close(c.currentCh) })
		resp.Kind = &proto.OverlayResponse_Sync{Sync: &proto.OverlaySyncResponse{
			VirtualIp: rejoinTestVIP, PolicyRevision: 1, CenterPublicKey: c.pubB,
			SessionTag: append([]byte(nil), tag[:]...),
		}}
	case *proto.OverlayRequest_Heartbeat:
		if c.supersedeAll.Load() {
			fail(proto.OverlayError_CODE_SESSION_SUPERSEDED, "session replaced")
			break
		}
		rejoined := c.rejoined()
		tag := c.currentTag()
		switch {
		case rejoined && bytes.Equal(k.Heartbeat.GetSessionTag(), tag[:]):
			resp.Kind = &proto.OverlayResponse_Heartbeat{Heartbeat: &proto.OverlayHeartbeatResponse{
				PolicyRevision: 1, RenewIntervalSec: 1, SessionTag: append([]byte(nil), tag[:]...),
			}}
		case rejoined:
			// The queued rejoin snapshot has not been applied yet, so this
			// heartbeat still carries the replaced tag.
			fail(proto.OverlayError_CODE_SESSION_SUPERSEDED, "session replaced")
		default:
			// The first heartbeat expires the lease once the old-tag Sync is
			// in flight, forcing the engine to rejoin.
			<-c.syncSeenCh
			fail(proto.OverlayError_CODE_LEASE_EXPIRED, "lease expired")
		}
	default:
		fail(proto.OverlayError_CODE_INVALID_REQUEST, "unsupported")
	}
	_ = proto.WriteMsg(stream, &resp)
}

// newRejoinSession wires a session to the scripted center without starting the
// engine's enrollment flow, then performs the initial Join and returns the
// snapshot the run loop must apply.
func newRejoinSession(t *testing.T, center *rejoinCenter) (*session, *centerSnapshot) {
	t.Helper()
	logger := testPumpLogger()
	e, err := New(Settings{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := libp2pcrypto.GenerateEd25519Key(nil)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := transport.New(priv, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	oc, err := overlayclient.New(overlayclient.Options{
		Host: tr.Host(), Endpoints: []string{center.endpoint()}, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := devicecred.Issue(center.priv, 1, 1, tr.PeerID(), []uint64{1}, 1, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.priv, e.cred, e.centerPub = priv, cred, center.pub
	e.tr, e.overlay = tr, oc
	e.mu.Unlock()

	s := newSession(e, tr, oc, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	initial, err := s.join(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return s, initial
}

func TestSessionSurvivesSupersedeForReplacedTag(t *testing.T) {
	center := newRejoinCenter(t)
	s, initial := newRejoinSession(t, center)

	oldSyncInterval := syncInterval
	syncInterval = 50 * time.Millisecond
	t.Cleanup(func() { syncInterval = oldSyncInterval })

	go s.run(initial)
	t.Cleanup(func() {
		s.cancel()
		select {
		case <-s.done:
		case <-time.After(5 * time.Second):
			t.Error("session did not stop within 5s of cancel")
		}
	})

	// The sync loop sends the first tagged Sync and the fake center holds it.
	select {
	case <-center.syncSeenCh:
	case <-s.done:
		t.Fatalf("session ended before the first sync: state=%q code=%q msg=%q",
			s.fatalState, s.fatalCode, s.fatalMsg)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the first sync")
	}

	// The first heartbeat expires the lease and the engine rejoins. The center
	// mints a new tag but withholds the Join response, so the delayed old-tag
	// Sync is answered with CODE_SESSION_SUPERSEDED while join() is still before
	// its epoch bump. The engine must stay online and keep syncing with the
	// replaced tag while the Join response is withheld.
	select {
	case <-center.oldSyncAgainCh:
	case <-s.done:
		t.Fatalf("session ended while the Join response was withheld: state=%q code=%q msg=%q",
			s.fatalState, s.fatalCode, s.fatalMsg)
	case <-s.ctx.Done():
		t.Fatalf("session context ended while the Join response was withheld: %v", s.ctx.Err())
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for another old-tag sync while the Join response was withheld")
	}
	if err := s.ctx.Err(); err != nil {
		t.Fatalf("session context ended while the Join response was withheld: %v", err)
	}

	// Releasing the Join response installs the new tag; the sync loop must pick
	// it up and keep the data plane on the new session.
	center.releaseHeldJoin()
	select {
	case <-center.currentCh:
	case <-s.done:
		t.Fatalf("session ended after releasing the Join response: state=%q code=%q msg=%q",
			s.fatalState, s.fatalCode, s.fatalMsg)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for a sync with the new tag")
	}
	if err := s.ctx.Err(); err != nil {
		t.Fatalf("session context ended after a stale supersede: %v", err)
	}
	wantTag := center.currentTag()
	s.stateMu.RLock()
	current, dp := s.current, s.dp
	s.stateMu.RUnlock()
	if current == nil {
		t.Fatal("session has no current snapshot")
	}
	if current.sessionTag != wantTag {
		t.Fatalf("current tag = %x, want %x", current.sessionTag, wantTag)
	}
	if dp == nil {
		t.Fatal("data plane is not running")
	}
	dp.mu.RLock()
	dpTag := dp.sessionTag
	dp.mu.RUnlock()
	if dpTag != wantTag {
		t.Fatalf("data plane tag = %x, want %x", dpTag, wantTag)
	}

	// A supersede response for the current tag/epoch is genuine and must stop
	// the session with the stable session_superseded code.
	center.supersedeAll.Store(true)
	select {
	case <-s.done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the genuine supersede to end the session")
	}
	if s.fatalState != StateUnauthorized || s.fatalCode != "session_superseded" {
		t.Fatalf("fatal = %q/%q, want %q/session_superseded",
			s.fatalState, s.fatalCode, StateUnauthorized)
	}
}
