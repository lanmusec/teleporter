package gateway

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/lanmusec/teleporter/internal/acl"
	"github.com/lanmusec/teleporter/internal/regclient"
)

// auditLogger 记录跨网流的审计信息：连接级（首包）判决、拒绝计数与流量字节数。
// MVP 以五元组为流，空闲 30s 视为关闭并输出汇总。
type auditLogger struct {
	log *slog.Logger

	mu    sync.Mutex
	flows map[flowKey]*flowInfo
}

type flowKey struct {
	proto    uint8
	src, dst [4]byte
	sport    uint16
	dport    uint16
}

type flowInfo struct {
	first, last time.Time
	packets     uint64
	bytes       uint64
	rule        uint64
	allowed     bool
	denied      uint64
}

const (
	flowIdleTimeout = 30 * time.Second
	flowSweepEvery  = 10 * time.Second
)

func newAuditLogger(log *slog.Logger) *auditLogger {
	a := &auditLogger{log: log, flows: make(map[flowKey]*flowInfo)}
	go a.sweepLoop()
	return a
}

// check 综合 ACL 与已建连接做判决，并记录审计：
//  1. 本向已有放行流（后续包）→ 放行；
//  2. 反向已有放行流（回程包，如 TCP 回程目的为临时端口）→ 视为 established 放行；
//  3. 否则查 ACL 规则；engine 为 nil 表示未启用强制（仅测试）。
func (a *auditLogger) check(eng *acl.Engine, src, dst net.IP, proto uint8, sport, dport uint16, n int) (bool, uint64) {
	key := makeFlowKey(src, dst, proto, sport, dport)

	a.mu.Lock()
	f, ok := a.flows[key]
	a.mu.Unlock()
	if ok && f.allowed {
		a.observe(src, dst, proto, sport, dport, n, f.rule, true)
		return true, f.rule
	}

	revKey := makeFlowKey(dst, src, proto, dport, sport)
	a.mu.Lock()
	rf, rok := a.flows[revKey]
	a.mu.Unlock()
	if rok && rf.allowed {
		a.observe(src, dst, proto, sport, dport, n, rf.rule, true)
		return true, rf.rule
	}

	if eng == nil {
		a.observe(src, dst, proto, sport, dport, n, 0, true)
		return true, 0
	}
	rule, allowed := eng.Allow(src, dst, proto, dport)
	a.observe(src, dst, proto, sport, dport, n, rule, allowed)
	return allowed, rule
}

func makeFlowKey(src, dst net.IP, proto uint8, sport, dport uint16) flowKey {
	k := flowKey{proto: proto, sport: sport, dport: dport}
	copy(k.src[:], src.To4())
	copy(k.dst[:], dst.To4())
	return k
}

func (a *auditLogger) observe(src, dst net.IP, proto uint8, sport, dport uint16, n int, rule uint64, allowed bool) {
	key := makeFlowKey(src, dst, proto, sport, dport)

	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.flows[key]
	now := time.Now()
	if !ok {
		f = &flowInfo{first: now, rule: rule, allowed: allowed}
		a.flows[key] = f
		if allowed {
			a.log.Info("flow allowed",
				"proto", protoName(proto),
				"src", src.String(), "sport", sport,
				"dst", dst.String(), "dport", dport,
				"rule", rule,
			)
		} else {
			a.log.Warn("flow denied",
				"proto", protoName(proto),
				"src", src.String(), "sport", sport,
				"dst", dst.String(), "dport", dport,
			)
		}
	}
	f.last = now
	f.packets++
	f.bytes += uint64(n)
	if !allowed {
		f.denied++
	}
}

func (a *auditLogger) sweepLoop() {
	t := time.NewTicker(flowSweepEvery)
	defer t.Stop()
	for range t.C {
		a.sweep()
	}
}

func (a *auditLogger) sweep() {
	cutoff := time.Now().Add(-flowIdleTimeout)
	a.mu.Lock()
	var closed []struct {
		key flowKey
		f   *flowInfo
	}
	for k, f := range a.flows {
		if f.last.Before(cutoff) {
			closed = append(closed, struct {
				key flowKey
				f   *flowInfo
			}{k, f})
			delete(a.flows, k)
		}
	}
	a.mu.Unlock()

	for _, c := range closed {
		src := net.IP(c.key.src[:]).String()
		dst := net.IP(c.key.dst[:]).String()
		if c.f.allowed {
			a.log.Info("flow closed",
				"proto", protoName(c.key.proto),
				"src", src, "sport", c.key.sport,
				"dst", dst, "dport", c.key.dport,
				"packets", c.f.packets, "bytes", c.f.bytes,
				"rule", c.f.rule,
				"duration", c.f.last.Sub(c.f.first).String(),
			)
		} else {
			a.log.Warn("denied flow closed",
				"proto", protoName(c.key.proto),
				"src", src, "sport", c.key.sport,
				"dst", dst, "dport", c.key.dport,
				"denied_packets", c.f.denied, "bytes", c.f.bytes,
			)
		}
	}
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	default:
		return fmt.Sprintf("ip/%d", p)
	}
}

// stateCache 是网关本地持久化的控制面快照（olreg 不可用时的降级依据）。
type stateCache struct {
	Revision uint64                   `json:"revision"`
	Vnets    []map[string]any         `json:"vnets,omitempty"`
	Routes   []map[string]any         `json:"routes"`
	ACL      []map[string]any         `json:"acl"`
}

func saveStateCache(path string, st *regclient.State) error {
	if path == "" || st == nil {
		return nil
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadStateCache(path string) *regclient.State {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var st regclient.State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil
	}
	if st.Revision == 0 {
		return nil
	}
	return &st
}
