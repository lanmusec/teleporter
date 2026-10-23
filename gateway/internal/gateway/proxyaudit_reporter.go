package gateway

import (
	"context"
	"log/slog"
	"time"

	"github.com/lanmusec/teleporter/proto"
)

type proxyAuditSink interface {
	ReportProxyAudit(ctx context.Context, events []*protocol.ProxyAuditEvent) error
}

const (
	proxyAuditQueueSize   = 1024
	proxyAuditBatchSize   = 50
	proxyAuditFlushPeriod = time.Second
)

// proxyAuditReporter 将代理审计异步批量上报中心；队列满时丢弃并计数，
// 不阻塞数据面。
type proxyAuditReporter struct {
	sink    proxyAuditSink
	log     *slog.Logger
	metrics *proxyMetrics
	ch      chan *protocol.ProxyAuditEvent
}

func newProxyAuditReporter(ctx context.Context, sink proxyAuditSink, log *slog.Logger, metrics *proxyMetrics) *proxyAuditReporter {
	r := &proxyAuditReporter{
		sink: sink, log: log, metrics: metrics,
		ch: make(chan *protocol.ProxyAuditEvent, proxyAuditQueueSize),
	}
	go r.run(ctx)
	return r
}

func (r *proxyAuditReporter) report(ev *protocol.ProxyAuditEvent) {
	if r == nil || r.sink == nil || ev == nil {
		return
	}
	select {
	case r.ch <- ev:
	default:
		if r.metrics != nil {
			r.metrics.auditDropped.Inc()
		}
		r.log.Warn("proxy audit queue full, dropping event", "action", ev.Action)
	}
}

func (r *proxyAuditReporter) run(ctx context.Context) {
	t := time.NewTicker(proxyAuditFlushPeriod)
	defer t.Stop()
	batch := make([]*protocol.ProxyAuditEvent, 0, proxyAuditBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := r.sink.ReportProxyAudit(fctx, batch)
		cancel()
		if err != nil {
			if r.metrics != nil {
				r.metrics.auditDropped.Add(float64(len(batch)))
			}
			r.log.Warn("proxy audit report failed", "count", len(batch), "err", err)
		} else if r.metrics != nil {
			r.metrics.auditReported.Add(float64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case ev := <-r.ch:
			batch = append(batch, ev)
			if len(batch) >= proxyAuditBatchSize {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}
