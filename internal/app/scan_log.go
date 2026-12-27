package app

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

type riskLoggerKey struct{}
type indexTimingsKey struct{}

// WithRiskLogger propagates the invoking command's correlation-aware logger.
// No logger or diagnostics are written to the command's result stream.
func WithRiskLogger(ctx context.Context, logger *slog.Logger) context.Context {
	if logger == nil {
		return ctx
	}
	return context.WithValue(ctx, riskLoggerKey{}, logger)
}

func riskLogger(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(riskLoggerKey{}).(*slog.Logger); ok {
		return logger
	}
	return slog.Default()
}

type indexTimings struct {
	start                  time.Time
	members, rows, elapsed atomic.Int64
}

// TraceIndex aggregates one publication without per-object logging.
func TraceIndex(ctx context.Context) (context.Context, func()) {
	logger := riskLogger(ctx)
	if !logger.Enabled(ctx, slog.LevelDebug) {
		return ctx, func() {}
	}
	trace := &indexTimings{start: time.Now()}
	return context.WithValue(ctx, indexTimingsKey{}, trace), func() {
		logger.DebugContext(ctx, "index publication", slog.String("module", "fabric"),
			slog.Int64("members", trace.members.Load()), slog.Int64("outcomes", trace.rows.Load()),
			slog.Int64("index_us", trace.elapsed.Load()), slog.Int64("total_us", time.Since(trace.start).Microseconds()),
			slog.Bool("cancelled", ctx.Err() != nil))
	}
}

func recordIndex(ctx context.Context, w *indexWriter) func() {
	trace, ok := ctx.Value(indexTimingsKey{}).(*indexTimings)
	if !ok {
		return func() {}
	}
	at := time.Now()
	return func() {
		trace.members.Add(1)
		trace.rows.Add(int64(len(w.outcomes)))
		trace.elapsed.Add(time.Since(at).Microseconds())
	}
}

type scanTimings struct {
	start               time.Time
	lock, writer, rules time.Duration
}

func (stats *scanTimings) log(ctx context.Context, out ScanResult, err error) {
	log := riskLogger(ctx)
	if !log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	log.DebugContext(ctx, "risk scan", slog.String("module", "fabric"), slog.String("operation", "fabric.risk.scan"),
		slog.Int64("elapsed_us", time.Since(stats.start).Microseconds()), slog.Int64("lock_wait_us", stats.lock.Microseconds()),
		slog.Int64("db_wait_us", stats.writer.Microseconds()), slog.Int64("rules_us", stats.rules.Microseconds()),
		slog.Bool("reused", out.Reused), slog.Bool("failed", err != nil), slog.Bool("cancelled", ctx.Err() != nil),
		slog.Int("deferred", out.Deferred), slog.Int("failures", out.Failures), slog.Int("stale", out.StaleEvidence))
}
