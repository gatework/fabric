package cli

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/netops/term"
)

func TestCollectCancellationSummary(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stderr bytes.Buffer
	p := term.NewBatchProgress(ctx, &stderr, true)
	p.Begin("采集快照", 4)
	first := netip.MustParseAddr("192.0.2.1")
	p.Start(first)
	p.Finish(first, true)
	p.Start(first.Next())
	p.Finish(first.Next(), false)
	p.Start(first.Next().Next())
	cancel()
	p.Finish(first.Next().Next(), false)
	p.Close()
	_, tail, found := strings.Cut(stderr.String(), "采集快照已取消")
	if !found || tail != "：已成功 1 台，未成功完成 3 台（执行中 1，未开始 1，此前失败 1）。\n" {
		t.Fatalf("unexpected cancellation summary: %q", stderr.String())
	}
}
