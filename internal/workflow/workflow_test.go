package workflow_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/credential"
	nd "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/secret"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/workflow"
)

func writeBundle(tb testing.TB, b *workflow.Bundle) string {
	tb.Helper()
	st, err := store.Open(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	if err := workflow.WriteBundle(context.Background(), st, b); err != nil {
		tb.Fatal(err)
	}
	return st.Root()
}

func TestPlanRefusesIncompleteEvidence(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Switches[0].Config = nil
	b, err := workflow.Plan(workflow.PlanRequest{Fleet: f})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Refused) != 1 || b.Refused[0].Switch != "DC1-LEF01" {
		t.Errorf("refused = %+v", b.Refused)
	}
}

func TestPlanNeedsIntent(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	f.Intent = nil
	if _, err := workflow.Plan(workflow.PlanRequest{Fleet: f}); err == nil {
		t.Fatal("planned without intent")
	}
}

func TestImportAndCheck(t *testing.T) {
	t.Parallel()
	f := fleet(t)
	in, conflicts := workflow.Adopt(&workflow.Fleet{Switches: f.Switches})
	if len(in.Regions) != 1 || len(conflicts) != 0 {
		t.Fatalf("import: %d regions, conflicts %+v", len(in.Regions), conflicts)
	}
	if err := in.Validate(); err != nil {
		t.Fatalf("imported intent invalid: %v", err)
	}
	rep, err := workflow.Check(t.Context(), workflow.CheckRequest{Fleet: f, Baseline: workflow.DeriveBaseline(f)})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Switches) != 2 || len(rep.Fabrics) != 1 {
		t.Errorf("report = %d switches %d fabrics", len(rep.Switches), len(rep.Fabrics))
	}
}

func reply(command, body string) connectortest.Step {
	return connectortest.Reply(command+"\n", command+"\r\n"+body+"leaf# ")
}

func scriptedLeaf(t *testing.T, reads ...connectortest.Step) (*connector.Dialer, nd.Device) {
	t.Helper()
	steps := []connectortest.Step{
		connectortest.Send("\r\nleaf# "), reply("terminal length 0", ""), reply("terminal width 511", ""),
	}
	steps = append(steps, reads...)
	steps = append(steps, connectortest.Hangup("exit\n"))
	dialer, err := connector.NewDialer(connector.Options{Registry: vendors.Builtin(),
		Credentials: credential.Static{Username: "unit", Password: secret.New("unit")},
		Transport:   connectortest.NewDialer(t, steps), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return dialer, nd.Device{ID: "unit", Mgmt: netip.MustParseAddr("127.0.0.1"), Platform: "cisco_nxos"}
}

func TestCollectPublishesOriginalReceipts(t *testing.T) {
	t.Parallel()
	dialer, d := scriptedLeaf(t, reply("show running-config", "hostname leaf\r\n"),
		reply("show cdp neighbors detail", "% Invalid command at '^' marker\r\n"),
		reply("show interface brief", "Ethernet VLAN Type Mode Status Reason Speed Port\r\n"),
		reply("show port-channel summary", "Group Port-channel Type Protocol Member Ports\r\n"),
		reply("show mac address-table", "VLAN MAC Address Type age Secure NTFY Ports\r\n"),
		reply("show bgp ipv4 unicast summary vrf all", "% Invalid command at '^' marker\r\n"),
		reply("show ip route summary vrf all", "IP Route Table for VRF default\r\n"))
	root := t.TempDir()
	var original capture.Capture
	rows, err := workflow.Collect(t.Context(), []nd.Device{d}, root, 1, batch.Events[workflow.CollectResult]{}, nil, func(ctx context.Context, member nd.Device) (capture.Capture, error) {
		c, err := netconnector.New(dialer, member).CollectCapture(ctx)
		original = c
		return c, err
	})
	if err != nil || len(rows) != 1 || rows[0].Commands != 7 || rows[0].Rejected != 2 || rows[0].Error != string(failure.CodeRejected) {
		t.Fatalf("collection rows %v, error %v", rows, err)
	}
	saved, err := snapshot.ReadDir(t.Context(), filepath.Join(root, d.Mgmt.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Outputs) != 7 || !saved.Outputs[6].OK() || !saved.Outputs[0].OK() || saved.Outputs[1].Failure != failure.CodeRejected ||
		!saved.Outputs[0].RecordedAt.Before(saved.Outputs[1].RecordedAt) {
		t.Fatal("receipt order, status or time lost")
	}
	for i, o := range saved.Outputs {
		want := original.Outputs[i]
		if o.Command != want.Command || o.Raw != want.Raw || o.Raw == "" || !o.RecordedAt.Equal(want.RecordedAt) ||
			o.Failure != want.Failure || o.Prompt == "" || o.Duration.Milliseconds() != want.Duration.Milliseconds() {
			t.Errorf("stored receipt %d differs from the connector", i)
		}
	}
	fixed, err := workflow.LoadSnapshot(t.Context(), root, nil, workflow.LoadOptions{})
	if err != nil || len(fixed.Freshness) != 1 {
		t.Fatal("read fixed history", err)
	}
	if fixed.Switches[0].Coverage.Status(device.DimCDP) != evidence.StatusFailed {
		t.Fatal("failed CDP probe lost its coverage status")
	}
	r := fixed.Freshness[0].Receipt
	if r == nil || len(r.Dimensions) != 5 {
		t.Fatal("fixed history lost commands")
	}
	for i, dim := range r.Dimensions {
		cmd, o := dim.Commands[0], original.Outputs[i]
		if cmd.Command != o.Command || !cmd.ObservedAt.Equal(o.RecordedAt) || cmd.Failure != o.Failure || cmd.Digest != o.Digest() {
			t.Errorf("fixed history differs from connector receipt %d", i)
		}
	}
}

func TestCollectKeepsDriverIncompleteConfig(t *testing.T) {
	t.Parallel()
	const config = "show running-config"
	dialer, d := scriptedLeaf(t, reply(config, "!Command: show running-config\r\n"))
	c, err := netconnector.New(dialer, d).CollectCapture(t.Context())
	o, ok := c.Output(config)
	if failure.Primary(err) != failure.CodeIncomplete || !ok || o.Failure != failure.CodeIncomplete || o.Raw == "" || o.RecordedAt.IsZero() {
		t.Fatal("driver completeness failure did not reach the original command receipt")
	}
}

func TestQueryRetainsSelectedAnswerAndFailedAttempt(t *testing.T) {
	t.Parallel()
	const config, macs = "show running-config", "show mac address-table"
	const rejected = "% Invalid command at '^' marker\r\n"
	for _, mode := range []cache.Mode{cache.ModeAuto, cache.ModeLive} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			// Both phases need a read. The connector peer accepts exactly one session.
			dialer, d := scriptedLeaf(t, reply(config, "hostname leaf\r\n"), reply(macs, rejected))
			root := t.TempDir()
			raw, err := snapshot.OpenDevice(root, d)
			if err != nil {
				t.Fatal(err)
			}
			old := capture.Output{Command: macs, Raw: "VLAN MAC Address Type age Secure NTFY Ports\n", RecordedAt: time.Now().UTC().Add(-48 * time.Hour)}
			if err := raw.Save(t.Context(), capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{old}}); err != nil {
				t.Fatal(err)
			}
			q := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { return dialer, nil }, CacheDir: root, ConfigTTL: time.Hour}
			o, err := workflow.ReadObservation(t.Context(), d, []evidence.Dimension{device.DimMACs}, raw, q, cache.Policy{Mode: mode, DefaultTTL: time.Hour})
			if closeErr := q.Close(t.Context()); closeErr != nil {
				t.Fatal(closeErr)
			}
			f := o.Freshness
			if (err != nil) != (mode == cache.ModeLive) || f.Failure != failure.CodeRejected || f.Refreshed || f.Receipt == nil || len(f.Receipt.Dimensions) != 2 {
				t.Fatalf("missing two-phase query failure: %v, %+v", err, f)
			}
			for _, r := range []*cache.Receipt{f.Receipt, f.Attempt} {
				if r == nil || len(r.Dimensions) != 2 || len(r.Dimensions[0].Commands) != 1 || len(r.Dimensions[1].Commands) != 1 ||
					r.Dimensions[0].Commands[0].Command != config || r.Dimensions[1].Commands[0].Command != macs {
					t.Fatal("two phases lost or duplicated command receipts")
				}
			}
			a, err := archive.Open(filepath.Join(root, "configurations"))
			if err != nil {
				t.Fatal(err)
			}
			archived, err := a.Observe(t.Context(), d, "", cache.ModeOffline, time.Hour, nil)
			if err != nil || !archived.RecordedAt.Equal(f.Receipt.Dimensions[0].Commands[0].ObservedAt) {
				t.Fatal("configuration archive lost the connector observation time", err)
			}
			f.Attempt.Dimensions[0].Commands[0].Command = "changed in attempt"
			if f.Receipt.Dimensions[0].Commands[0].Command != config {
				t.Fatal("attempt and chosen commands share writable storage")
			}
			got := f.Receipt.Dimensions[1].Commands[0]
			answer, ok := o.Capture.Answer(macs)
			if mode == cache.ModeLive {
				if ok || got.Failure != failure.CodeRejected || got.ObservedAt.Equal(old.RecordedAt) {
					t.Fatal("strict live supplied an old command")
				}
				return
			}
			if !ok || !answer.RecordedAt.Equal(old.RecordedAt) || !f.Oldest.Equal(old.RecordedAt) || got.Source != cache.SourceFallback ||
				got.Digest != old.Digest() || f.Attempt == nil || len(f.Attempt.Dimensions) != 2 {
				t.Fatal("lost verified historical command or phase receipts")
			}
			attempt := f.Attempt.Dimensions[1].Commands[0]
			if attempt.Command != macs || attempt.Failure != failure.CodeRejected || !attempt.ObservedAt.After(old.RecordedAt) || attempt.Digest == got.Digest {
				t.Fatal("failed attempt was replaced with the selected answer")
			}
		})
	}
}

func TestQueryRejectsMismatchedFleetView(t *testing.T) {
	t.Parallel()
	d := nd.Device{ID: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("127.0.0.1"), Labels: map[string]string{"view": "a"}}
	inv, report := nd.New([]nd.Device{d})
	if report.Accepted != 1 {
		t.Fatal("invalid test inventory")
	}
	raw := snapshot.NewFleet(t.TempDir(), inv)
	if _, err := raw.Merge(t.Context(), capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: "show running-config", Raw: "hostname original", RecordedAt: time.Now()},
	}}); err != nil {
		t.Fatal(err)
	}
	d.Labels["view"] = "b"
	for _, mode := range []cache.Mode{cache.ModeAuto, cache.ModeOffline, cache.ModeLive} {
		o, err := workflow.ReadObservation(t.Context(), d, workflow.ConfigOnly(), raw, nil, cache.Policy{Mode: mode, DefaultTTL: time.Hour})
		if err == nil || o.Freshness.Failure != failure.CodeInvalid || !o.Capture.Empty() || !o.Freshness.Oldest.IsZero() {
			t.Errorf("%s accepted an identity outside the bound fleet: %v, %+v", mode, err, o.Freshness)
		}
	}
}
