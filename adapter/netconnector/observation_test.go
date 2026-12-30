package netconnector_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/connectortest"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/net-connector/vendors/cisco"
	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/credential"
	nd "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/device"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/vendors/nxos"
)

func reply(command, body string) connectortest.Step {
	return connectortest.Reply(command+"\n", command+"\r\n"+body+"leaf# ")
}

func scriptedLeaf(t *testing.T, reads ...connectortest.Step) (*connector.Dialer, nd.Device) {
	t.Helper()
	steps := []connectortest.Step{
		connectortest.Send("\r\nleaf# "), reply("terminal length 0", ""), reply("terminal width 511", ""),
	}
	steps = append(steps, reads...)
	if !steps[len(steps)-1].Close {
		steps = append(steps, connectortest.Hangup("exit\n"))
	}
	dialer, err := connector.NewDialer(connector.Options{Registry: vendors.Builtin(),
		Credentials: credential.Static{Username: "unit", Password: secret.New("unit")},
		Transport:   connectortest.NewDialer(t, steps), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return dialer, nd.Device{ID: "unit", Name: "leaf", Mgmt: netip.MustParseAddr("127.0.0.1"), Platform: "cisco_nxos"}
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
	rows, err := inventory.Collect(t.Context(), []nd.Device{d}, root, "lab", 1, batch.Events[inventory.CollectResult]{}, nil, func(ctx context.Context, member nd.Device) (inventory.Observation, error) {
		c, err := netconnector.New(dialer, member).CollectCapture(ctx)
		original = c
		return inventory.Observation{Capture: c}, err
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
		if o.Identity != cache.IdentityMatched || o.CollectionID == "" || o.CollectionID != want.CollectionID ||
			o.Command != want.Command || o.Raw != want.Raw || o.Raw == "" || !o.RecordedAt.Equal(want.RecordedAt) ||
			o.Failure != want.Failure || o.Prompt == "" || o.Duration.Milliseconds() != want.Duration.Milliseconds() {
			t.Errorf("stored receipt %d differs from the connector", i)
		}
	}
	fixed, err := inventory.LoadSnapshot(t.Context(), root, nil, inventory.LoadOptions{})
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
			d.Labels = map[string]string{"view": "tenant-a"}
			root := t.TempDir()
			raw, err := snapshot.OpenDevice(root, d)
			if err != nil {
				t.Fatal(err)
			}
			old := capture.Output{Command: macs, Raw: "VLAN MAC Address Type age Secure NTFY Ports\n", RecordedAt: time.Now().UTC().Add(-48 * time.Hour)}
			if err := raw.Save(t.Context(), capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, d.Labels["view"]), Outputs: []capture.Output{old}}); err != nil {
				t.Fatal(err)
			}
			q := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { return dialer, nil }, CacheDir: root, ConfigTTL: time.Hour}
			o, err := inventory.ReadObservation(t.Context(), d, []evidence.Dimension{device.DimMACs}, raw, q, cache.Policy{Mode: mode, DefaultTTL: time.Hour})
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
			archived, err := a.Observe(t.Context(), d, d.Labels["view"], cache.ModeOffline, time.Hour, nil)
			if err != nil || !archived.RecordedAt.Equal(f.Receipt.Dimensions[0].Commands[0].ObservedAt) {
				t.Fatal("configuration archive lost the connector observation time", err)
			}
			stored, found, err := raw.Load(t.Context(), d.Mgmt)
			if err != nil || !found || stored.DeviceKey != f.Receipt.DeviceKey() || o.Capture.DeviceKey != stored.DeviceKey {
				t.Fatalf("two-phase refresh lost the device or view: %v", err)
			}
			if previous, ok := stored.Answer(macs); !ok || !previous.RecordedAt.Equal(old.RecordedAt) || previous.Digest() != old.Digest() {
				t.Fatal("failed live probe displaced the last successful MAC observation")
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

func TestQueryUsesUnboundHistoryOnlyOffline(t *testing.T) {
	t.Parallel()
	d := nd.Device{ID: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("127.0.0.1")}
	// OpenDevice now binds even anonymous writes to its device key.
	raw, err := snapshot.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := capture.Output{Command: nxos.RunningConfig, Raw: "hostname original\n", RecordedAt: time.Now().UTC()}
	if err := raw.Save(t.Context(), capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{old}}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []cache.Mode{cache.ModeAuto, cache.ModeOffline} {
		o, err := inventory.ReadObservation(t.Context(), d, inventory.ConfigOnly(), raw, nil, cache.Policy{Mode: mode, DefaultTTL: time.Hour})
		answer, ok := o.Capture.Answer(nxos.RunningConfig)
		if mode == cache.ModeAuto {
			if err == nil || ok {
				t.Fatal("automatic refresh reused evidence without an identity")
			}
		} else if err != nil || !ok || answer.Digest() != old.Digest() || o.Capture.DeviceKey != "" {
			t.Fatalf("offline replay lost or relabeled legacy evidence: %v", err)
		}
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
		o, err := inventory.ReadObservation(t.Context(), d, inventory.ConfigOnly(), raw, nil, cache.Policy{Mode: mode, DefaultTTL: time.Hour})
		if err == nil || o.Freshness.Failure != failure.CodeInvalid || !o.Capture.Empty() || !o.Freshness.Oldest.IsZero() {
			t.Errorf("%s accepted an identity outside the bound fleet: %v, %+v", mode, err, o.Freshness)
		}
	}
}

func TestDeviceSessionRejectsDriftBeforeNativeOperations(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"checkpoint", "save"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			// The scripted session accepts only a read followed by logout.
			dial, d := scriptedLeaf(t, reply(nxos.RunningConfig, "hostname leaf\r\n"))
			client := netconnector.New(dial, d)
			digest := evidence.DigestString("other configuration")
			var err error
			if op == "save" {
				_, err = client.Save(t.Context(), digest, evidence.DigestString("save"))
			} else {
				_, err = client.CheckpointFor(t.Context(), "fabric-unit", digest, nil, "")
			}
			if !errors.Is(err, change.ErrDrifted) {
				t.Fatalf("expected drift refusal, got %v", err)
			}
		})
	}
}

func TestBudgetedQueryVerifiesConfigurationBeforeArchiving(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		want       failure.Code
	}{
		{"verified", "hostname leaf\r\n", failure.CodeUnset},
		{"incomplete", "!Command: show running-config\r\n", failure.CodeIncomplete},
		{"exhausted", "", failure.CodeLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var reads []connectortest.Step
			last := reply(nxos.RunningConfig, tc.body)
			if tc.want == failure.CodeLimit {
				last = reply(nxos.RunningConfig, strings.Repeat("bounded", 20))
				last.Close = true
			}
			reads = append(reads, last)
			dialer, d := scriptedLeaf(t, reads...)
			d.Labels = map[string]string{"view": "tenant-a"}
			root := t.TempDir()
			raw, err := snapshot.OpenDevice(root, d)
			if err != nil {
				t.Fatal(err)
			}
			q := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { return dialer, nil }, CacheDir: root, ConfigTTL: time.Hour}
			b, err := budget.New(budget.Limits{Device: 2048})
			if err != nil {
				t.Fatal(err)
			}
			ctx := budget.WithContext(t.Context(), b)
			// Leave sufficient budget to reach the running-config command.
			const setup = int64(len("terminal length 0\nleaf# ") + len("terminal width 511\nleaf# "))
			if tc.want == failure.CodeLimit {
				if err := b.Charge(ctx, d.Mgmt, b.Remaining(d.Mgmt)-setup-32); err != nil {
					t.Fatal(err)
				}
			}
			before := b.Remaining(d.Mgmt)
			o, err := inventory.ReadObservation(ctx, d, inventory.ConfigOnly(), raw, q, cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour})
			if closeErr := q.Close(ctx); closeErr != nil {
				t.Fatal(closeErr)
			}
			if failure.Primary(err) != tc.want {
				t.Fatalf("live observation: %v, want %s", err, tc.want)
			}
			a, err := archive.Open(filepath.Join(root, "configurations"))
			if err != nil {
				t.Fatal(err)
			}
			saved, err := a.Observe(ctx, d, d.Labels["view"], cache.ModeOffline, time.Hour, nil)
			if tc.want != failure.CodeUnset {
				if !errors.Is(err, archive.ErrNotFound) || saved.Attempt == nil || saved.Attempt.Failure != tc.want {
					t.Fatalf("expected only a failed archive attempt, got %v, %v", saved.Attempt, err)
				}
				return
			}
			answer, ok := o.Capture.Answer(nxos.RunningConfig)
			if err != nil || !ok || answer.Identity != cache.IdentityMatched || answer.CollectionID == "" || strings.TrimSpace(saved.Text) != "hostname leaf" || !saved.RecordedAt.Equal(answer.RecordedAt) {
				t.Fatalf("missing verified configuration under the selected view: %v", err)
			}
			if used := before - b.Remaining(d.Mgmt); used == 0 || used != setup+int64(len(answer.Raw)) {
				t.Fatalf("charged %d bytes, want %d", used, setup+int64(len(answer.Raw)))
			}
		})
	}
}

func TestQuerySessionUsesExplicitBudgetAndExposesIdentity(t *testing.T) {
	t.Parallel()
	runtime, extra := "show mac address-table", nxos.RawCaptures()[0]
	dial, d := scriptedLeaf(t, reply(nxos.RunningConfig, "hostname leaf\r\n"), reply(runtime, "VLAN MAC Address Type age Secure NTFY Ports\r\n"), reply(extra, "BGP summary information for VRF VXLAN\r\n"))
	q := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { return dial, nil }, CacheDir: t.TempDir(), ConfigTTL: time.Hour}
	b, err := budget.New(budget.Limits{Device: 2048})
	if err != nil {
		t.Fatal(err)
	}
	opErr, closeErr := q.Open(t.Context(), d, func(ctx context.Context, s ops.Session) error {
		id, ok := s.(ops.IdentityReporter)
		if !ok || id.Identity() != cache.IdentityMatched {
			t.Error("missing connector identity")
		}
		for _, cmd := range []string{nxos.RunningConfig, runtime, extra} {
			before := b.Remaining(d.Mgmt)
			var c capture.Capture
			var err error
			if cmd == extra {
				c, err = q.CollectRaw(budget.WithContext(ctx, b), []string{cmd})
			} else {
				c, err = s.Collect(ctx, []string{cmd}, b)
			}
			if err != nil {
				return err
			}
			if used := before - b.Remaining(d.Mgmt); len(c.Outputs) != 1 || used == 0 || used != int64(len(c.Outputs[0].Raw)) {
				t.Errorf("explicit budget charged %d bytes for %d replies to %q", used, len(c.Outputs), cmd)
			}
		}
		return nil
	})
	if err := errors.Join(opErr, closeErr, q.Close(t.Context())); err != nil {
		t.Fatal(err)
	}
}

func TestProcedureDriftStopsBeforeCheckpoint(t *testing.T) {
	t.Parallel()
	// No configuration read or checkpoint is permitted after a procedure change.
	dial, d := scriptedLeaf(t)
	_, err := netconnector.New(dial, d).CheckpointFor(t.Context(), "fabric-unit", evidence.DigestString("config"), nil, evidence.DigestString("changed"))
	if failure.Primary(err) != failure.CodeDrifted {
		t.Fatalf("changed procedure: %v", err)
	}
}

func TestSavePreservesNativeAcknowledgementAndUncertainty(t *testing.T) {
	t.Parallel()
	for _, ack := range []bool{true, false} {
		t.Run(map[bool]string{true: "confirmed", false: "no acknowledgement"}[ack], func(t *testing.T) {
			t.Parallel()
			const body = "hostname leaf\r\n"
			command := cisco.NewNXOS().SaveProcedure().Steps[0].Text
			var response string
			if ack {
				response = "Copy complete.\r\n"
			}
			dial, d := scriptedLeaf(t, reply(nxos.RunningConfig, body), reply(command, response))
			procedure, err := connector.SaveDigest(cisco.NewNXOS())
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := nxos.ParseConfig(t.Context(), body)
			if err != nil {
				t.Fatal(err)
			}
			r, err := netconnector.New(dial, d).Save(t.Context(), evidence.Digest(cfg.Fingerprint), procedure)
			if (err == nil) != ack || !r.Attempted || !r.Sent || r.StartupVerified || r.Confirmed != ack || r.Uncertain == ack {
				t.Fatalf("save evidence %+v, err %v", r, err)
			}
		})
	}
}

type lockedProvider struct{}

func (lockedProvider) Lookup(context.Context, nd.Device) (credential.Credentials, error) {
	return credential.Credentials{}, failure.New(failure.CodeLocked, "unit")
}

func TestQueryCredentialChecksPreserveFailure(t *testing.T) {
	t.Parallel()
	q := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { return nil, context.Canceled }}
	if err := q.CheckCredentials(t.Context(), nd.Device{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("dialer error: %v", err)
	}
	q.Dialer = func() (*connector.Dialer, error) {
		return connector.NewDialer(connector.Options{Registry: vendors.Builtin(), Credentials: lockedProvider{}, Transport: connectortest.NewDialer(t, nil)})
	}
	if err := q.CheckCredentials(t.Context(), nd.Device{}); failure.Primary(err) != failure.CodeLocked {
		t.Fatalf("provider failure: %v", err)
	}
}

func TestManagedQueryPreservesVerifiedArchiveIdentity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dialer, d := scriptedLeaf(t, reply(nxos.RunningConfig, "hostname leaf\r\n"))
	env := filepath.Join(t.TempDir(), "environments", "lab")
	root := filepath.Join(env, "cache", "shared")
	archiveDir := filepath.Join(env, "data", "configurations", "shared")
	configs, err := archive.Open(archiveDir)
	if err != nil {
		t.Fatal(err)
	}
	// Baseline and NetOps may already have stored a verified head for this device.
	if _, err := configs.ObserveVerified(ctx, d, "", cache.ModeLive, time.Hour, func(context.Context) (archive.ReadResult, error) {
		return archive.ReadResult{Text: "hostname leaf", Identity: cache.IdentityMatched, CollectionID: "baseline", ObservedAt: time.Now().UTC().Add(-time.Minute)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := snapshot.OpenDevice(root, d)
	if err != nil {
		t.Fatal(err)
	}
	query := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { return dialer, nil }, ConfigurationsDir: archiveDir, ConfigTTL: time.Hour}
	obs, err := inventory.ReadObservation(ctx, d, inventory.ConfigOnly(), raw, query, cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour})
	if err = errors.Join(err, query.Close(ctx)); err != nil {
		t.Fatal(err)
	}
	saved, err := configs.ObserveVerified(ctx, d, "", cache.ModeOffline, time.Hour, nil)
	if err != nil || !saved.Reusable(time.Now(), time.Hour) || saved.Proof().CollectionID == "baseline" || !saved.RecordedAt.Equal(obs.Capture.RecordedAt()) {
		t.Fatalf("missing verified refresh: %v, %+v", err, saved.Proof())
	}
}

func TestCollectDimensionsUsesOnlyPlannedCommands(t *testing.T) {
	t.Parallel()
	dialer, d := scriptedLeaf(t, reply(nxos.RunningConfig, "hostname leaf\r\n"), reply("show interface brief", "Ethernet VLAN Type Mode Status Reason Speed Port\r\n"))
	c, err := netconnector.New(dialer, d).CollectDimensions(t.Context(), []evidence.Dimension{device.DimVPC, device.DimInterfaces}, false)
	if err != nil || len(c.Outputs) != 2 || c.Outputs[0].Command != nxos.RunningConfig || c.Outputs[1].Command != "show interface brief" {
		t.Fatalf("unexpected probe count %d: %v", len(c.Outputs), err)
	}
}

func TestVerifyStartupRequiresMatchingReadOnlyEvidence(t *testing.T) {
	t.Parallel()
	const running = "hostname leaf\r\n"
	procedure, err := connector.SaveDigest(cisco.NewNXOS())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := nxos.ParseConfig(t.Context(), running)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, startup string
		ok            bool
	}{
		{"match", "!Command: show startup-config\r\n" + running, true},
		{"different configuration", running + "feature ospf\r\n", false},
		{"different device", "hostname other\r\n", false},
		{"missing", "", false},
		{"unsupported", "% Invalid command\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dial, d := scriptedLeaf(t, reply(nxos.RunningConfig, running), reply(nxos.StartupConfig, tc.startup))
			err := netconnector.New(dial, d).VerifyStartup(t.Context(), evidence.Digest(cfg.Fingerprint), procedure)
			if (err == nil) != tc.ok {
				t.Fatalf("startup verification = %v, want success=%v", err, tc.ok)
			}
		})
	}
	dial, d := scriptedLeaf(t)
	if err := netconnector.New(dial, d).VerifyStartup(t.Context(), evidence.Digest(cfg.Fingerprint), evidence.DigestString("changed")); failure.Primary(err) != failure.CodeDrifted {
		t.Fatalf("changed procedure: %v", err)
	}
	dial, d = scriptedLeaf(t, reply(nxos.RunningConfig, running))
	if err := netconnector.New(dial, d).VerifyStartup(t.Context(), evidence.DigestString("changed"), procedure); !errors.Is(err, change.ErrDrifted) {
		t.Fatalf("changed running state: %v", err)
	}
}

func TestAutoReusesVerifiedEmptyBundleTable(t *testing.T) {
	t.Parallel()
	const config = "hostname leaf\ninterface Ethernet1/1\n  switchport\n"
	const command = "show port-channel summary"
	for _, tc := range []struct {
		name, body string
		alter      func(*capture.Capture)
		reuse      bool
	}{
		{"no bundle", config, nil, true},
		{"conflicting configuration", config + "  channel-group 10\n", nil, false},
		{"wrong host", strings.Replace(config, "leaf", "other", 1), nil, false},
		{"unconfirmed runtime", config, func(c *capture.Capture) { c.Outputs[1].Identity = "" }, false},
		{"unconfirmed config", config, func(c *capture.Capture) { c.Outputs[0].Identity = "" }, false},
		{"stale config", config, func(c *capture.Capture) { c.Outputs[0].RecordedAt = c.Outputs[0].RecordedAt.Add(-24 * time.Hour) }, false},
		{"failed runtime", config, func(c *capture.Capture) { c.Outputs[1].Failure = failure.CodeRejected }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := nd.Device{ID: "leaf", Name: "leaf", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("192.0.2.10"), Labels: map[string]string{"view": "a"}}
			raw, err := snapshot.OpenDevice(t.TempDir(), d)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Add(-time.Minute)
			seen := capture.Capture{Host: d.Mgmt, DeviceKey: cache.DeviceKey(d, "a"), Outputs: []capture.Output{
				{Command: nxos.RunningConfig, Raw: tc.body, RecordedAt: now, Identity: cache.IdentityMatched, CollectionID: "cfg"},
				{Command: command, Raw: "\n", RecordedAt: now, Identity: cache.IdentityMatched, CollectionID: "run"},
			}}
			if tc.alter != nil {
				tc.alter(&seen)
			}
			if err := raw.Save(t.Context(), seen); err != nil {
				t.Fatal(err)
			}
			calls := 0
			q := &netconnector.Query{Dialer: func() (*connector.Dialer, error) { calls++; return nil, errors.New("no live session") }}
			o, err := inventory.ReadObservation(t.Context(), d, []evidence.Dimension{device.DimPortChannels}, raw, q, cache.Policy{Mode: cache.ModeAuto, DefaultTTL: time.Hour})
			ans, ok := o.Capture.Answer(command)
			if tc.reuse {
				if calls != 0 || err != nil || !ok || ans.Digest() != seen.Outputs[1].Digest() || !ans.RecordedAt.Equal(now) {
					t.Fatalf("expected verified empty table, dial=%d ok=%t err=%v", calls, ok, err)
				}
			} else if ok || err == nil {
				t.Fatalf("reused unconfirmed empty table, dial=%d err=%v", calls, err)
			}
		})
	}
}
