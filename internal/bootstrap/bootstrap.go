package bootstrap

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/net-connector/vendors/cisco"
	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/authz"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/credential"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/lease"
	"github.com/gatework/netops/v2/secret"
	"github.com/gatework/netops/v2/store/disk"
	filelease "github.com/gatework/netops/v2/store/lease"
	"github.com/gatework/netops/v2/store/recording"
	"github.com/gatework/netops/v2/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/deploy"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
)

// ServiceLimits bounds connections and output at the process boundary.
type ServiceLimits = ncboot.ServiceLimits

// LocalCollection binds limits after resolving the foreground collection width.
func LocalCollection(ctx context.Context, workers int) (context.Context, error) {
	return ncboot.LocalCollection(ctx, workers)
}

// ErrCredentials reports missing device credentials.
var ErrCredentials = errors.New("bootstrap: device credentials missing; set NC_DEVICE_USERNAME and NC_DEVICE_PASSWORD")

// maxFile bounds every document read from disk.
const maxFile = 16 << 20

func readFile(ctx context.Context, path string) ([]byte, error) {
	body, _, err := disk.ReadFile(ctx, path, maxFile)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return body, nil
}

// ReadIntent reads and validates an intent file; an empty path means none.
func ReadIntent(ctx context.Context, path string) (*fabric.Intent, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // no intent is a valid, explicit choice.
	}
	body, err := readFile(ctx, path)
	if err != nil {
		return nil, err
	}
	return fabric.DecodeIntent(body)
}

// ReadBaseline reads a baseline profile; an empty path means none.
func ReadBaseline(ctx context.Context, path string) (*baseline.Profile, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // no baseline is a valid, explicit choice.
	}
	body, err := readFile(ctx, path)
	if err != nil {
		return nil, err
	}
	return baseline.Decode(body)
}

// ReadPolicy reads a rule policy; an empty path means the defaults.
func ReadPolicy(ctx context.Context, path string) (assess.Policy, error) {
	if path == "" {
		return assess.Policy{}, nil
	}
	body, err := readFile(ctx, path)
	if err != nil {
		return assess.Policy{}, err
	}
	p, err := assess.DecodePolicy(body)
	if err != nil {
		return assess.Policy{}, fmt.Errorf("bootstrap: %w", err)
	}
	return p, nil
}

// SSH holds connection settings shared by every switch.
type SSH struct {
	Port           int
	KnownHosts     string
	HostKeyPolicy  string
	LoginTimeout   time.Duration
	CommandTimeout time.Duration
}

// Credentials are the device login, read from the environment.
type Credentials struct {
	Username      string
	Password      string
	Enable        string
	recorder      terminal.Recorder
	IdentityFile  string
	KeyPassphrase string
}

// CredentialsFromEnv reads NC_CISCO_NXOS_USERNAME/PASSWORD, falling back
// to NC_DEVICE_USERNAME/PASSWORD, and NC_ENABLE_PASSWORD.
func CredentialsFromEnv(env map[string]string) (Credentials, error) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := env[k]; ok && v != "" {
				return v
			}
		}
		return ""
	}
	c := Credentials{
		Username:      get("NC_CISCO_NXOS_USERNAME", "NC_DEVICE_USERNAME"),
		Password:      get("NC_CISCO_NXOS_PASSWORD", "NC_DEVICE_PASSWORD"),
		IdentityFile:  get("NC_CISCO_NXOS_IDENTITY_FILE", "NC_DEVICE_IDENTITY_FILE"),
		KeyPassphrase: get("NC_CISCO_NXOS_KEY_PASSPHRASE", "NC_DEVICE_KEY_PASSPHRASE"),
		Enable:        get("NC_CISCO_NXOS_ENABLE_PASSWORD", "NC_DEVICE_ENABLE_PASSWORD", "NC_ENABLE_PASSWORD"),
	}
	if c.Username == "" || (c.Password == "" && c.IdentityFile == "") {
		return c, ErrCredentials
	}
	root := (nbootstrap.Env{Home: env["HOME"], Environ: env}).DataRoot()
	open, err := (recording.Target{Root: root}).Recorder(env)
	c.recorder = terminal.RecordWith(open)
	if err != nil {
		return Credentials{}, err
	}
	return c, nil
}

// Switch is the netops identity of the NX-OS switch at addr.
func Switch(addr netip.Addr) ndevice.Device {
	return ndevice.Device{ID: addr.String(), Mgmt: addr, Platform: nxos.Platform}
}

// Collector returns the collection dialer.
func (s SSH) Collector(c Credentials, dims []evidence.Dimension, includeVRF bool) (inventory.Collector, error) {
	d, err := s.connector(c, true)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, target ndevice.Device) (inventory.Observation, error) {
		c, opErr, closeErr := netconnector.New(d, target).CollectAttempt(ctx, dims, includeVRF)
		o := inventory.Observation{Capture: c}
		if closeErr != nil {
			o.Freshness.Attempt = &cache.Receipt{Device: target, CloseFailure: failure.Primary(closeErr)}
		}
		return o, errors.Join(opErr, closeErr)
	}, nil
}

type credentialSettingsKey struct{}

// WithCredentialSettings forwards the resolved discovery policy for this
// invocation. No credential lookup happens until a session is required.
func WithCredentialSettings(ctx context.Context, path string, disabled bool) context.Context {
	return context.WithValue(ctx, credentialSettingsKey{}, ncboot.WithCredentialSettings(path, disabled))
}

func credentialSettings(ctx context.Context) ncboot.EnvironmentOption {
	opt, _ := ctx.Value(credentialSettingsKey{}).(ncboot.EnvironmentOption)
	return opt
}

// FastDimensions lists endpoint evidence with a shorter lifetime in both
// collection plans and queries.
func FastDimensions() []evidence.Dimension {
	return []evidence.Dimension{device.DimMACs, device.DimMACIPs}
}

// ObservationPolicy gives snapshots and stored observations the same windows.
// The caller retains control over whether a read is allowed to refresh.
func ObservationPolicy(profile *nbootstrap.Environment, mode cache.Mode) cache.Policy {
	ttl := map[evidence.Dimension]time.Duration{device.DimConfig: profile.ConfigTTL}
	fast := profile.FastAge()
	for _, dim := range FastDimensions() {
		ttl[dim] = fast
	}
	return cache.Policy{Mode: mode, DefaultTTL: profile.RuntimeTTL, TTL: ttl, Backoff: profile.RetryWindow()}
}

// EnvironmentReader binds a query's scoped snapshot store and TTLs. Each
// device opens at most one session, only if NetOps schedules an online read.
func EnvironmentReader(ctx context.Context, layout nbootstrap.Env, profile nbootstrap.Environment, inv *ndevice.Inventory, mode cache.Mode, dims []evidence.Dimension, extra ...string) func(context.Context, ndevice.Device) (inventory.Observation, error) {
	raw := snapshot.NewFleet(profile.CacheDir, inv)
	open := sync.OnceValues(func() (*connector.Dialer, error) {
		return ncboot.FromEnvironment(ctx, layout, profile, credentialSettings(ctx), recordingOption(layout, profile))
	})
	policy := ObservationPolicy(&profile, mode)
	return func(ctx context.Context, d ndevice.Device) (obs inventory.Observation, err error) {
		q := &netconnector.Query{Dialer: open, ConfigurationsDir: profile.Storage().Configurations, ConfigTTL: profile.ConfigTTL}
		defer closeQuery(ctx, q.Close, &obs, &err)
		obs, err = inventory.ReadObservation(ctx, d, dims, raw, q, policy)
		if len(extra) != 0 && mode == cache.ModeLive && q.CanContinue(ctx, err) {
			raw, readErr := q.CollectRaw(ctx, extra)
			obs.Capture.Outputs = append(obs.Capture.Outputs, raw.Outputs...)
			err = errors.Join(err, readErr)
		}
		return obs, err
	}
}

// Close the borrowed session even if a decoder panics. Recovery, if needed,
// belongs to the outer worker. Keep cleanup failures with the original read.
func closeQuery(ctx context.Context, closeSession func(context.Context) error, obs *inventory.Observation, err *error) {
	closeErr := closeSession(ctx)

	if closeErr != nil {
		for _, r := range []*cache.Receipt{obs.Freshness.Receipt, obs.Freshness.Attempt} {
			if r != nil {
				r.CloseFailure = failure.Primary(closeErr)
				r.Failure = cmp.Or(r.Failure, r.CloseFailure)
			}
		}
	}
	*err = errors.Join(*err, closeErr)
}

// connector assembles the net-connector dialer: SSH with the host key
// policy, the built-in NX-OS driver and the environment credentials.
func (s SSH) connector(c Credentials, quiet bool) (*connector.Dialer, error) {
	sd, err := ssh.New(ssh.Options{KnownHosts: s.KnownHosts, HostKeys: ssh.Policy(s.HostKeyPolicy), Timeout: s.LoginTimeout})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: ssh: %w", err)
	}
	d, err := connector.NewDialer(connector.Options{
		Registry:                vendors.Builtin(),
		SuppressIdentityWarning: quiet,
		Credentials: credential.Static{
			IdentityFile: c.IdentityFile, KeyPassphrase: secret.New(c.KeyPassphrase),
			Username: c.Username, Password: secret.New(c.Password), EnablePassword: secret.New(c.Enable),
		},
		Recorder:  c.recorder,
		Transport: sd,
		Port:      s.Port,
		Timeout:   s.CommandTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return d, nil
}

// ReadAuthz reads an authorization policy. An empty path means no policy:
// the operator running fabric is trusted, as before.
func ReadAuthz(ctx context.Context, path string) (*authz.CompiledPolicy, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // no policy is a valid, explicit choice.
	}
	body, err := readFile(ctx, path)
	if err != nil {
		return nil, err
	}
	p, err := authz.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return &p, nil
}

// Leases opens the device lease area shared by every gatework tool, so a
// fabric change and a change by another tool exclude each other.
func Leases(environ map[string]string, home string) (*lease.Manager, error) {
	dir := nbootstrap.Env{App: "fabric", Environ: environ, Home: home}.SharedDir(nbootstrap.LeaseArea)
	if dir == "" {
		return nil, fmt.Errorf("bootstrap: no home directory for the shared lease area")
	}
	st, err := filelease.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: leases: %w", err)
	}
	return lease.NewManager(st, nil), nil
}

// InventoryGeneration binds the normalized environment, transport settings
// and complete, ordered inventory. Credentials are never read or serialized.
func InventoryGeneration(profile nbootstrap.Environment, inv *ndevice.Inventory) (evidence.Digest, error) {
	body, err := json.Marshal(struct {
		Environment nbootstrap.Environment
		Devices     []ndevice.Device
	}{profile, inv.All()})
	if err != nil {
		return "", fmt.Errorf("fabric: inventory generation: %w", err)
	}
	return evidence.DigestOf(body), nil
}

// SnapshotTarget checks whether the pinned identity is still the inventory
// member selected for a change. Descriptive intent fields cannot supply it.
func SnapshotTarget(m snapshot.Member, d ndevice.Device) bool {
	old := m.Device
	return m.Digest.Valid() && (m.Status == "available" || m.Status == "partial") &&
		d.Platform == nxos.Platform && d.Name != "" && old.ID == d.ID && old.Mgmt == d.Mgmt &&
		old.Platform == d.Platform && old.Labels["view"] == d.Labels["view"] &&
		strings.EqualFold(old.Name, d.Name) && old.ExecutionOwner == d.ExecutionOwner
}

// ReviewedDevices checks the original snapshot against the current inventory.
// The CLI additionally checks the bound owner and generation before any dial.
func ReviewedDevices(ctx context.Context, profile nbootstrap.Environment, inv *ndevice.Inventory, b *review.Bundle) ([]ndevice.Device, error) {
	if b.Environment == "" || b.Environment != profile.Name || !b.Snapshot.Valid() {
		return nil, errors.New("fabric: missing or foreign snapshot binding")
	}
	set, err := snapshot.OpenSetAt(ctx, profile.Storage().Snapshots, string(b.Snapshot))
	if err != nil {
		return nil, err
	}
	if set.Manifest.Environment != profile.Name {
		return nil, errors.New("fabric: plan snapshot belongs to another environment")
	}
	recorded := make(map[netip.Addr]snapshot.Member, len(set.Manifest.Members))
	for _, m := range set.Manifest.Members {
		recorded[m.Device.Mgmt] = m
	}
	type target struct {
		addr     netip.Addr
		hostname string
	}
	var planned []target
	for _, item := range b.Items {
		planned = append(planned, target{item.Plan.Target().Mgmt, cmp.Or(item.Hostname, item.Member.Name)})
		if item.Peer != nil {
			planned = append(planned, target{item.Peer.Device.Mgmt, item.Peer.Hostname})
		} else if item.PeerMgmt != "" {
			addr, err := netip.ParseAddr(item.PeerMgmt)
			if err != nil {
				return nil, review.ErrTampered
			}
			// Another changed item may own the peer's reviewed alias.
			if _, ok := b.Item(item.Member.VPCPeer); !ok {
				planned = append(planned, target{addr, item.Member.VPCPeer})
			}
		}
	}
	checked := make(map[netip.Addr]bool, len(planned))
	var devices []ndevice.Device
	for _, target := range planned {
		d, ok := inv.ByAddr(target.addr)
		if !ok || !strings.EqualFold(d.Name, target.hostname) {
			return nil, errors.New("fabric: target outside environment or hostname changed")
		}
		if !SnapshotTarget(recorded[d.Mgmt], d) {
			return nil, errors.New("fabric: snapshot target inventory identity changed")
		}
		if !checked[d.Mgmt] {
			devices = append(devices, d)
			checked[d.Mgmt] = true
		}
	}
	return devices, nil
}

// EnvironmentChangeDialer dials only inventory members validated for this plan.
func EnvironmentChangeDialer(ctx context.Context, layout nbootstrap.Env, profile nbootstrap.Environment, ds []ndevice.Device) (deploy.Dialer, error) {
	devices := make(map[netip.Addr]ndevice.Device, len(ds))
	for _, d := range ds {
		devices[d.Mgmt] = d
	}
	dial, err := ncboot.FromEnvironment(ctx, layout, profile, credentialSettings(ctx), recordingOption(layout, profile))
	if err != nil {
		return nil, err
	}
	return func(addr netip.Addr) deploy.Switch { return netconnector.New(dial, devices[addr]) }, nil
}

func recordingOption(env nbootstrap.Env, profile nbootstrap.Environment) ncboot.EnvironmentOption {
	target := recording.Target{Root: env.DataRoot(), Home: env.Home, Module: "fabric", Environment: profile.Name}
	return ncboot.WithRecorderProvider(target.Recorder)
}

// SaveProcedure resolves the exact NX-OS dialogue for offline review.
// Execution only uses the approved digest from the immutable bundle.
func SaveProcedure(requested bool) (evidence.Digest, error) {
	if !requested {
		return "", nil
	}
	return connector.SaveDigest(cisco.NewNXOS())
}
