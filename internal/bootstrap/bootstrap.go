package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	"github.com/gatework/net-connector/connector"
	"github.com/gatework/net-connector/terminal"
	"github.com/gatework/net-connector/transport/ssh"
	"github.com/gatework/net-connector/vendors"
	"github.com/gatework/netops/assess"
	"github.com/gatework/netops/authz"
	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/credential"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/lease"
	"github.com/gatework/netops/secret"
	filelease "github.com/gatework/netops/store/lease"
	"github.com/gatework/netops/store/recording"
	"github.com/gatework/netops/store/snapshot"

	"github.com/gatework/fabric"
	"github.com/gatework/fabric/adapter/netconnector"
	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/internal/baseline"
	"github.com/gatework/fabric/internal/deploy"
	inventory "github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
	"github.com/gatework/fabric/vendors/nxos"
)

// ErrCredentials reports missing device credentials.
var ErrCredentials = errors.New("bootstrap: device credentials missing; set NC_DEVICE_USERNAME and NC_DEVICE_PASSWORD")

// maxFile bounds every document read from disk.
const maxFile = 16 << 20

func readFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	if info.Size() > maxFile {
		return nil, fmt.Errorf("bootstrap: %s exceeds %d bytes", path, maxFile)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	return body, nil
}

// ReadIntent reads and validates an intent file; an empty path means none.
func ReadIntent(path string) (*fabric.Intent, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // no intent is a valid, explicit choice.
	}
	body, err := readFile(path)
	if err != nil {
		return nil, err
	}
	return fabric.DecodeIntent(body)
}

// ReadBaseline reads a baseline profile; an empty path means none.
func ReadBaseline(path string) (*baseline.Profile, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // no baseline is a valid, explicit choice.
	}
	body, err := readFile(path)
	if err != nil {
		return nil, err
	}
	return baseline.Decode(body)
}

// ReadPolicy reads a rule policy; an empty path means the defaults.
func ReadPolicy(path string) (assess.Policy, error) {
	if path == "" {
		return assess.Policy{}, nil
	}
	body, err := readFile(path)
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

// Dialer returns the deployment dialer.
func (s SSH) Dialer(c Credentials, b *review.Bundle) (deploy.Dialer, error) {
	d, err := s.connector(c, connector.IdentityEnforce)
	if err != nil {
		return nil, err
	}
	// Standalone plans may use a management address as ID. Bind each
	// new session to the hostname that was reviewed alongside that address.
	devices := map[netip.Addr]ndevice.Device{}
	for _, it := range b.Items {
		target := it.Plan.Target()
		target.Name = cmp.Or(it.Hostname, it.Member.Name)
		devices[target.Mgmt] = target
		if p := it.Peer; p != nil {
			peer := p.Device.Clone()
			peer.Name = p.Hostname
			devices[peer.Mgmt] = peer
		}
	}
	return func(addr netip.Addr) deploy.Switch { return netconnector.New(d, devices[addr]) }, nil
}

// Collector returns the collection dialer.
func (s SSH) Collector(c Credentials) (inventory.Collector, error) {
	d, err := s.connector(c, connector.IdentityOff)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, target ndevice.Device) (capture.Capture, error) {
		return netconnector.New(d, target).CollectCapture(ctx)
	}, nil
}

// EnvironmentReader binds a query's scoped snapshot store and TTLs. Each
// device opens at most one session, only if NetOps schedules an online read.
func EnvironmentReader(ctx context.Context, layout nbootstrap.Env, profile nbootstrap.Environment, inv *ndevice.Inventory, mode cache.Mode, dims []evidence.Dimension, extra ...string) func(context.Context, ndevice.Device) (inventory.Observation, error) {
	raw := snapshot.NewFleet(profile.CacheDir, inv)
	open := sync.OnceValues(func() (*connector.Dialer, error) {
		return ncboot.FromEnvironment(ctx, layout, profile, ncboot.WithIdentity(connector.IdentityEnforce), recordingOption(layout, profile))
	})
	policy := cache.Policy{Mode: mode, DefaultTTL: profile.RuntimeTTL,
		TTL: map[evidence.Dimension]time.Duration{device.DimConfig: profile.ConfigTTL}}
	return func(ctx context.Context, d ndevice.Device) (inventory.Observation, error) {
		q := &netconnector.Query{Dialer: open, CacheDir: profile.CacheDir, ConfigTTL: profile.ConfigTTL}
		obs, err := inventory.ReadObservation(ctx, d, dims, raw, q, policy)
		if len(extra) != 0 && mode == cache.ModeLive && q.CanContinue(ctx, err) {
			raw, readErr := q.CollectRaw(ctx, extra)
			obs.Capture.Outputs = append(obs.Capture.Outputs, raw.Outputs...)
			err = errors.Join(err, readErr)
		}
		closeErr := q.Close(ctx)
		if closeErr != nil {
			for _, r := range []*cache.Receipt{obs.Freshness.Receipt, obs.Freshness.Attempt} {
				if r != nil {
					r.CloseFailure = failure.Primary(closeErr)
					r.Failure = cmp.Or(r.Failure, r.CloseFailure)
				}
			}
		}
		return obs, errors.Join(err, closeErr)
	}
}

// connector assembles the net-connector dialer: SSH with the host key
// policy, the built-in NX-OS driver and the environment credentials.
func (s SSH) connector(c Credentials, identity connector.IdentityPolicy) (*connector.Dialer, error) {
	sd, err := ssh.New(ssh.Options{KnownHosts: s.KnownHosts, HostKeys: ssh.Policy(s.HostKeyPolicy), Timeout: s.LoginTimeout})
	if err != nil {
		return nil, fmt.Errorf("bootstrap: ssh: %w", err)
	}
	d, err := connector.NewDialer(connector.Options{
		Registry: vendors.Builtin(),
		Identity: identity,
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
func ReadAuthz(path string) (*authz.CompiledPolicy, error) {
	if path == "" {
		return nil, nil //nolint:nilnil // no policy is a valid, explicit choice.
	}
	body, err := readFile(path)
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

// ReviewedDevices binds both delivery and peer-read identities against the
// inventory recorded in the plan's fixed snapshot and the current environment.
func ReviewedDevices(ctx context.Context, profile nbootstrap.Environment, inv *ndevice.Inventory, b *review.Bundle) ([]ndevice.Device, error) {
	recorded := map[netip.Addr]ndevice.Device{}
	if b.Snapshot != "" {
		set, err := snapshot.OpenSet(ctx, profile.CacheDir, string(b.Snapshot))
		if err != nil {
			return nil, err
		}
		if set.Manifest.Environment != profile.Name {
			return nil, errors.New("fabric: plan snapshot belongs to another environment")
		}
		for _, m := range set.Manifest.Members {
			recorded[m.Device.Mgmt] = m.Device
		}
	}
	var planned []ndevice.Device
	for _, item := range b.Items {
		planned = append(planned, item.Plan.Target())
		if item.Peer != nil {
			planned = append(planned, item.Peer.Device)
		}
	}
	checked := make(map[netip.Addr]bool, len(planned))
	var devices []ndevice.Device
	for _, target := range planned {
		d, ok := inv.ByAddr(target.Mgmt)
		if !ok || d.Platform != nxos.Platform {
			return nil, errors.New("fabric: target outside environment")
		}
		if b.Snapshot != "" {
			if old, ok := recorded[d.Mgmt]; !ok || old.ID != d.ID || old.Platform != d.Platform || old.Labels["view"] != d.Labels["view"] {
				return nil, errors.New("fabric: snapshot target inventory identity changed")
			}
		} else if !nativeFabricIdentity(target, d) {
			return nil, errors.New("fabric: native target inventory identity changed")
		}
		if !checked[d.Mgmt] {
			devices = append(devices, d)
			checked[d.Mgmt] = true
		}
	}
	return devices, nil
}

// Older Fabric envelopes use the management address as ID and bind the switch
// name independently. A target with an inventory ID must retain it.
func nativeFabricIdentity(target, current ndevice.Device) bool {
	if target.Labels["view"] != current.Labels["view"] || target.Platform != current.Platform {
		return false
	}
	if target.ID != target.Mgmt.String() {
		return target.ID == current.ID
	}
	if target.Name != "" && current.Name != "" {
		return target.Name == current.Name
	}
	return target.ID == current.ID || target.Name != "" && target.Name == current.ID
}

// EnvironmentChangeDialer dials only inventory members validated for this plan.
func EnvironmentChangeDialer(ctx context.Context, layout nbootstrap.Env, profile nbootstrap.Environment, ds []ndevice.Device) (deploy.Dialer, error) {
	devices := make(map[netip.Addr]ndevice.Device, len(ds))
	for _, d := range ds {
		devices[d.Mgmt] = d
	}
	dial, err := ncboot.FromEnvironment(ctx, layout, profile, ncboot.WithIdentity(connector.IdentityEnforce), recordingOption(layout, profile))
	if err != nil {
		return nil, err
	}
	return func(addr netip.Addr) deploy.Switch { return netconnector.New(dial, devices[addr]) }, nil
}

func recordingOption(env nbootstrap.Env, profile nbootstrap.Environment) ncboot.EnvironmentOption {
	target := recording.Target{Root: env.DataRoot(), Home: env.Home, Module: "fabric", Environment: profile.Name}
	return ncboot.WithRecorderProvider(target.Recorder)
}
