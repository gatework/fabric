package netconnector

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/change"
	ndevice "github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
)

// Client opens net-connector sessions to one switch. Each method opens and
// closes its own session; paging, width, checkpoint and save dialogues
// belong to the net-connector NX-OS driver.
type Client struct {
	d   *connector.Dialer
	dev ndevice.Device
}

// New returns a client for the switch dev, which must have the NX-OS
// platform.
func New(d *connector.Dialer, dev ndevice.Device) *Client { return &Client{d: d, dev: dev} }

// Run executes read-only commands in one session and returns their text by
// command. A command the switch rejects is an error.
func (c *Client) Run(ctx context.Context, commands []string) (map[string]string, error) {
	var out map[string]string
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		var err error
		out, err = collect(ctx, s, commands)
		return err
	})
	return out, err
}

// Collect reads every dimension the configuration does not prove absent,
// the configuration first, and returns the raw outputs keyed by command.
// Outputs read before a failure are kept.
func (c *Client) Collect(ctx context.Context) (map[string]string, error) {
	out, err := c.CollectCapture(ctx)
	return nxos.Outputs(ctx, out), err
}

// CollectCapture preserves the connector receipts, including the response that
// ended the collection. Configuration and its dependent probes share a session.
func (c *Client) CollectCapture(ctx context.Context) (capture.Capture, error) {
	return c.CollectDimensions(ctx, nil, true)
}

// CollectDimensions reads the verified configuration before resolving its
// dependent probes, without starting another session for optional observations.
func (c *Client) CollectDimensions(ctx context.Context, dims []evidence.Dimension, includeVRF bool) (capture.Capture, error) {
	out, opErr, closeErr := c.CollectAttempt(ctx, dims, includeVRF)
	return out, errors.Join(opErr, closeErr)
}

// CollectAttempt separates command and session-close errors, in the same
// order as connector.Dialer.Open. Both may occur on an interrupted probe.
func (c *Client) CollectAttempt(ctx context.Context, dims []evidence.Dimension, includeVRF bool) (capture.Capture, error, error) {
	var out capture.Capture
	for _, d := range dims {
		if _, err := (nxos.Profile{}).Command(d); err != nil {
			return out, err, nil
		}
	}
	opErr, closeErr := c.d.Open(ctx, c.dev, func(ctx context.Context, s *connector.Session) error {
		reader := &configReader{session: s}
		config, err := ops.RunProbes(ctx, reader, c.dev, []ops.ProbeStage{{Commands: []string{nxos.RunningConfig}}})
		out = config
		if err != nil {
			return err
		}
		// A command rejection leaves the session synchronized. Collect later
		// tables and supplementary receipts until the transport itself fails.
		runtime, err := collectRuntime(ctx, s, c.dev, reader.text, dims)
		out.Outputs = append(out.Outputs, runtime.Outputs...)
		if includeVRF && canContinue(ctx, s, err) {
			raw, rawErr := supplemental(ctx, s, nxos.RawCaptures())
			out.Outputs = append(out.Outputs, raw.Outputs...)
			err = errors.Join(err, rawErr)
		}
		return err
	})
	return out, opErr, closeErr
}

// supplemental witnesses optional VRF probes without making a rejection
// invalidate the required tables. A transport or budget failure still stops.
func supplemental(ctx context.Context, s *connector.Session, commands []string) (capture.Capture, error) {
	c, err := ops.RunProbes(ctx, s, s.Device(), []ops.ProbeStage{{Commands: commands}})
	if err != nil && canContinue(ctx, s, err) {
		err = nil
	}
	return c, err
}

// configReader keeps the verified driver path inside the shared probe runner.
type configReader struct {
	session *connector.Session
	text    string
}

func (r *configReader) Identity() cache.IdentityStatus { return r.session.Identity() }
func (r *configReader) Collect(ctx context.Context, commands []string, b *budget.Budget) (capture.Capture, error) {
	if len(commands) != 1 || commands[0] != nxos.RunningConfig {
		return capture.Capture{}, apply.ErrProtocol
	}
	text, out, err := r.session.ConfigCapture(budget.WithContext(ctx, b))
	r.text = text
	return out, err
}

// CheckpointFor preflights every write and checks the reviewed baseline on
// the same connection immediately before creating the checkpoint.
func (c *Client) CheckpointFor(ctx context.Context, name string, baseline evidence.Digest, commands []change.Command, procedure evidence.Digest) (*device.Config, error) {
	var cfg *device.Config
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		if procedure != "" {
			if err := s.CheckSave(ctx, procedure); err != nil {
				return err
			}
		}
		if err := s.Preflight(ctx, commands, name, procedure != ""); err != nil {
			return err
		}
		var err error
		if cfg, err = readExpected(ctx, s, baseline); err != nil {
			return err
		}
		return s.Checkpoint(ctx, name)
	})
	return cfg, err
}

// Save copies only the previously verified running configuration to startup.
func (c *Client) Save(ctx context.Context, verified, procedure evidence.Digest) (ops.SaveReceipt, error) {
	var receipt ops.SaveReceipt
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		if _, err := readExpected(ctx, s, verified); err != nil {
			return err
		}
		var saveErr error
		receipt, saveErr = ops.ConfirmSave(ctx, s, procedure)
		return saveErr
	})
	return receipt, err
}

// VerifyStartup checks the reviewed driver and both configurations in one
// read-only session. An unsupported or incomplete response is not evidence.
func (c *Client) VerifyStartup(ctx context.Context, observed, procedure evidence.Digest) error {
	if c.dev.Platform != nxos.Platform {
		return failure.New(failure.CodeUnsupported, "netconnector: startup configuration")
	}
	return c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		if err := s.CheckSave(ctx, procedure); err != nil {
			return err
		}
		running, err := readExpected(ctx, s, observed)
		if err != nil {
			return err
		}
		out, err := collect(ctx, s, []string{nxos.StartupConfig})
		if err != nil {
			return err
		}
		var startup device.Switch
		nxos.Observe(ctx, &startup, device.DimConfig, out[nxos.StartupConfig])
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("netconnector: read startup configuration: %w", err)
		}
		if !startup.Configured() || startup.Config.Hostname != running.Hostname || startup.Config.Fingerprint != running.Fingerprint {
			return failure.New(failure.CodeUnconfirmed, "netconnector: startup configuration")
		}
		return nil
	})
}

func readExpected(ctx context.Context, s *connector.Session, expected evidence.Digest) (*device.Config, error) {
	cfg, err := readConfig(ctx, s)
	if err != nil {
		return nil, err
	}
	if !expected.Valid() || cfg == nil || cfg.Fingerprint != string(expected) {
		return nil, change.ErrDrifted
	}
	return cfg, nil
}

// Read returns a driver-verified running configuration in a read-only session.
func (c *Client) Read(ctx context.Context) (*device.Config, error) {
	var cfg *device.Config
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		var err error
		cfg, err = readConfig(ctx, s)
		return err
	})
	return cfg, err
}

// Apply lends one session to netops apply.Attempt. It returns the operation
// error and the close error separately, for apply.Attempt.Finalize.
func (c *Client) Apply(ctx context.Context, run func(context.Context, apply.Session[*device.Config]) error) (opErr, closeErr error) {
	return c.d.Open(ctx, c.dev, func(ctx context.Context, s *connector.Session) error {
		return run(ctx, session{s})
	})
}

// with opens one session, runs fn and joins the operation and close errors.
func (c *Client) with(ctx context.Context, fn func(context.Context, *connector.Session) error) error {
	opErr, closeErr := c.d.Open(ctx, c.dev, fn)
	return errors.Join(opErr, closeErr)
}

// session adapts a connector session to apply.Session.
type session struct{ s *connector.Session }

var _ apply.Session[*device.Config] = session{}
var _ apply.WritePreparer = session{}

func (a session) Read(ctx context.Context) (*device.Config, error) { return readConfig(ctx, a.s) }

func (a session) Rollback(ctx context.Context, name string) error { return a.s.Rollback(ctx, name) }

func (a session) Write(ctx context.Context, cmd change.Command) error { return a.s.Write(ctx, cmd) }

func collect(ctx context.Context, s *connector.Session, commands []string) (map[string]string, error) {
	c, err := readCommands(ctx, s, commands)
	return nxos.Outputs(ctx, c), err
}

func readCommands(ctx context.Context, s ops.Session, commands []string) (capture.Capture, error) {
	c, err := s.Collect(ctx, commands, budget.FromContext(ctx))
	for _, o := range c.Failures() {
		err = errors.Join(err, failure.New(o.Failure, "netconnector: "+o.Command))
	}
	return c, err
}

func readConfig(ctx context.Context, s *connector.Session) (*device.Config, error) {
	text, _, err := s.ConfigCapture(ctx)
	if err != nil {
		return nil, err
	}
	var observed device.Switch
	nxos.Observe(ctx, &observed, device.DimConfig, text)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("netconnector: read configuration: %w", err)
	}
	if !observed.Configured() || observed.Config.Hostname == "" {
		return nil, failure.New(failure.CodeIncomplete, "netconnector: running configuration")
	}
	return observed.Config, nil
}
