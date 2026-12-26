package netconnector

import (
	"context"
	"errors"
	"fmt"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/change"
	ndevice "github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"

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
	var out capture.Capture
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		text, config, err := s.ConfigCapture(ctx)
		out = config
		if err != nil {
			return err
		}
		// A command rejection leaves the session synchronized. Collect later
		// tables and supplementary receipts until the transport itself fails.
		runtime, err := collectRuntime(ctx, s, text)
		out.Outputs = append(out.Outputs, runtime.Outputs...)
		if canContinue(ctx, s, err) {
			raw, rawErr := s.Collect(ctx, nxos.RawCaptures())
			out.Outputs = append(out.Outputs, raw.Outputs...)
			err = errors.Join(err, rawErr)
		}
		return err
	})
	return out, err
}

// CheckpointFor preflights every write and checks the reviewed baseline on
// the same connection immediately before creating the checkpoint.
func (c *Client) CheckpointFor(ctx context.Context, name string, baseline evidence.Digest, commands []change.Command, save bool) (*device.Config, error) {
	var cfg *device.Config
	err := c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		if err := s.Preflight(ctx, commands, name, save); err != nil {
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
func (c *Client) Save(ctx context.Context, verified evidence.Digest) error {
	return c.with(ctx, func(ctx context.Context, s *connector.Session) error {
		if _, err := readExpected(ctx, s, verified); err != nil {
			return err
		}
		return s.Save(ctx)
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
	c, err := s.Collect(ctx, commands)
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
