package netconnector

import (
	"context"
	"path/filepath"
	"time"

	"github.com/gatework/net-connector/connector"
	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/archive"

	"github.com/gatework/fabric/vendors/nxos"
)

// Query lends one lazily opened session to the configuration and runtime
// phases of a single device query. NetOps decides whether either phase dials.
type Query struct {
	Dialer    func() (*connector.Dialer, error)
	CacheDir  string
	ConfigTTL time.Duration
	session   *connector.Session
}

var _ ops.Dialer = (*Query)(nil)
var _ ops.Session = querySession{}
var _ ops.IdentityReporter = querySession{}

// CheckCredentials checks credentials only when the shared refresh policy asks.
func (q *Query) CheckCredentials(ctx context.Context, d device.Device) error {
	dialer, err := q.Dialer()
	if err != nil {
		return err
	}
	return dialer.CheckCredentials(ctx, d)
}

// Open lends the same connection across the two sequential Refresh calls.
func (q *Query) Open(ctx context.Context, d device.Device, run func(context.Context, ops.Session) error) (error, error) {
	if q.session == nil {
		dialer, err := q.Dialer()
		if err != nil {
			return err, nil
		}
		s, err := dialer.Dial(ctx, d)
		if err != nil {
			return err, nil
		}
		q.session = s
	} else if member := q.session.Device(); member.Mgmt != d.Mgmt || member.ID != d.ID || member.Platform != d.Platform || member.Labels["view"] != d.Labels["view"] {
		return failure.New(failure.CodeInvalid, "fabric: session belongs to another inventory device or view"), nil
	}
	return run(ctx, querySession{q.session, q.CacheDir, q.ConfigTTL}), nil
}

// CanContinue reports whether the synchronized session can collect another
// command group after the previous read's per-command rejections.
func (q *Query) CanContinue(ctx context.Context, err error) bool {
	return canContinue(ctx, q.session, err)
}

func canContinue(ctx context.Context, s *connector.Session, err error) bool {
	if s == nil || ctx.Err() != nil || !s.Healthy() {
		return false
	}
	for _, code := range failure.Classify(err) {
		if code != failure.CodeRejected {
			return false
		}
	}
	return true
}

// CollectRaw reads supplementary commands on the same live session.
// Rejected commands keep their individual receipts in the capture.
func (q *Query) CollectRaw(ctx context.Context, commands []string) (capture.Capture, error) {
	if q.session == nil {
		return capture.Capture{}, failure.New(failure.CodeClosed, "fabric: collection session unavailable")
	}
	return supplemental(ctx, q.session, commands)
}

// Close releases the session if this query needed a device read.
func (q *Query) Close(ctx context.Context) error {
	if q.session == nil {
		return nil
	}
	s := q.session
	q.session = nil
	return s.CloseContext(ctx)
}

type querySession struct {
	// Expose only Collect and Identity. Promoting the connector's optional methods
	// would let budgeted probes bypass verification and archival.
	session   *connector.Session
	cacheDir  string
	configTTL time.Duration
}

func (s querySession) Identity() cache.IdentityStatus { return s.session.Identity() }

// Collect uses the driver's verified configuration read and publishes it
// under the same archive identity as Configurations.Collect.
func (s querySession) Collect(ctx context.Context, commands []string, b *budget.Budget) (capture.Capture, error) {
	ctx = budget.WithContext(ctx, b)
	if len(commands) != 1 || commands[0] != nxos.RunningConfig {
		return s.session.Collect(ctx, commands, budget.FromContext(ctx))
	}
	a, err := archive.Open(filepath.Join(s.cacheDir, "configurations"))
	if err != nil {
		return capture.Capture{}, err
	}
	var out capture.Capture
	d := s.session.Device()
	_, err = a.ObserveSession(ctx, d, d.Labels["view"], cache.ModeLive, s.configTTL, func(ctx context.Context) (archive.ReadResult, error) {
		text, c, err := s.session.ConfigCapture(ctx)
		out = c
		return archive.ReadResult{Text: text, ObservedAt: c.RecordedAt()}, err
	})
	return out, err
}
