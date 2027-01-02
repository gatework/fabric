package cli

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/app"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// Local jobs are private to the installation. MCP identities use the
// gateway's independently scoped ticket store and cannot invoke this route.
type retryTicket struct {
	ID            string    `json:"job_id"`
	Owner         int       `json:"owner_uid"`
	Environment   string    `json:"environment"`
	Source        string    `json:"source_collection_id"`
	State         string    `json:"state"`
	Digest        string    `json:"digest"`
	Expires       time.Time `json:"expires_at"`
	Targets       int       `json:"targets"`
	Completed     int       `json:"completed_targets"`
	Failed        int       `json:"failed_targets"`
	Unconfirmed   int       `json:"unconfirmed_targets"`
	Parallel      int       `json:"parallel"`
	Dimensions    []string  `json:"dimensions"`
	AutoDiscovery bool      `json:"auto_discovery,omitzero"`
	Optional      bool      `json:"optional_vrf"`
	Collection    string    `json:"collection_id,omitempty"`
}

func addRetryCommands(parent *cobra.Command, e env) {
	for _, action := range []string{"preview", "submit", "status", "cancel"} {
		var environmentName, source, id, digest string
		c := &cobra.Command{Use: "retry-" + action, Args: cobra.NoArgs, Short: map[string]string{
			"preview": "预览原批次中仅因超时或会话中断而可补采的设备",
			"submit":  "按预览摘要执行一次只读补采，保留独立批次",
			"status":  "读取本机补采任务回执", "cancel": "停止本机补采，保留已取得的回执",
		}[action], RunE: func(cmd *cobra.Command, _ []string) error {
			return runRetry(cmd, e, action, environmentName, source, id, digest)
		}}
		c.Flags().StringVar(&environmentName, "environment", "", "选择原采集所属的环境")
		switch action {
		case "preview":
			c.Flags().StringVar(&source, "collection-id", "", "原始采集批次")
			_ = c.MarkFlagRequired("collection-id")
		case "submit":
			c.Flags().StringVar(&id, "preview-id", "", "预览返回的任务 ID")
			c.Flags().StringVar(&digest, "digest", "", "预览摘要")
			_ = c.MarkFlagRequired("preview-id")
			_ = c.MarkFlagRequired("digest")
		default:
			c.Flags().StringVar(&id, "job-id", "", "补采任务 ID")
			_ = c.MarkFlagRequired("job-id")
		}
		parent.AddCommand(c)
	}
}

func runRetry(cmd *cobra.Command, e env, action, environmentName, source, id, digest string) error {
	if e.linked || cmd.Flags().Changed("env-file") {
		return ncli.ErrUsage
	}
	layout := nboot.Env{App: "fabric", Home: e.home, Environ: e.environ}
	profile, err := layout.ReadEnvironment(cmd.Context(), environmentName, "")
	if err != nil {
		return err
	}
	if profile == nil {
		return ncli.ErrUsage
	}
	db, err := environment.Path(layout.DatabaseTarget(profile.Name), profile.Name)
	if err != nil {
		return err
	}
	job := localRetry{db: db, profile: profile, dir: filepath.Join(filepath.Dir(db), "fabric-retries")}
	for _, name := range []string{"settings", "no-settings"} {
		if flag := cmd.Flags().Lookup(name); flag != nil && flag.Changed {
			job.settings = append(job.settings, "--"+name+"="+flag.Value.String())
		}
	}
	t, err := job.control(cmd.Context(), e, action, source, id, digest)
	if err != nil {
		return err
	}
	if jsonRequested(cmd) {
		if err := writeJSON(cmd, t); err != nil {
			return err
		}
	} else {
		if err := printRetry(cmd, t); err != nil {
			return err
		}
	}
	if t.State == "partial" || t.State == "unconfirmed" || t.State == "cancelled" || t.State == "expired" {
		return exit(ExitIncomplete, "")
	}
	return nil
}

type localRetry struct {
	settings []string
	db, dir  string
	profile  *nboot.Environment
}

func (j localRetry) resolve(ctx context.Context, t *retryTicket) ([]device.Device, error) {
	devices, dims, err := app.RetryCollectionTargets(ctx, j.db, j.profile.Name, t.Source)
	if err != nil {
		return nil, err
	}
	workers, auto, err := app.RetrySettings(ctx, j.db, j.profile.Name, t.Source)
	if err != nil {
		return nil, err
	}
	inv, err := inventory.ReadFile(ctx, j.profile.Inventory)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		current, ok := inv.ByAddr(d.Mgmt)
		if !ok || !sameRetryDevice(current, d) {
			return nil, app.ErrRetryUnavailable
		}
	}
	if err := authorizeCollection(ctx, devices); err != nil {
		return nil, err
	}
	if err := collection.ValidateTargets(ctx, devices); err != nil {
		return nil, err
	}
	t.Targets, t.Parallel, t.Optional = len(devices), workers, dims == nil
	t.AutoDiscovery = auto
	t.Dimensions = dims
	if t.Optional {
		t.Dimensions = dimensionNames()
	}
	t.Digest = ""
	body, err := json.Marshal([]any{t, devices})
	if err != nil {
		return nil, err
	}
	t.Digest = string(evidence.DigestOf(body))
	return devices, nil
}

func sameRetryDevice(a, b device.Device) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && slices.Equal(x, y)
}

func saveRetry(ctx context.Context, path string, t retryTicket) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	_, err = disk.WriteFile(ctx, path, data)
	return err
}

func (j localRetry) control(ctx context.Context, e env, action, source, id, digest string) (retryTicket, error) {
	var t retryTicket
	if action == "preview" {
		var nonce [16]byte
		rand.Read(nonce[:])
		t = retryTicket{Owner: os.Geteuid(), ID: hex.EncodeToString(nonce[:]), Environment: j.profile.Name, Source: source, State: "preview", Expires: time.Now().UTC().Add(10 * time.Minute)}
		if _, err := j.resolve(ctx, &t); err != nil {
			return t, err
		}
		if err := disk.PrepareDir(j.dir); err != nil {
			return t, err
		}
		return t, saveRetry(ctx, filepath.Join(j.dir, t.ID+".json"), t)
	}
	if b, err := hex.DecodeString(id); err != nil || len(b) != 16 {
		return t, ncli.ErrUsage
	}
	path := filepath.Join(j.dir, id+".json")
	if action == "submit" {
		lock, err := disk.Lock(ctx, path+".lock", time.Second)
		if err != nil {
			return t, err
		}
		defer lock.Close()
	}
	body, _, err := disk.ReadFile(ctx, path, 64<<10)
	if err != nil {
		return t, err
	}
	if json.Unmarshal(body, &t) != nil || t.ID != id || t.Owner != os.Geteuid() || t.Environment != j.profile.Name {
		return t, ncli.ErrUsage
	}
	switch action {
	case "status", "cancel":
		return inspectRetry(ctx, path, t, action == "cancel")
	case "submit":
		if t.State != "preview" || digest != t.Digest {
			return t, ncli.WithIssue(fmt.Errorf("%w: 请核对任务状态和预览摘要", ncli.ErrUsage), "digest", "invalid_value")
		}
		if cancelledRetry(path) {
			return t, term.WithIssue(&exitError{code: ExitIncomplete, msg: "补采任务已取消，未执行采集", cause: app.ErrRetryUnavailable}, term.Issue{Code: "retry_cancelled"})
		}
		if !time.Now().Before(t.Expires) {
			return t, term.WithIssue(fmt.Errorf("补采预览已过期，请重新预览: %w", ncli.ErrUsage), term.Issue{Code: "retry_expired"})
		}
	default:
		return t, ncli.ErrUsage
	}
	devices, err := j.resolve(ctx, &t)
	if err != nil {
		return t, err
	}
	if t.Digest != digest || cancelledRetry(path) || !time.Now().Before(t.Expires) {
		return t, app.ErrRetryUnavailable
	}
	t.State = "running"
	t.Unconfirmed = t.Targets
	if err := saveRetry(ctx, path, t); err != nil {
		return t, err
	}
	if err := app.ClaimCollectionRetry(ctx, j.db, t.Environment, t.Source, t.ID); err != nil {
		return t, err
	}
	return j.dispatch(ctx, e, path, t, devices)
}

// The submitting process holds the lock until the final receipt is durable.
// A crash after dispatch is ambiguous. A status read never resubmits it.
func inspectRetry(ctx context.Context, path string, t retryTicket, stop bool) (retryTicket, error) {
	if t.State != "running" && t.State != "preview" {
		return t, nil
	}
	if stop {
		if _, err := disk.WriteFile(ctx, path+".cancel", []byte(t.ID)); err != nil {
			return t, err
		}
	}
	if t.State == "preview" {
		switch {
		case cancelledRetry(path):
			t.State = "cancelled"
		case !time.Now().Before(t.Expires):
			t.State = "expired"
		}
		return t, nil
	}
	lock, err := disk.Lock(ctx, path+".lock", 75*time.Millisecond)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		if cancelledRetry(path) {
			t.State = "cancelling"
		}
		return t, nil
	}
	if err != nil {
		return t, err
	}
	defer lock.Close()
	body, _, err := disk.ReadFile(ctx, path, 64<<10)
	if err != nil {
		return t, err
	}
	var latest retryTicket
	if json.Unmarshal(body, &latest) != nil || latest.ID != t.ID || latest.Owner != t.Owner || latest.Environment != t.Environment {
		return t, ncli.ErrUsage
	}
	if latest.State == "running" {
		latest.State = "unconfirmed"
	}
	return latest, nil
}

func cancelledRetry(path string) bool {
	_, err := os.Lstat(path + ".cancel")
	return !errors.Is(err, os.ErrNotExist)
}

func (j localRetry) dispatch(ctx context.Context, e env, path string, t retryTicket, devices []device.Device) (retryTicket, error) {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			if cancelledRetry(path) {
				cancel()
				return
			}
			select {
			case <-child.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	guarded := collection.WithTargetGuard(child, func(actual []device.Device) error {
		targets := slices.Clone(actual)
		slices.SortFunc(targets, device.Compare)
		if cancelledRetry(path) || !slices.EqualFunc(devices, targets, sameRetryDevice) {
			return app.ErrRetryUnavailable
		}
		return authorizeCollection(child, targets)
	})
	guarded, committed := evidence.TrackCollection(app.WithCollectionRetry(guarded, t.Source, t.ID), "fabric")
	args := []string{"collect", "--environment", t.Environment, "--max-age", "0s", "--parallel", fmt.Sprint(t.Parallel), "--quiet", "--json"}
	args = append(args, j.settings...)
	if t.AutoDiscovery && !t.Optional {
		args = append(args, "--kind", "runtime")
	} else if !t.Optional {
		for _, d := range t.Dimensions {
			args = append(args, "--dimension", d)
		}
	}
	for _, d := range devices {
		args = append(args, "--select", "ip="+d.Mgmt.String())
	}
	e.stdout, e.stderr = io.Discard, io.Discard
	rc := run(guarded, args, e)
	stopped := child.Err() != nil
	cancel()
	<-done
	t.Collection = committed()
	persist, finish := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer finish()
	var verifyErr error
	if t.Collection != "" {
		verifyErr = j.confirm(persist, &t, devices)
	}
	switch {
	case stopped:
		t.State = "cancelled"
	case t.Unconfirmed != 0 || verifyErr != nil:
		t.State = "unconfirmed"
	case rc != 0 || t.Failed != 0:
		t.State = "partial"
	default:
		t.State = "completed"
	}
	save, release := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer release()
	return t, errors.Join(verifyErr, saveRetry(save, path, t))
}

// Count only the pinned child, never the latest snapshot. Discard counters
// on generation changes so a concurrent publish cannot fabricate success.
func (j localRetry) confirm(ctx context.Context, t *retryTicket, devices []device.Device) error {
	ctx = environment.WithPrivateEnvironment(ctx, t.Environment)
	ref := environment.CollectionRef{Environment: t.Environment, Module: "fabric", ID: t.Collection}
	var completed, failed int
	err := environment.Read(ctx, j.db, func(db *sql.DB) error {
		for _, d := range devices {
			m, err := environment.PinnedMemberInView(ctx, db, ref, cache.DeviceKey(d, d.Labels["view"]))
			if errors.Is(err, environment.ErrReplayUnavailable) {
				continue
			}
			if err != nil {
				return err
			}
			if !sameRetryDevice(m.Device, d) {
				return app.ErrRetryUnavailable
			}
			dims := t.Dimensions
			if t.Optional || t.AutoDiscovery {
				dims = nil
			}
			if app.CollectionComplete(ctx, m, dims) {
				completed++
			} else {
				failed++
			}
		}
		return ctx.Err()
	})
	if err == nil {
		t.Completed, t.Failed, t.Unconfirmed = completed, failed, t.Targets-completed-failed
	}
	return err
}

func printRetry(cmd *cobra.Command, t retryTicket) error {
	states := map[string]string{"preview": "待确认", "running": "进行中", "completed": "已完成", "cancelled": "已取消", "cancelling": "正在取消", "expired": "已过期", "partial": "部分完成", "unconfirmed": "结果待核"}
	var b strings.Builder
	fmt.Fprintf(&b, "补采  %s  ·  设备 %d  并发 %d\n任务  %s\n原批次  %s\n", states[t.State], t.Targets, t.Parallel, t.ID, term.SingleLine(t.Source))
	if t.State == "preview" {
		fmt.Fprintf(&b, "范围  %s\n有效期至  %s\n摘要  %s\n", strings.Join(t.Dimensions, "、"), t.Expires.UTC().Format(time.RFC3339), t.Digest)
	} else if t.Completed+t.Failed+t.Unconfirmed > 0 {
		fmt.Fprintf(&b, "完成 %d  失败 %d  待核 %d\n", t.Completed, t.Failed, t.Unconfirmed)
	}
	if t.Collection != "" {
		fmt.Fprintf(&b, "补采批次  %s\n", term.SingleLine(t.Collection))
	}
	_, err := io.WriteString(cmd.OutOrStdout(), b.String())
	return err
}
