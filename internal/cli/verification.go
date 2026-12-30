package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/fabric/internal/deploy"
	"github.com/gatework/fabric/internal/review"
)

const serviceNotVerified = "not_verified"
const serviceReminder = "业务复测未核实，请按业务验收流程另行确认端到端连通性。"

type executionReview struct {
	deploy.Report
	History       []verificationEntry `json:"verification_history"`
	ServiceStatus string              `json:"service_status"`
}

type verificationEntry struct {
	verificationReceipt
	ID string `json:"verification_id"`
}

type verificationReceipt struct {
	Execution string          `json:"execution_id"`
	Plan      string          `json:"plan_id"`
	At        time.Time       `json:"verified_at"`
	Switches  []deviceVerdict `json:"switches"`
}

type deviceVerdict struct {
	Execution deploy.Outcome `json:"execution,omitempty"`
	Running   string         `json:"running,omitempty"`
	Health    string         `json:"health,omitempty"`
	Startup   string         `json:"startup,omitempty"`
	Switch    string         `json:"switch"`
	Status    string         `json:"status"`
}

// saveVerification appends a payload-free verdict. It never overwrites the
// original execution report or promotes a verification into a fresh capture.
func saveVerification(ctx context.Context, root, attempt, plan string, results []deploy.Verification, at time.Time) (string, error) {
	st, err := store.OpenExisting(root)
	if err != nil {
		return "", err
	}
	rows := make([]deviceVerdict, 0, len(results))
	for _, r := range results {
		rows = append(rows, deviceVerdict{Switch: r.Switch, Status: r.Status, Running: r.Running, Health: r.Health, Startup: r.Startup, Execution: r.Execution})
	}
	body, err := json.Marshal(verificationReceipt{attempt, plan, at, rows})
	if err != nil {
		return "", err
	}
	id := string(evidence.DigestOf(body))
	_, err = st.Write(ctx, filepath.Join(store.AttemptDir(root, "fabric", attempt, "fabric"), "verifications", id+".json"), body)
	return id, err
}

// Only display receipts bound to exactly this attempt and its reviewed devices.
// Preserve the on-disk bytes and ordering of the original append-only format.
func verificationHistory(ctx context.Context, root, attempt string, b *review.Bundle) ([]verificationEntry, error) {
	st, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(store.AttemptDir(root, "fabric", attempt, "fabric"), "verifications")
	files, err := st.List(dir)
	if err != nil {
		return nil, err
	}
	rows := make([]verificationEntry, 0, len(files))
	for _, file := range files {
		id, ok := strings.CutSuffix(file, ".json")
		if !ok {
			continue
		}
		if !evidence.Digest(id).Valid() {
			return nil, review.ErrTampered
		}
		body, err := st.Read(ctx, filepath.Join(dir, file), 4<<20)
		if err != nil {
			return nil, err
		}
		var receipt verificationReceipt
		if evidence.DigestOf(body) != evidence.Digest(id) || json.Unmarshal(body, &receipt) != nil ||
			receipt.Execution != attempt || receipt.Plan != b.ID || receipt.At.IsZero() || len(receipt.Switches) != len(b.Items) {
			return nil, review.ErrTampered
		}
		for i, row := range receipt.Switches {
			if !row.validChecks(b.Save) || row.Switch != b.Items[i].Member.Name || row.Status != "verified" && row.Status != "unconfirmed" {
				return nil, review.ErrTampered
			}
		}
		rows = append(rows, verificationEntry{verificationReceipt: receipt, ID: id})
	}
	slices.SortStableFunc(rows, func(a, b verificationEntry) int { return a.At.Compare(b.At) })
	return rows, nil
}

func renderVerifications(attempt string, history []verificationEntry, md bool) string {
	var out strings.Builder
	out.WriteString("\n")
	if md {
		out.WriteString("## ")
	}
	fmt.Fprintf(&out, "设备独立复验（执行 %s）\n\n", attempt)
	if len(history) == 0 {
		out.WriteString("暂无复验回执。\n")
	}
	for _, row := range history {
		fmt.Fprintf(&out, "- %s 回执 %s", row.At.Format(time.RFC3339), row.ID)
		for _, sw := range row.Switches {
			label := "未确认"
			if sw.Status == "verified" {
				label = "已核实"
			}
			fmt.Fprintf(&out, " · %s %s", sw.Switch, label)
			if sw.Running != "" {
				out.WriteString(verificationChecks(sw.Running, sw.Health, sw.Startup))
			} else {
				out.WriteString("（旧回执，分项未记录）")
			}
		}
		out.WriteString("\n")
	}
	fmt.Fprintln(&out, "\n"+serviceReminder)
	return out.String()
}

// Historical receipts did not include independent checks. Preserve them
// without treating the old aggregate status as proof of startup persistence.
func (v deviceVerdict) validChecks(save bool) bool {
	if v.Running == "" && v.Health == "" && v.Startup == "" {
		return v.Execution == ""
	}
	valid := func(s string) bool { return s == "verified" || s == "not_verified" }
	if !valid(v.Running) || !valid(v.Health) || save && !valid(v.Startup) || !save && v.Startup != "not_requested" {
		return false
	}
	verified := v.Running == "verified" && v.Health == "verified" && (!save || v.Startup == "verified")
	return verified == (v.Status == "verified")
}

func verificationChecks(running, health, startup string) string {
	label := func(s string) string {
		switch s {
		case "verified":
			return "已核实"
		case "not_requested":
			return "未要求"
		default:
			return "待核"
		}
	}
	return fmt.Sprintf("（运行配置 %s，网络健康 %s，启动配置 %s）", label(running), label(health), label(startup))
}
