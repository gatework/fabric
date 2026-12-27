package operator

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/fabric/internal/fleet"
	"github.com/gatework/fabric/internal/review"
)

// directResult adapts a typed use case to the operation envelope. Staging,
// permissions and result publication stay in the common invocation path.
func (c *invocation) directResult(id string) (map[string]any, error) {
	result, err := c.task.direct(c)
	if c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}
	if errors.Is(err, errArgument) || errors.Is(err, fleet.ErrUnknownCommand) {
		return invalid(id), nil
	}
	doc := map[string]any{"schema": id + ".v1", "status": "ok", "result": result,
		"evidence": []any{}, "issues": []any{}, "next_actions": []any{}}
	if err != nil {
		// Filesystem and parser errors can expose private paths and captures.
		doc["status"], doc["result"] = "failed", nil
		doc["issues"] = []any{map[string]string{"code": "operation_failed"}}
	}
	return doc, nil
}

func parseCapture(c *invocation) (any, error) {
	show, ok := c.input["show"].(string)
	if _, present := c.input["show"]; present && !ok {
		return nil, errArgument
	}
	sw, err := fleet.ParseFile(c.ctx, c.staged["file"], show)
	if err != nil {
		return nil, err
	}
	var result any = sw
	if show == "" {
		result = sw.Config
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if len(raw) > 32<<20 {
		return nil, errors.New("operation result exceeds 32 MiB")
	}
	return json.RawMessage(raw), nil
}

func day0(c *invocation) (any, error) {
	name, ok := c.input["name"].(string)
	if !ok || name == "" {
		return nil, errArgument
	}
	path := c.staged["intent"]
	if path == "" {
		settings, err := bootstrap.LoadOperatorSettings(c.ctx, c.layout.Environ, c.layout.Home, c.environment)
		if err != nil {
			return nil, err
		}
		path = settings.Intent
	}
	in, err := bootstrap.ReadIntent(c.ctx, path)
	if err != nil {
		return nil, err
	}
	text, err := review.Day0(in, name)
	if err != nil {
		return nil, err
	}
	if err := c.files.EnsureWork(); err != nil {
		return nil, err
	}
	output := filepath.Join(c.files.WorkDir(), "day0.cfg")
	if err := os.WriteFile(output, []byte(text), 0o600); err != nil {
		return nil, err
	}
	return map[string]any{"path": output, "bytes": len(text)}, nil
}
