package operator

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	domain "github.com/gatework/fabric/internal/cli"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/artifact"
)

type invocation struct {
	ctx             context.Context //nolint:containedctx // One synchronous tool call owns its staging area and hooks.
	input           map[string]any
	task            task
	files           *artifact.Workspace
	environment     string
	extra, operands []string
	refs            map[string]string
	staged          map[string]string
	layout          bootstrap.Env
}

func (s scope) prepare(ctx context.Context, t task, in map[string]any) (*invocation, map[string]any, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, err
	}
	layout := bootstrap.Env{App: "fabric", Home: home, Environ: bootstrap.Environ(os.Environ())}
	if !s.bound {
		name, _ := in["environment"].(string)
		name, _, _, err = layout.ApplicationEnvironment(ctx, name)
		if err != nil {
			return nil, nil, err
		}
		s.environment = name
		s.artifacts = filepath.Join(layout.EnvironmentDir(name), "artifacts")
	}
	c := &invocation{ctx: ctx, staged: map[string]string{}, layout: layout, input: in, task: t, environment: cmp.Or(s.environment, "default"), files: artifact.New(s.artifacts, "fabric", artifact.Options{PreserveTimes: true}), refs: map[string]string{}}
	args := maps.Clone(in)
	delete(args, "environment")
	for field := range t.fields {
		delete(args, field)
	}
	for field := range strings.FieldsSeq(t.files) {
		raw, ok := args[field]
		if !ok {
			continue
		}
		ref, ok := raw.(string)
		if !ok {
			c.files.Close()
			return nil, nil, errArgument
		}
		kind := artifact.FileOnly
		if t.path == "cache.import" {
			kind = artifact.DirectoryOnly
		}
		local, err := c.files.StageIsolated(ctx, ref, kind)
		if err != nil {
			c.files.Close()
			return nil, nil, fmt.Errorf("%w: %w", errArgument, err)
		}
		c.refs[local] = ref
		c.staged[field] = local
		if t.direct != nil {
			delete(args, field)
			continue
		}
		if field == "file" && (kind == artifact.DirectoryOnly || strings.HasPrefix(t.path, "settings.")) {
			c.operands = append(c.operands, local)
		} else {
			c.extra = append(c.extra, "--"+field+"="+local)
		}
		delete(args, field)
	}
	if t.prepare != nil {
		if err = c.files.EnsureWork(); err != nil {
			return nil, nil, err
		}
		if err = t.prepare(c); err != nil {
			c.files.Close()
			return nil, nil, fmt.Errorf("%w: %w", errArgument, err)
		}
	}
	return c, args, nil
}

func (c *invocation) run(args []string, out, errOut io.Writer) int {
	if c.task.path == "change" && c.task.action == "show" && c.input["format"] == "markdown" {
		args = slices.DeleteFunc(args, func(flag string) bool { return flag == "--json" })
	}
	pos := slices.Index(args, "--")
	if pos < 0 {
		pos = len(args)
	}
	flags := append([]string{"--environment=" + c.environment}, c.extra...)
	args = slices.Insert(args, pos, flags...)
	if len(c.operands) > 0 {
		args = append(args, "--")
		args = append(args, c.operands...)
	}
	return domain.RunOperatorEnvironment(c.ctx, c.environment, args, out, errOut)
}

// Replace private staging paths in the CLI receipt, retaining exact JSON numbers.
func (c *invocation) restoreReferences(doc map[string]any) error {
	if len(c.refs) == 0 {
		return nil
	}
	raw, err := json.Marshal(doc["result"])
	if err != nil {
		return err
	}
	for local, ref := range c.refs {
		from, _ := json.Marshal(local)
		to, _ := json.Marshal(ref)
		raw = bytes.ReplaceAll(raw, from, to)
	}
	doc["result"] = json.RawMessage(raw)
	return nil
}
