package review

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/gatework/fabric/device"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/fabric/internal/governance"
	"github.com/gatework/fabric/internal/plan"
	"github.com/gatework/fabric/internal/rollout"
	"github.com/gatework/fabric/vendors/nxos"
)

// ErrTampered reports a plan directory whose contents no longer match
// its manifest.
var ErrTampered = errors.New("workflow: plan bundle was modified after planning")

const manifestName = "manifest.json"

type manifest struct {
	Bundle
	Files map[string]string `json:"files"`
}

// WriteBundle publishes the bundle into the store directory: the
// manifest, one netops plan envelope per switch, and review scripts.
func WriteBundle(ctx context.Context, st *store.Store, b *Bundle) error {
	return writeBundleManifest(ctx, st, b, manifestName)
}

func writeBundleManifest(ctx context.Context, st *store.Store, b *Bundle, name string) error {
	if err := b.RefusalError(); err != nil {
		return err
	}
	if err := b.Validate(); err != nil {
		return err
	}
	m := manifest{Bundle: *b, Files: map[string]string{}}
	for _, it := range b.Items {
		name := safe(it.Member.Name)
		rel := "plans/" + name + ".json"
		env, err := it.Plan.Envelope()
		if err != nil {
			return fmt.Errorf("workflow: %w", err)
		}
		if _, err := st.WriteJSON(ctx, rel, env); err != nil {
			return fmt.Errorf("workflow: %w", err)
		}
		m.Files[it.Member.Name] = rel
		if _, err := st.Write(ctx, "scripts/"+name+".cfg", []byte(it.Review)); err != nil {
			return fmt.Errorf("workflow: %w", err)
		}

		if _, err := st.Write(ctx, "scripts/"+name+".rollback.txt", []byte(inverseText(it))); err != nil {
			return fmt.Errorf("workflow: %w", err)
		}
	}
	if _, err := st.WriteJSON(ctx, name, m); err != nil {
		return fmt.Errorf("workflow: %w", err)
	}
	return nil
}

func inverseText(it *Item) string {
	var b strings.Builder
	for _, c := range it.Plan.Script().Rollback {
		b.WriteString(c.Display() + "\n")
	}
	return b.String()
}

func safe(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ' ' {
			return '_'
		}
		return r
	}, name)
}

// ReadBundle loads a plan directory. Every plan envelope is verified by netops
// and the bundle identifier recomputed; any edit is rejected.
func ReadBundle(ctx context.Context, dir string) (*Bundle, error) {
	return readBundleManifest(ctx, dir, manifestName)
}

func readBundleManifest(ctx context.Context, dir, name string) (*Bundle, error) {
	st, err := store.OpenExisting(dir)
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	var m manifest
	if err := st.ReadJSON(ctx, name, 0, &m); err != nil {
		return nil, fmt.Errorf("workflow: manifest: %w", err)
	}
	b := m.Bundle
	codec, err := change.NewCodec(plan.Fingerprint, plan.Decoder(nxos.Renderer{}), change.DecodeAs[*device.Config, nxos.CheckpointRestore](nxos.KindRestore))
	if err != nil {
		return nil, fmt.Errorf("workflow: %w", err)
	}
	if len(m.Files) != len(b.Items) {
		return nil, ErrTampered
	}
	for _, it := range b.Items {
		if it == nil {
			return nil, ErrTampered
		}
		rel := m.Files[it.Member.Name]
		if rel != "plans/"+safe(it.Member.Name)+".json" || !filepath.IsLocal(rel) {
			return nil, ErrTampered
		}
		if err := readItem(ctx, st, it, rel, codec); err != nil {
			return nil, err
		}
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return &b, nil
}

func readItem(ctx context.Context, st *store.Store, it *Item, rel string, codec *change.Codec[*device.Config]) error {
	raw, err := st.Read(ctx, rel, 0)
	if err != nil {
		return fmt.Errorf("workflow: %w", err)
	}
	p, err := codec.Decode(raw)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrTampered, it.Member.Name, err)
	}
	if p.Target().Name != it.Member.Name || p.Target().Mgmt.String() != it.Mgmt {
		return fmt.Errorf("%w: %s plan targets another switch", ErrTampered, it.Member.Name)
	}
	if p.Inverted() {
		return ErrTampered
	}
	script, err := p.Change().Render(nil)
	if err != nil || !reflect.DeepEqual(script, p.Script()) {
		return fmt.Errorf("%w: reviewed commands differ", ErrTampered)
	}
	it.Plan = p
	if cs, ok := plan.ChangesetOf(p); ok {
		it.Ops = cs.Ops()
		it.Review, err = nxos.RenderConfig(it.Ops)
		if err != nil {
			return err
		}
	} else {
		it.Review = script.Commands[0].Display()
	}

	for suffix, want := range map[string]string{".cfg": it.Review, ".rollback.txt": inverseText(it)} {
		got, err := st.Read(ctx, "scripts/"+safe(it.Member.Name)+suffix, 0)
		if err != nil {
			return err
		}
		if string(got) != want {
			return fmt.Errorf("%w: %s review script differs", ErrTampered, it.Member.Name)
		}
	}
	return nil
}

// Validate checks the reviewed target, evidence, schedule and digest before use.
func (b *Bundle) Validate() error {
	if b == nil || b.Format != BundleFormat {
		return fmt.Errorf("%w: unsupported plan format, regenerate and review the plan", ErrTampered)
	}
	if len(b.Items) == 0 {
		return fmt.Errorf("%w: plan has no switches", ErrTampered)
	}
	members := make([]rollout.Member, 0, len(b.Items))
	names, addresses := map[string]bool{}, map[string]bool{}
	for _, it := range b.Items {
		if it == nil || it.Plan == nil || names[safe(it.Member.Name)] || addresses[it.Mgmt] ||
			it.Member.Name != it.Plan.Target().Name || it.Mgmt != it.Plan.Target().Mgmt.String() || it.Plan.Target().ID != it.Mgmt || it.Plan.Target().Platform != nxos.Platform {
			return fmt.Errorf("%w: invalid or repeated switch", ErrTampered)
		}
		if b.Save && !it.SaveProcedure.Valid() || !b.Save && it.SaveProcedure != "" {
			return fmt.Errorf("%w: save procedure missing or unexpected", ErrTampered)
		}
		if p := it.Peer; p != nil && (p.Device.Name != it.Member.VPCPeer || !p.Device.Mgmt.IsValid() || p.Device.Mgmt.String() == it.Mgmt || p.Hostname == "" || !p.Fingerprint.Valid() || p.Domain < 1) {
			return fmt.Errorf("%w: invalid unchanged peer baseline", ErrTampered)
		}
		if _, restore := it.Plan.Change().(nxos.CheckpointRestore); restore != (b.RestoreHealth != nil) || restore && len(b.Items) != 1 {
			return fmt.Errorf("%w: checkpoint restores require a single switch", ErrTampered)
		}
		names[safe(it.Member.Name)], addresses[it.Mgmt] = true, true
		members = append(members, it.Member)
	}
	if err := b.validateDeploymentEvidence(); err != nil {
		return err
	}
	count := 0
	for _, w := range b.Waves {
		count += len(w.Switches)
	}
	if count != len(members) || b.Strategy.WaveSize < 0 || b.Risk.Class == governance.ClassMajor && (b.Strategy.NoCanary || b.Strategy.WaveSize != 1) {
		return fmt.Errorf("%w: incomplete or unsafe schedule", ErrTampered)
	}
	if !reflect.DeepEqual(b.Waves, rollout.Schedule(members, b.Strategy)) {
		return fmt.Errorf("%w: schedule differs from the reviewed topology", ErrTampered)
	}
	if err := rollout.Validate(b.Waves); err != nil {
		return fmt.Errorf("%w: %w", ErrTampered, err)
	}
	id, err := BundleID(b)
	if err != nil {
		return err
	}
	if id != b.ID {
		return fmt.Errorf("%w: bundle digest mismatch", ErrTampered)
	}
	return nil
}
