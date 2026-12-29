package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/gatework/netops/v2/batch"
	nbootstrap "github.com/gatework/netops/v2/bootstrap"
)

// App is the tool name in the shared gatework layout.
const App = "fabric"

// Config is the resolved fabric.yml. Paths in a document are relative to
// that document. The selected environment owns managed storage.
type Config struct {
	// Profile is the validated managed environment for this invocation only.
	Profile *nbootstrap.Environment `yaml:"-" json:"-"`
	// Path is the configuration file read, or "" when none was found.
	Path string `yaml:"-"`

	Parallel   int    `yaml:"parallel,omitempty"` // collect --parallel
	Network    string `yaml:"environment,omitempty"`
	Intent     string `yaml:"intent,omitempty"`      // --intent
	Baseline   string `yaml:"baseline,omitempty"`    // --baseline
	Policy     string `yaml:"policy,omitempty"`      // --policy
	Snapshot   string `yaml:"snapshot,omitempty"`    // --snapshot: immutable snapshot ID in the selected environment
	KnownHosts string `yaml:"known_hosts,omitempty"` // --known-hosts
	// BackupSnapshot is the independent snapshot ID used by fabric backup.
	BackupSnapshot string `yaml:"backup_snapshot,omitempty"`

	// Legacy SDK output overrides. Managed invocations derive all three paths.
	Snapshots string `yaml:"snapshots,omitempty"` // collect --output
	Plans     string `yaml:"plans,omitempty"`     // plan --output
	Journal   string `yaml:"journal,omitempty"`   // deploy --journal
}

// ValidateParallel is shared by file and explicit flag validation.
func ValidateParallel(n int) error {
	if n < 1 || n > batch.MaxWorkers {
		return fmt.Errorf("%w: parallel must be between 1 and %d", nbootstrap.ErrConfig, batch.MaxWorkers)
	}
	return nil
}

// DecodeSettings validates explicit values before applying any environment defaults.
func DecodeSettings(body []byte) (Config, error) {
	var c Config
	if err := nbootstrap.DecodeYAML(body, &c); err != nil {
		return Config{}, err
	}
	var keys map[string]any
	if err := nbootstrap.DecodeYAML(body, &keys); err != nil {
		return Config{}, err
	}
	if _, ok := keys["parallel"]; ok {
		if err := ValidateParallel(c.Parallel); err != nil {
			return Config{}, err
		}
	}
	return c, nil
}

// ValidateSettings checks references as they will resolve in the installed document.
func ValidateSettings(layout nbootstrap.Env, body []byte) error {
	c, err := DecodeSettings(body)
	if err != nil || !layout.Managed() {
		return err
	}
	return c.resolveManaged(layout, layout.ConfigPath())
}

// LoadSettings resolves tool defaults without opening the device credentials file.
func LoadSettings(ctx context.Context, environ map[string]string, home, settings, environment string, disabled bool) (Config, error) {
	return loadSettings(ctx, environ, home, settings, environment, disabled, false)
}

// LoadOperatorSettings limits settings to the network selected by the service.
// A document explicitly naming another network cannot supply intent or journals.
func LoadOperatorSettings(ctx context.Context, environ map[string]string, home, network string) (Config, error) {
	return loadSettings(ctx, environ, home, "", network, false, true)
}

func scopedSettings(ctx context.Context, c Config, e nbootstrap.Env, path, environment string, bound bool) (Config, error) {
	if target := cmp.Or(environment, e.Environ["GATEWORK_ENVIRONMENT"]); !bound && target != "" && c.Network != "" && target != c.Network {
		return Config{}, fmt.Errorf("%w: environment %q conflicts with %q in settings, choose matching settings or --no-settings", nbootstrap.ErrConfig, target, c.Network)
	}
	if bound {
		owner := c.Network
		if owner == "" {
			name, _, _, err := e.SuiteProfile(ctx, "", "")
			owner = name
			if err != nil {
				return Config{}, err
			}
		}
		if owner != environment {
			// Other namespaces can still parse artifacts and use their own cache.
			c = Config{}
		} else {
			c.Path = path
		}
	} else {
		c.Path = path
	}
	return c, nil
}

func loadSettings(ctx context.Context, environ map[string]string, home, settings, environment string, disabled, bound bool) (Config, error) {
	e := nbootstrap.Env{App: App, Environ: environ, Home: home}
	var c Config
	document, err := e.ReadSettings(ctx, settings, disabled)
	if err != nil {
		return Config{}, err
	}
	if document.Path != "" {
		if c, err = DecodeSettings(document.Body); err != nil {
			return Config{}, fmt.Errorf("bootstrap: %s: %w", document.Path, err)
		}
		if e.Managed() {
			err = c.resolveManaged(e, document.Path)
		} else {
			c, err = scopedSettings(ctx, c, e, document.Path, environment, bound)
		}
		if err != nil {
			return Config{}, err
		}
	}
	if e.Managed() {
		// A newly initialized default service can describe its settings
		// before the operator installs a device inventory.
		if bound && environment == "default" && environ["GATEWORK_ENVIRONMENT"] == "" {
			environment = ""
		}
		profile, err := e.ReadEnvironment(ctx, environment, "")
		if err != nil {
			return Config{}, err
		}
		if profile != nil {
			c.Profile = profile.WithModuleParallel("fabric", c.Parallel)
			c.Network = profile.Name
		}
		paths := e.Paths(c.Network)
		c.Snapshots = paths.Batches()
		c.Journal = paths.Changes()
		c.Plans = filepath.Join(c.Journal, "plans")
		return c, nil
	}
	base := "."
	if c.Path != "" {
		base = filepath.Dir(c.Path)
	}
	for _, p := range []*string{&c.Intent, &c.Baseline, &c.Policy, &c.KnownHosts, &c.Snapshots, &c.Plans, &c.Journal} {
		*p = nbootstrap.ResolvePath(*p, base, home)
	}
	c.Snapshots = nbootstrap.VersionedDir(c.Snapshots)
	c.Plans = nbootstrap.VersionedDir(c.Plans)
	c.Journal = nbootstrap.VersionedDir(c.Journal)
	c.Network = cmp.Or(environment, environ["GATEWORK_ENVIRONMENT"], c.Network)
	if !disabled && c.Network == "" {
		// Keep standalone operation when no default network was configured.
		name, source, _, err := e.SuiteProfile(ctx, "", "")
		if err != nil {
			return Config{}, err
		}
		if source != "default" {
			c.Network = name
		}
	}
	if data := e.ToolDir(c.Network); data != "" {
		c.Snapshots = cmp.Or(c.Snapshots, filepath.Join(data, "snapshots"))
		c.Plans = cmp.Or(c.Plans, filepath.Join(data, "plans"))
		c.Journal = cmp.Or(c.Journal, filepath.Join(data, "executions"))
	} else if e.DataRoot() != "" {
		return Config{}, fmt.Errorf("%w: invalid environment %q", nbootstrap.ErrConfig, c.Network)
	}
	return c, nil
}

// Defaults maps flag names to their configured defaults, per command path
// ("fabric collect") for the output roots and for every command otherwise.
func (c *Config) Defaults() (shared map[string]string, byCommand map[string]map[string]string) {
	shared = map[string]string{
		"environment": c.Network, "intent": c.Intent, "baseline": c.Baseline, "policy": c.Policy, "snapshot": c.Snapshot, "known-hosts": c.KnownHosts,
	}
	byCommand = map[string]map[string]string{
		"fabric backup":   {"snapshot": c.BackupSnapshot},
		"fabric template": {"snapshot": cmp.Or(c.BackupSnapshot, c.Snapshot)},
		"fabric assign":   {"output": c.Plans},

		"fabric collect":       {"output": c.Snapshots},
		"fabric change":        {"journal": c.Journal, "plans": c.Plans},
		"fabric intent repair": {"plans": c.Plans},
	}
	if c.Parallel != 0 {
		byCommand["fabric collect"]["parallel"] = strconv.Itoa(c.Parallel)
	}
	for _, command := range []string{"network add", "network remove", "tenant add", "switch add", "switch remove", "port release"} {
		byCommand["fabric "+command] = map[string]string{"output": c.Plans}
	}
	return shared, byCommand
}

func (c *Config) resolveManaged(layout nbootstrap.Env, document string) error {
	if c.Network != "" {
		return fmt.Errorf("%w: select an environment with --environment", nbootstrap.ErrConfig)
	}
	if c.Snapshots != "" || c.Plans != "" || c.Journal != "" {
		return fmt.Errorf("%w: remove snapshots, plans and journal overrides, use netops settings paths --module fabric", nbootstrap.ErrConfig)
	}
	c.Path = document
	if c.KnownHosts != "" {
		c.KnownHosts = nbootstrap.ResolvePath(c.KnownHosts, filepath.Dir(document), layout.Home)
		if _, err := layout.ManagedKnownHosts(c.KnownHosts); err != nil {
			return err
		}
	}
	for _, ref := range []*string{&c.Intent, &c.Baseline, &c.Policy} {
		*ref = nbootstrap.ResolvePath(*ref, filepath.Dir(document), layout.Home)
		if err := layout.CheckConfigPath(*ref); err != nil {
			return err
		}
	}
	return nil
}
