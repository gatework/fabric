package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strconv"

	"github.com/gatework/netops/batch"

	nbootstrap "github.com/gatework/netops/bootstrap"
)

// App is the tool name in the shared gatework layout.
const App = "fabric"

// Config is fabric.yml: the files and directories commands use when their
// flag is not given. It is found as $FABRIC_CONFIG, ./fabric.yml, then
// ~/.gatework/fabric.yml; relative paths resolve against the file's
// directory and "~" against the home directory.
type Config struct {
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

	// Output roots; each defaults to a directory under
	// ~/.local/share/gatework/v1/environments/lab/tools/fabric.
	Snapshots string `yaml:"snapshots,omitempty"` // collect --output
	Plans     string `yaml:"plans,omitempty"`     // plan --output
	Journal   string `yaml:"journal,omitempty"`   // deploy --journal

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

func loadSettings(ctx context.Context, environ map[string]string, home, settings, environment string, disabled, bound bool) (Config, error) {
	e := nbootstrap.Env{App: App, Environ: environ, Home: home}
	var c Config
	document, err := e.ReadSettings(ctx, settings, disabled)
	if err != nil {
		return Config{}, err
	}
	if document.Path != "" {
		if err := nbootstrap.DecodeYAML(document.Body, &c); err != nil {
			return Config{}, fmt.Errorf("bootstrap: %s: %w", document.Path, err)
		}
		if bound {
			owner := c.Network
			if owner == "" {
				owner, _, _, err = e.SuiteProfile(ctx, "", "")
				if err != nil {
					return Config{}, err
				}
			}
			if owner != environment {
				// Other namespaces can still parse artifacts and use their own cache.
				c = Config{}
			} else {
				c.Path = document.Path
			}
		} else {
			c.Path = document.Path
		}
	}
	if c.Parallel < 0 || c.Parallel > batch.MaxWorkers {
		return Config{}, fmt.Errorf("%w: parallel must be between 1 and %d", nbootstrap.ErrConfig, batch.MaxWorkers)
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
func (c Config) Defaults() (shared map[string]string, byCommand map[string]map[string]string) {
	shared = map[string]string{
		"environment": c.Network, "intent": c.Intent, "baseline": c.Baseline, "policy": c.Policy, "snapshot": c.Snapshot, "known-hosts": c.KnownHosts,
	}
	byCommand = map[string]map[string]string{
		"fabric backup":   {"snapshot": c.BackupSnapshot},
		"fabric template": {"snapshot": cmp.Or(c.BackupSnapshot, c.Snapshot)},
		"fabric assign":   {"output": c.Plans},

		"fabric collect": {"output": c.Snapshots},
		"fabric change":  {"journal": c.Journal, "plans": c.Plans},
	}
	if c.Parallel != 0 {
		byCommand["fabric collect"]["parallel"] = strconv.Itoa(c.Parallel)
	}
	for _, command := range []string{"network add", "network remove", "tenant add", "switch add", "switch remove", "port release"} {
		byCommand["fabric "+command] = map[string]string{"output": c.Plans}
	}
	return shared, byCommand
}
