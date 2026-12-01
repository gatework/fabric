package bootstrap

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"strconv"

	nbootstrap "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store"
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

	Parallel   int    `yaml:"parallel,omitempty"`
	Workers    int    `yaml:"workers,omitempty"`     // collect --parallel
	Intent     string `yaml:"intent,omitempty"`      // --intent
	Baseline   string `yaml:"baseline,omitempty"`    // --baseline
	Policy     string `yaml:"policy,omitempty"`      // --policy
	Snapshot   string `yaml:"snapshot,omitempty"`    // --snapshot: the snapshot directory to read
	KnownHosts string `yaml:"known_hosts,omitempty"` // --known-hosts
	// BackupSnapshot is the historical default for checking an imported backup.
	BackupSnapshot string `yaml:"backup_snapshot,omitempty"`

	// Collections, plans and execution journals have separate output roots.
	CollectionDir string `yaml:"collection_dir,omitempty"` // collect --collection-dir
	Snapshots     string `yaml:"snapshots,omitempty"`      // historical collection root
	Plans         string `yaml:"plans,omitempty"`          // plan --output
	Journal       string `yaml:"journal,omitempty"`        // deploy --journal

	env map[string]string
}

// LoadConfig discovers and reads fabric.yml and the credentials file
// (.env beside it, ~/.gatework/.env by default). A discovered file that does
// not exist is not an error; an explicit $FABRIC_CONFIG that does not exist
// is.
func LoadConfig(ctx context.Context, environ map[string]string, home, settings string) (Config, error) {
	return LoadSettings(ctx, environ, home, settings, "", false)
}

// LoadSettings resolves defaults, optionally skipping configuration and dotenv files.
func LoadSettings(ctx context.Context, environ map[string]string, home, settings, envFile string, disabled bool) (Config, error) {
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
		c.Path = document.Path
	}
	base := "."
	if c.Path != "" {
		base = filepath.Dir(c.Path)
	}
	for _, p := range []*string{&c.Intent, &c.Baseline, &c.Policy, &c.Snapshot, &c.KnownHosts, &c.BackupSnapshot, &c.CollectionDir, &c.Snapshots, &c.Plans, &c.Journal} {
		*p = nbootstrap.ResolvePath(*p, base, home)
	}
	c.CollectionDir = cmp.Or(c.CollectionDir, c.Snapshots, e.CollectionDir())
	c.Snapshot = cmp.Or(c.Snapshot, store.LatestDir(c.CollectionDir))
	if data := e.DataDir(); data != "" {
		c.Plans = cmp.Or(c.Plans, filepath.Join(data, "plans"))
		c.Journal = cmp.Or(c.Journal, filepath.Join(data, "executions"))
	}
	env, err := e.LoadCredentials(ctx, c.Path, envFile, disabled)
	if err != nil {
		return Config{}, fmt.Errorf("bootstrap: credentials: %w", err)
	}
	c.env = env
	return c, nil
}

// Environment returns the resolved environment for device connections.
func (c Config) Environment() map[string]string { return c.env }

// Lookup returns a variable of the process environment overlaid on the
// credentials file.
func (c Config) Lookup(name string) (string, bool) {
	v, ok := c.env[name]
	return v, ok
}

// Defaults maps flag names to their configured defaults, per command path
// ("fabric collect") for the output roots and for every command otherwise.
func (c Config) Defaults() (shared map[string]string, byCommand map[string]map[string]string) {
	shared = map[string]string{
		"intent": c.Intent, "baseline": c.Baseline, "policy": c.Policy, "snapshot": c.Snapshot, "known-hosts": c.KnownHosts,
	}
	byCommand = map[string]map[string]string{
		"fabric collection status": {"snapshot": store.LatestDir(c.CollectionDir)},
		"fabric snapshot import":   {"collection-dir": c.CollectionDir},
		"fabric deploy plan":       {"output": c.Plans},
		"fabric deploy apply":      {"journal": c.Journal},
	}
	if n := cmp.Or(c.Parallel, c.Workers); n != 0 {
		shared["parallel"] = strconv.Itoa(n)
	}
	for _, name := range []string{"collect", "check", "health", "diff", "capacity", "locate", "path", "topology", "impact", "switch show", "port free"} {
		byCommand["fabric "+name] = map[string]string{"collection-dir": c.CollectionDir}
	}
	return shared, byCommand
}
