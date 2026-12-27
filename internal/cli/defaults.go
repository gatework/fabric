package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/internal/bootstrap"
)

// applyDefaults sets the configured files and directories as the defaults
// of flags the user did not set. A flag satisfied by the configuration is
// no longer required.
func applyDefaults(c *cobra.Command, cfg bootstrap.Config) error {
	shared, byCommand := cfg.Defaults()
	set := func(name, value string) error {
		f := c.Flags().Lookup(name)
		if f == nil {
			f = c.PersistentFlags().Lookup(name)
		}
		if f == nil || f.Changed || value == "" {
			return nil
		}
		if err := f.Value.Set(value); err != nil {
			return fmt.Errorf("%s --%s: %w", c.CommandPath(), name, err)
		}
		f.DefValue = value
		delete(f.Annotations, cobra.BashCompOneRequiredFlag)
		return nil
	}
	overrides := byCommand[c.CommandPath()]
	for name, value := range shared {
		if _, overridden := overrides[name]; !overridden {
			if err := set(name, value); err != nil {
				return err
			}
		}
	}
	for name, value := range overrides {
		if err := set(name, value); err != nil {
			return err
		}
	}
	return nil
}
