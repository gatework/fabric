package operator

import (
	local "github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/netops/v2/bootstrap"
)

// LayoutSpec declares the module's storage and offline configuration check.
func LayoutSpec() bootstrap.ModuleSpec {
	return bootstrap.ModuleSpec{
		Name:     "fabric",
		Purposes: []bootstrap.Purpose{bootstrap.Collections, bootstrap.Changes, bootstrap.Recordings},
		Validate: func(env bootstrap.Env, doc bootstrap.SettingsFile) error {
			return local.ValidateSettings(env, doc.Body)
		},
	}
}
