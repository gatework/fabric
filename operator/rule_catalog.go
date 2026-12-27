package operator

import "github.com/gatework/fabric/internal/app"

// RuleDescriptor names a risk rule and the evidence scope needed to use it.
type RuleDescriptor = app.RuleDescriptor

// ArchivedRules describes the active assessment catalog, including the
// regional checks whose dependencies cannot be met by a device-only archive.
func ArchivedRules() []RuleDescriptor { return app.ArchivedRules() }
