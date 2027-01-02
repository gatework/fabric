package cli

import (
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/fabric/device"
	"github.com/gatework/fabric/vendors/nxos"
	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/evidence"
)

const parallelSource = "fabric.parallel.source"

// collectionPlan describes the exact upper bound of a session. Configuration
// is always first. Only a complete configuration can suppress a feature probe.
type collectionPlan struct {
	AutoDiscovery  bool   `json:"auto_discovery,omitzero"`
	MaxAge         string `json:"max_age,omitempty"`
	reuseAge       time.Duration
	Concurrency    *nboot.ResolvedCollection `json:"concurrency,omitempty"`
	Parallel       int                       `json:"parallel"`
	ParallelSource string                    `json:"parallel_source"`
	Dimensions     []evidence.Dimension      `json:"dimensions"`
	Required       []evidence.Dimension      `json:"required"`
	Dependencies   []evidence.Dimension      `json:"dependencies"`
	Conditional    []evidence.Dimension      `json:"conditional"`
	Optional       []string                  `json:"optional"`
}

type collectionProfileKey struct{}

func planCollection(cmd *cobra.Command) (collectionPlan, error) {
	var requested []evidence.Dimension
	kind, err := ncli.CollectionKind(cmd)
	if err != nil {
		return collectionPlan{}, err
	}
	switch kind {
	case "running-config":
		requested = []evidence.Dimension{device.DimConfig}
	case "runtime":
		// The parser resolves runtime applicability from the actual running configuration.
		for _, dim := range device.Dimensions() {
			if dim != device.DimConfig {
				requested = append(requested, dim)
			}
		}
	}
	if cmd.Flags().Changed("dimension") {
		args, err := cmd.Flags().GetStringArray("dimension")
		if err != nil || len(args) == 0 {
			return collectionPlan{}, fmt.Errorf("%w: --dimension 需要指定采集维度", ncli.ErrUsage)
		}
		for _, name := range args {
			requested = append(requested, evidence.Dimension(name))
		}
	}
	var catalog []collection.Capability
	for _, id := range append(device.Dimensions(), device.DimLLDP) {
		capability := collection.Capability{ID: id, SupportsLive: true}
		if id != device.DimConfig {
			capability.Requires = []evidence.Dimension{device.DimConfig}
		}
		catalog = append(catalog, capability)
	}
	full := requested == nil
	if full {
		requested = device.Dimensions()
	}
	auto := full || kind == "runtime" && !cmd.Flags().Changed("dimension")
	if auto {
		requested = append(requested, device.DimLLDP)
	}
	dims, err := collection.ResolveDimensions(catalog, requested)
	if err != nil {
		return collectionPlan{}, fmt.Errorf("%w: --dimension: %w", ncli.ErrUsage, err)
	}
	plan := collectionPlan{AutoDiscovery: auto, Dependencies: []evidence.Dimension{}, Conditional: []evidence.Dimension{}, Optional: []string{}}
	if cmd.Flags().Lookup("parallel") != nil {
		plan.Parallel, _ = cmd.Flags().GetInt("parallel")
		plan.ParallelSource = cmd.Annotations[parallelSource]
		if plan.ParallelSource == "" {
			plan.ParallelSource = "caller"
		}
	}
	classifyProbes(&plan, dims, requested)
	if full {
		plan.Optional = nxos.RawCaptures()
	}
	return plan, nil
}

func classifyProbes(plan *collectionPlan, dims, requested []evidence.Dimension) {
	for _, probe := range nxos.Probes() {
		id := probe.Dimension
		if !slices.Contains(dims, id) {
			continue
		}
		plan.Dimensions = append(plan.Dimensions, id)
		if !slices.Contains(requested, id) {
			plan.Dependencies = append(plan.Dependencies, id)
		}
		if plan.AutoDiscovery && (id == device.DimLLDP || id == device.DimCDP) || nxos.Absent(&device.Config{}, id) {
			plan.Conditional = append(plan.Conditional, id)
		} else {
			plan.Required = append(plan.Required, id)
		}
	}
}

// A nil probe list enables configuration-dependent selection. An explicit
// list, including both discovery tables, is never narrowed.
func (p collectionPlan) probes() []evidence.Dimension {
	if p.AutoDiscovery {
		return nil
	}
	return p.Dimensions
}

// forTargets is shared by preview, the worker pool and the publication receipt.
func (p collectionPlan) forTargets(n int) collectionPlan {
	if p.Concurrency != nil {
		p.Concurrency.Limit(n, "targets")
		p.Parallel = p.Concurrency.Parallel
	}
	return p
}

func validateScope(cmd *cobra.Command, hosts []string, registered bool, intent string) error {
	flags := cmd.Flags()
	all, _ := flags.GetBool("all")
	preview, _ := flags.GetBool("dry-run")
	if flags.Changed("host") && len(hosts) == 0 {
		return fmt.Errorf("%w: --host 不能为空", ncli.ErrUsage)
	}
	narrowed := flags.Changed("select") || len(hosts) != 0
	if all && narrowed {
		return fmt.Errorf("%w: --all 不能与 --select 或 --host 同用", ncli.ErrUsage)
	}
	if !all && !preview && !narrowed && !registered && !(flags.Changed("intent") && intent != "") {
		return fmt.Errorf("%w: 请用 --select、--host、--intent、--configured-members 指定范围，或用 --all 确认全部设备", ncli.ErrUsage)
	}
	return nil
}

func dimensionNames() []string {
	var names []string
	for _, id := range append(device.Dimensions(), device.DimLLDP) {
		names = append(names, string(id))
	}
	return names
}
