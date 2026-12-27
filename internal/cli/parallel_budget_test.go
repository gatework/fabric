package cli

import (
	"testing"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/netops/v2/operator"
)

func TestLinkedCollectionParallelBudget(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		setting    int
		flag, want string
	}{
		{24, "", "8"}, {24, "4", "4"}, {3, "8", "3"}, {2, "", "2"}, {0, "8", "8"}, {0, "0", "0"},
	} {
		root := newRoot(env{linked: true, operatorNetwork: "lab"})
		cmd, _, err := root.Find([]string{"collect"})
		if err != nil {
			t.Fatal(err)
		}
		ctx := operator.WithParallelLimit(t.Context(), 8)
		if tc.flag != "" {
			if err := cmd.Flags().Set("parallel", tc.flag); err != nil {
				t.Fatal(err)
			}
		}
		if err := applyDefaults(ctx, cmd, bootstrap.Config{Parallel: tc.setting}); err != nil {
			t.Fatal(err)
		}
		if got := cmd.Flag("parallel").Value.String(); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}
