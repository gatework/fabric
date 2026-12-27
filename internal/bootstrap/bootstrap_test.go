package bootstrap_test

import (
	"errors"
	"testing"

	"github.com/gatework/fabric/internal/bootstrap"
	"github.com/gatework/netops/v2/store/recording"
)

func TestCredentialsFromEnv(t *testing.T) {
	t.Parallel()
	env := map[string]string{"NC_DEVICE_USERNAME": "ops", "NC_DEVICE_PASSWORD": "generic", "NC_CISCO_NXOS_PASSWORD": "specific"}
	c, err := bootstrap.CredentialsFromEnv(env)
	if err != nil || c.Username != "ops" || c.Password != "specific" {
		t.Fatalf("credentials = %+v %v", c, err)
	}
	env["EXPECT_RECORD"] = "invalid"
	if _, err := bootstrap.CredentialsFromEnv(env); !errors.Is(err, recording.ErrConfig) {
		t.Fatalf("invalid recording settings: %v", err)
	}
	if _, err := bootstrap.CredentialsFromEnv(nil); !errors.Is(err, bootstrap.ErrCredentials) {
		t.Fatalf("missing credentials: %v", err)
	}
}

func TestReadFilesOptional(t *testing.T) {
	t.Parallel()
	if in, err := bootstrap.ReadIntent(t.Context(), ""); in != nil || err != nil {
		t.Fatal("empty intent path must mean none")
	}
	if _, err := bootstrap.ReadIntent(t.Context(), "../../testdata/intent.yaml"); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap.ReadPolicy(t.Context(), "missing.yaml"); err == nil {
		t.Fatal("missing policy accepted")
	}
}
