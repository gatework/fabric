package app

import op "github.com/gatework/netops/v2/operator"

// DeviceReference uses the same caller-scoped alias as a fixed-batch lookup.
func DeviceReference(caller op.Caller, key string) string {
	return (&reader{caller: caller}).token("device", key)
}
