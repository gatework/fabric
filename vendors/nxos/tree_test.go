package nxos

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRosterDecoderReleasesScratch(t *testing.T) {
	t.Parallel()
	var scratch blockScratch
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := "hostname first\ninterface Ethernet1/1\n" + strings.Repeat(" description foo bar\n", 200)
	err := walkBlocks(ctx, input, func(*node) { cancel() }, &scratch)
	if !errors.Is(err, context.Canceled) || !reflect.ValueOf(&scratch).Elem().IsZero() {
		t.Fatalf("cancellation did not release parser inputs: %v", err)
	}
	if _, err := parseConfig(t.Context(), input, &scratch); err != nil || !reflect.ValueOf(&scratch).Elem().IsZero() {
		t.Fatalf("completed parse did not release parser inputs: %v", err)
	}
}
