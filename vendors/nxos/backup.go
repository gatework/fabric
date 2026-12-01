package nxos

import (
	"regexp"

	"github.com/gatework/netops/capture"
)

// NX-OS running configurations identify the BIOS in the version stanza or name the VDC.
var backupSignature = regexp.MustCompile(`(?im)^(?:version [^\r\n]+ bios:version |vdc [^\r\n]+ id [0-9]+\s*$)`)

// IsBackupConfig identifies NX-OS configurations in mixed-vendor backups.
func IsBackupConfig(raw []byte) bool { return backupSignature.Match(raw) }

// RecognizesCapture identifies NX-OS receipts in an unlabelled command archive.
func RecognizesCapture(c capture.Capture) bool {
	if cfg, ok := c.Answer("show running-config"); ok && IsBackupConfig([]byte(cfg.Raw)) {
		return true
	}
	for _, cmd := range []string{"show vpc brief", "show l2route evpn mac all", "show l2route evpn mac-ip all"} {
		if _, ok := c.Answer(cmd); ok {
			return true
		}
	}
	return false
}
