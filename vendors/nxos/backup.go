package nxos

import "regexp"

// NX-OS running configurations identify the BIOS in the version stanza or name the VDC.
var backupSignature = regexp.MustCompile(`(?im)^(?:version [^\r\n]+ bios:version |vdc [^\r\n]+ id [0-9]+\s*$)`)

// IsBackupConfig identifies NX-OS configurations in mixed-vendor backups.
func IsBackupConfig(raw []byte) bool { return backupSignature.Match(raw) }
