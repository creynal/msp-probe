package main

// finding is a problem or a visibility limit. Programs read the code, the
// subject and the cause: the message is for people and may change.
type finding struct {
	Code    string `json:"code"`
	Subject string `json:"subject,omitempty"` // collector, interface, file role, segment, target or kind of loss
	Cause   string `json:"cause,omitempty"`   // of the collector, or state of the interface or file
	Message string `json:"message"`
}

// Codes of the problems, documented in docs/operations.md. A published
// code never changes meaning.
const (
	problemNeverRan        = "service_never_ran"
	problemStopped         = "service_stopped"
	problemSilent          = "service_silent"
	problemClock           = "clock_inconsistent"
	problemCollector       = "collector_failed"
	problemCaptureSilent   = "capture_silent"
	problemRejected        = "events_rejected"
	problemDiskFull        = "disk_full"
	problemStorageHigh     = "storage_high"
	problemStorageCritical = "storage_critical"
	problemDataLost        = "data_lost"
	problemDatabase        = "database_unreadable"
	problemInterface       = "interface_unusable"
	problemFile            = "file_unusable"
)

// Codes of the visibility limits.
const (
	limitVLAN           = "captured_vlans_only"
	limitPassive        = "unseen_exchanges"
	limitNoDiscovery    = "no_discovery"
	limitUnchecked      = "segment_unchecked"
	limitARP            = "arp_ipv4_only"
	limitNoDNS          = "no_reverse_dns"
	limitDirectory      = "directory_not_presence"
	limitLeases         = "lease_not_presence"
	limitIdentification = "identification_contacts"
	limitClearText      = "snmp_clear_text"
	limitThroughput     = "throughput_not_capacity"
	limitHours          = "measured_hours"
)
