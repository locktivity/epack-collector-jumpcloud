package collector

import "github.com/locktivity/epack-collector-jumpcloud/internal/jumpcloud"

const SchemaVersion = "1.0.0"

// OrgPosture is the top-level output of the JumpCloud collector.
type OrgPosture struct {
	SchemaVersion    string `json:"schema_version"`
	CollectedAt      string `json:"collected_at"`
	CollectedAtLevel string `json:"collected_at_level"`
	OrgID            string `json:"org_id,omitempty"`
	OrgName          string `json:"org_name,omitempty"`

	// Trust level: aggregate metrics (always present after successful user fetch)
	Users          UserMetrics           `json:"users"`
	Authentication AuthenticationMetrics `json:"authentication"`
	Admins         *AdminMetrics         `json:"admins,omitempty"`
	Apps           *AppMetrics           `json:"apps,omitempty"`
	Policies       *PolicyMetrics        `json:"policies,omitempty"`
	Devices        *DeviceMetrics        `json:"devices,omitempty"`
	DeviceControls *DeviceControls       `json:"device_controls,omitempty"`

	// Audit level: per-entity inventories
	UserInventory   *UserInventory   `json:"user_inventory,omitempty"`
	AppInventory    *AppInventory    `json:"app_inventory,omitempty"`
	GroupInventory  *GroupInventory  `json:"group_inventory,omitempty"`
	DeviceInventory *DeviceInventory `json:"device_inventory,omitempty"`
	PolicyInventory *PolicyInventory `json:"policy_inventory,omitempty"`

	// Internal level: audit events
	AuditLog *AuditLog `json:"audit_log,omitempty"`

	Diagnostics *Diagnostics `json:"diagnostics,omitempty"`

	// orgDomain names the organization in the idp-posture artifact. From the
	// audit level it is org_id, or the organization the users name when
	// org_id could not be read. Below it, where the organization's ID is left
	// out, it is the domain most of the users' email addresses are at, or
	// the administrators' when no user has one. It is not serialized.
	orgDomain string
	// people holds the user counts the normalized idp-posture artifact
	// needs beyond the ones above. It is not serialized.
	people *peopleCounts
	// endpoint is the normalized endpoint-posture artifact, built from the
	// same device data. It is not serialized.
	endpoint *EndpointPosture
}

// peopleCounts counts the users who can sign in, which are the users
// neither suspended nor staged. The MFA percentages are taken over them.
type peopleCounts struct {
	active            int
	mfa               int
	phishingResistant int
	locked            int
}

// ToEndpointPosture returns the normalized endpoint-posture@v1 artifact, or
// nil when the systems could not be listed.
func (o *OrgPosture) ToEndpointPosture() *EndpointPosture {
	return o.endpoint
}

// --- Trust-level metrics ---

// UserMetrics contains aggregate user counts.
type UserMetrics struct {
	Total     int  `json:"total"`
	Active    int  `json:"active"`
	Staged    int  `json:"staged"`
	Suspended int  `json:"suspended"`
	Locked    int  `json:"locked"`
	Partial   bool `json:"partial,omitempty"`
}

// AuthenticationMetrics contains MFA adoption metrics. The percentages are
// null when no user is active.
type AuthenticationMetrics struct {
	MFACoveragePct         *float64 `json:"mfa_coverage_pct"`
	TOTPEnrolledPct        *float64 `json:"totp_enrolled_pct"`
	WebAuthnEnrolledPct    *float64 `json:"webauthn_enrolled_pct"`
	PushEnrolledPct        *float64 `json:"push_enrolled_pct"`
	MFANotEnrolledCount    int      `json:"mfa_not_enrolled_count"`
	PortalMFARequiredCount int      `json:"portal_mfa_required_count"`
}

// AdminMetrics contains privileged user counts.
// AdminMetrics separates what JumpCloud lets us observe: affirmative TOTP
// enrollment, and whether MFA is required. Other admin factors (such as
// WebAuthn) are not exposed, so neither field is total MFA coverage.
// TOTPEnrolledPct is null when there are no administrators.
// SuperAdminCount is null when an administrator has no role.
type AdminMetrics struct {
	TotalAdmins       int      `json:"total_admins"`
	SuperAdminCount   *int     `json:"super_admin_count"`
	TOTPEnrolledCount int      `json:"totp_enrolled_count"`
	TOTPEnrolledPct   *float64 `json:"totp_enrolled_pct"`
	MFARequiredCount  int      `json:"mfa_required_count"`
	Partial           bool     `json:"partial,omitempty"`

	// privileged counts the administrators whose role can change who has
	// access or how users sign in, and privilegedTOTP those of them with
	// TOTP enrolled. The idp-posture artifact counts these. noRole counts
	// the administrators JumpCloud listed with no roleName, who could hold
	// any role, and noRoleAnswer is the call that listed the first of them.
	privileged, privilegedTOTP, noRole int
	noRoleAnswer                       jumpcloud.Answer
}

// AppMetrics contains SSO application metrics. SSOCoveragePct is null when
// there are no applications.
type AppMetrics struct {
	TotalApps      int      `json:"total_apps"`
	SSOEnabledApps int      `json:"sso_enabled_apps"`
	SSOCoveragePct *float64 `json:"sso_coverage_pct"`
	Partial        bool     `json:"partial,omitempty"`
}

// PolicyMetrics contains authentication policy summary.
// These describe policy configuration, not effective enforcement.
type PolicyMetrics struct {
	TotalPolicies                   int  `json:"total_policies"`
	MFARequiredPolicies             int  `json:"mfa_required_policies"`
	HasMFARequiredPolicy            bool `json:"has_mfa_required_policy"`
	HasDeviceManagedCondition       bool `json:"has_device_managed_condition"`
	HasPhishingResistantAdminPolicy bool `json:"has_phishing_resistant_admin_policy"`
}

// DeviceMetrics contains managed device counts.
type DeviceMetrics struct {
	TotalSystems  int            `json:"total_systems"`
	ActiveSystems int            `json:"active_systems"`
	MDMEnrolled   int            `json:"mdm_enrolled"`
	OSBreakdown   map[string]int `json:"os_breakdown"`
	Partial       bool           `json:"partial,omitempty"`
}

// --- Audit-level inventories ---

// UserInventory contains per-user detail.
type UserInventory struct {
	PerUser          []UserRow `json:"per_user"`
	Truncated        bool      `json:"truncated,omitempty"`
	TruncatedDropped int       `json:"truncated_dropped,omitempty"`
}

// UserRow describes one user in the inventory.
type UserRow struct {
	Username        string `json:"username"`
	Email           string `json:"email"`
	State           string `json:"state"`
	MFAEnrolled     bool   `json:"mfa_enrolled"`
	TOTPEnabled     bool   `json:"totp_enabled"`
	WebAuthnEnabled bool   `json:"webauthn_enabled"`
	AccountLocked   bool   `json:"account_locked"`
	Created         string `json:"created,omitempty"`
}

// AppInventory contains per-application detail.
type AppInventory struct {
	PerApp []AppRow `json:"per_app"`
}

// AppRow describes one application.
type AppRow struct {
	Name       string `json:"name"`
	SSOType    string `json:"sso_type,omitempty"`
	SSOEnabled bool   `json:"sso_enabled"`
}

// GroupInventory contains user and system group summaries. A list is null,
// with a gap, when it could not be read.
type GroupInventory struct {
	UserGroups   []GroupRow `json:"user_groups"`
	SystemGroups []GroupRow `json:"system_groups"`
}

// GroupRow describes one group.
type GroupRow struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// DeviceInventory contains per-system detail.
type DeviceInventory struct {
	PerDevice        []DeviceRow `json:"per_device"`
	Truncated        bool        `json:"truncated,omitempty"`
	TruncatedDropped int         `json:"truncated_dropped,omitempty"`
}

// DeviceRow describes one managed system.
type DeviceRow struct {
	DeviceID     string                        `json:"device_id"`
	Hostname     string                        `json:"hostname"`
	OS           string                        `json:"os"`
	OSVersion    string                        `json:"os_version,omitempty"`
	Active       bool                          `json:"active"`
	AgentVersion string                        `json:"agent_version,omitempty"`
	MDMEnrolled  bool                          `json:"mdm_enrolled"`
	Controls     map[string]ControlObservation `json:"controls,omitempty"`
}

// DeviceControls carries the endpoint control readings in the detailed
// artifact, so they are reviewable here rather than only in the normalized
// endpoint artifact. Each control keeps its percentage beside the device
// counts it was computed from. Controls are omitted when device discovery
// was incomplete, matching the endpoint artifact.
type DeviceControls struct {
	DiscoveryComplete        *bool           `json:"discovery_complete"`
	MaxObservationAgeSeconds int64           `json:"max_observation_age_seconds"`
	DiskEncryption           *ControlSummary `json:"disk_encryption,omitempty"`
	Firewall                 *ControlSummary `json:"firewall,omitempty"`
	AntimalwareInstalled     *ControlSummary `json:"antimalware_installed,omitempty"`
	AntimalwareHealthy       *ControlSummary `json:"antimalware_healthy,omitempty"`
}

// ControlSummary is one control across the fleet. PassingPct is
// passing / (passing + failing), and null when no device passed or failed.
type ControlSummary struct {
	PassingPct                *float64 `json:"passing_pct"`
	PassingDevicesCount       int      `json:"passing_devices_count"`
	FailingDevicesCount       int      `json:"failing_devices_count"`
	UnknownDevicesCount       int      `json:"unknown_devices_count"`
	NotApplicableDevicesCount int      `json:"not_applicable_devices_count"`
}

// PolicyInventory contains per-policy detail.
type PolicyInventory struct {
	AuthPolicies []AuthPolicyRow `json:"auth_policies"`
}

// AuthPolicyRow describes one authentication policy.
type AuthPolicyRow struct {
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	Disabled       bool     `json:"disabled"`
	MFARequired    bool     `json:"mfa_required"`
	AllowedFactors []string `json:"allowed_factors,omitempty"`
	DeviceManaged  bool     `json:"device_managed"`
}

// --- Internal-level data ---

// AuditLog holds a window of Directory Insights events.
type AuditLog struct {
	WindowDays       int             `json:"window_days"`
	CountByType      map[string]int  `json:"count_by_type"`
	Events           []AuditEventRow `json:"events,omitempty"`
	Truncated        bool            `json:"truncated,omitempty"`
	TruncatedDropped int             `json:"truncated_dropped,omitempty"`
}

// AuditEventRow describes one audit event.
type AuditEventRow struct {
	EventType string `json:"event_type"`
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor,omitempty"`
}
