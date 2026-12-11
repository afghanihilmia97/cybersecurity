function resolveApiBase(): string {
  const configured = (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_URL;
  if (configured !== undefined && configured !== "") return configured;
  if (
    typeof window !== "undefined" &&
    !["localhost", "127.0.0.1", "::1"].includes(window.location.hostname)
  ) {
    // On Vercel or any cloud host, frontend and /api share the same origin.
    return "";
  }
  return "http://127.0.0.1:8000";
}

export const API_BASE = resolveApiBase();

const API_KEY_STORAGE = "ai_security_api_key";
const SESSION_TOKEN_STORAGE = "ai_security_session_token";

export function getStoredApiKey(): string {
  try {
    return sessionStorage.getItem(API_KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setStoredApiKey(value: string): void {
  try {
    if (value.trim()) {
      sessionStorage.setItem(API_KEY_STORAGE, value.trim());
    } else {
      sessionStorage.removeItem(API_KEY_STORAGE);
    }
  } catch {
    // Ignore storage errors in restricted browsing modes.
  }
}

export function getSessionToken(): string {
  try {
    return sessionStorage.getItem(SESSION_TOKEN_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setSessionToken(value: string): void {
  try {
    if (value.trim()) {
      sessionStorage.setItem(SESSION_TOKEN_STORAGE, value.trim());
    } else {
      sessionStorage.removeItem(SESSION_TOKEN_STORAGE);
    }
  } catch {
    // Ignore storage errors in restricted browsing modes.
  }
}

export interface NetworkSnapshot {
  id: number;
  ssid: string | null;
  bssid: string | null;
  local_ip: string | null;
  subnet_mask: string | null;
  gateway: string | null;
  gateway_mac: string | null;
  dns: string | null;
  interface_name: string | null;
  status: string;
  network_type: string | null;
  connection_type: string | null;
  authentication: string | null;
  cipher: string | null;
  signal: string | null;
  changed_at: string;
  last_seen: string | null;
}

export interface Overview {
  network: NetworkSnapshot | null;
  agent_last_seen: string | null;
  agent_status: "ONLINE" | "STALE" | "OFFLINE";
  agent_age_seconds: number | null;
  total_devices: number;
  online_devices: number;
  offline_devices: number;
  new_devices: number;
  unknown_devices: number;
  total_websites: number;
  websites_online: number;
  websites_down: number;
  vulnerabilities: number;
  critical_findings: number;
  average_security_score: number | null;
  open_alerts: number;
  high_alerts: number;
}

export interface OpenPort {
  port: number;
  service: string;
  risk: "High" | "Medium" | "Low" | "Info";
}

export interface HostListeningPort {
  ip: string;
  port: number;
  pid: number | null;
  process: string;
  service: string;
  exposed: boolean;
  risk: "High" | "Medium" | "Low" | "Info";
}

export interface HostOutboundConnection {
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  pid: number | null;
  process: string;
  is_private: boolean;
  risk: "High" | "Medium" | "Low" | "Info";
  threat?: {
    malicious: boolean;
    source: string | null;
    reason: string | null;
  };
}

export interface NodeInfo {
  node_name: string;
  last_seen: string | null;
  status: string;
  ssid: string | null;
  gateway: string | null;
  local_ip: string | null;
  device_count: number;
}

export interface AnomalyItem {
  severity: "High" | "Medium" | "Low" | "Info";
  category: string;
  title: string;
  detail: string;
}

export interface AnomalyReport {
  evaluated_at: string;
  total_devices: number;
  anomaly_count: number;
  anomalies: AnomalyItem[];
}

export interface ThreatIntelStatus {
  updated_at: string | null;
  ip_count: number;
  cidr_count: number;
  sources: string[];
}

export interface FirewallBlock {
  id: number;
  ip: string;
  reason: string | null;
  rule_name: string;
  applied: number;
  created_at: string;
}

export interface WebshellScanResult {
  domain: string;
  scanned_count: number;
  suspicious_count: number;
  suspicious: Array<{ path: string; severity: string; reason: string }>;
  new_files: string[];
  modified_files: string[];
  baseline_initialized: boolean;
}

export interface HostAuditCheck {
  id: string;
  title: string;
  status: "PASS" | "WARN" | "FAIL" | "INFO";
  detail: string;
  recommendation?: string;
}

export interface HostStartupEntry {
  scope: string;
  name: string;
  command: string;
  suspicious: boolean;
}

export interface HostAuditReport {
  audited_at: string;
  score: number;
  checks: HostAuditCheck[];
  startup_entries: HostStartupEntry[];
  suspicious_startup_count: number;
}

export interface IncidentCase {
  id: number;
  title: string;
  severity: "Info" | "Low" | "Medium" | "High";
  status: "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED";
  summary: string | null;
  notes: string | null;
  alert_ids: number[];
  created_by: string;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
}

export interface LiveSocEvent {
  id: number;
  type: string;
  severity: string;
  title: string;
  detail: string;
  timestamp: string;
}

export interface AuthStatus {
  auth_enabled: boolean;
  authenticated: boolean;
  user: { username: string; role: "admin" | "viewer" } | null;
}

export interface UserAccount {
  id: number;
  username: string;
  role: "admin" | "viewer";
  created_at: string;
}

export interface AuditLogEntry {
  id: number;
  actor: string;
  action: string;
  target: string | null;
  detail: string | null;
  created_at: string;
}

export interface MitreMatrixReport {
  tactics_count: number;
  matrix: Array<{
    tactic: string;
    techniques: Array<{
      technique_id: string;
      technique: string;
      count: number;
      high: number;
    }>;
  }>;
}

export interface ComplianceScorecard {
  overall_score: number;
  nist_csf_2: Array<{
    function: string;
    score: number;
    detail: string;
  }>;
}

export interface CanaryStatus {
  total: number;
  tampered: number;
  files: Array<{ id?: number; file_path: string; status: string }>;
}

export interface HoneypotStatus {
  running: boolean;
  port: number;
  hit_count: number;
  recent_hits: Array<{ ip: string; remote_port: number; honeypot_port: number; timestamp: string }>;
}

export interface WindowsEventsReport {
  supported: boolean;
  events: Array<{ event_id: number; label: string; severity: string; message: string }>;
  note: string | null;
}

export interface DnsCacheReport {
  total_domains: number;
  flagged: Array<{ domain: string; severity: string; reason: string }>;
  domains: string[];
}

export interface UsbGuardReport {
  total: number;
  untrusted_count: number;
  devices: Array<{ instance_id: string; name: string; manufacturer: string; trusted: boolean }>;
}

export interface SuspiciousProcessReport {
  count: number;
  processes: Array<{ pid: number; process: string; parent: string; exe: string; severity: string; reason: string }>;
}

export interface WebsiteDiffReport {
  has_diff: boolean;
  message?: string;
  score_delta?: number;
  vulnerability_delta?: number;
  latency_delta_ms?: number | null;
  status_changed?: boolean;
}

export interface TyposquatReport {
  domain: string;
  checked: number;
  live_lookalikes: Array<{ domain: string; ips: string[] }>;
}

export interface TechCveReport {
  domain: string;
  technologies: Array<{
    name: string;
    ecosystem: string;
    version: string;
    cves: Array<{ id: string; summary: string }>;
  }>;
}

export interface BreachCheckEntry {
  id?: number;
  email: string;
  status: "CLEAN" | "BREACHED" | "ERROR";
  breach_count: number;
  breaches: string[];
  checked_at?: string;
  error?: string | null;
}

export interface CtWatchResult {
  domain: string;
  total_subdomains: number;
  new_subdomains: string[];
  baseline_initialized: boolean;
}

export interface Device {
  id: number;
  ip: string | null;
  mac: string;
  hostname: string | null;
  vendor: string | null;
  device_type: string;
  status: string;
  ssid: string | null;
  bssid: string | null;
  custom_name: string | null;
  trusted: number;
  blocked: number;
  open_ports: OpenPort[];
  first_seen: string;
  last_seen: string;
}

export interface RouterBlockResult {
  ok: boolean;
  device: Device;
  gateway: string | null;
  mode: string;
  applied_on_router: boolean;
  message: string;
}

export interface DeviceHistoryEntry {
  id: number;
  device_id: number;
  event_type: string;
  old_value: string | null;
  new_value: string | null;
  created_at: string;
}

export interface NetworkHistoryEntry {
  id: number;
  ssid: string | null;
  bssid: string | null;
  local_ip: string | null;
  gateway: string | null;
  gateway_mac: string | null;
  dns: string | null;
  status: string | null;
  authentication: string | null;
  cipher: string | null;
  interface_name: string | null;
  event_type: string | null;
  changed_at: string;
}

export interface Website {
  id: number;
  domain: string;
  status: string;
  ssl_status: string;
  ssl_grade: string | null;
  tls_version: string | null;
  ssl_cipher: string | null;
  ssl_issuer: string | null;
  ssl_expires_at: string | null;
  domain_expires_at: string | null;
  http_status: number | null;
  response_time_ms: number | null;
  security_score: number | null;
  vulnerability_count: number;
  last_scan: string | null;
  monitoring_status: "ACTIVE" | "PAUSED";
  last_error: string | null;
}

export interface WebsiteFinding {
  id: number;
  website_id: number;
  category: string;
  title: string;
  description: string;
  severity: "High" | "Medium" | "Low" | "Info";
  recommendation: string;
  evidence: string | null;
  detected_at: string;
}

export interface WebsiteScanHistoryEntry {
  id: number;
  website_id: number;
  status: string;
  http_status: number | null;
  response_time_ms: number | null;
  ssl_status: string | null;
  security_score: number | null;
  vulnerability_count: number;
  scanned_at: string;
}

export interface SubdomainResult {
  domain: string;
  subdomains: string[];
  count: number;
}

export type DnsRecords = Record<string, string[]>;

export interface SecurityAlert {
  id: number;
  category: string;
  severity: "High" | "Medium" | "Low" | "Info";
  title: string;
  message: string | null;
  acknowledged: number;
  created_at: string;
  acknowledged_at: string | null;
}

export interface RemediationPlan {
  id: number;
  finding_id: number | null;
  website_id: number | null;
  finding_title: string | null;
  change_plan: string;
  status: "PROPOSED" | "APPROVED" | "VERIFIED" | "REJECTED";
  approved_at: string | null;
  verified_at: string | null;
  created_at: string;
}

export interface AppSettings {
  monitoring_enabled: string;
  notifications_enabled: string;
  port_scan_enabled: string;
  weekly_digest_enabled: string;
  soar_auto_incident_high: string;
  soar_auto_firewall_c2: string;
  telegram_bot_enabled: string;
  cloud_sync_enabled: string;
  cloud_device_sharing: string;
  cloud_configured: boolean;
  notify_min_severity: "Info" | "Low" | "Medium" | "High";
  telegram_configured: boolean;
  telegram_chat_id: string;
  webhook_configured: boolean;
  webhook_url: string;
  llm_configured: boolean;
  llm_api_url: string;
  llm_model: string;
  router_type: "manual" | "mikrotik" | "openwrt";
  router_host: string;
  router_user: string;
  router_configured: boolean;
  offline_after_minutes: number;
  website_scan_minutes: number;
  retention_days: number;
}

export interface AiRemediationDraft {
  domain: string;
  finding_title: string;
  risk_summary: string;
  steps: string[];
  config_snippet: string;
  change_plan: string;
  source: "llm" | "rule-engine";
}

export interface AiAlertExplanation {
  alert_id: number;
  plain_summary: string;
  impact: string;
  immediate_actions: string[];
  source: "llm" | "rule-engine";
}

export interface AiPostureSummary {
  summary: string;
  anomalies: string[];
  priorities: string[];
  source: "llm" | "rule-engine";
}

export interface AutostartStatus {
  supported: boolean;
  enabled: boolean;
}

export type FixTarget = "htaccess" | "nginx" | "wordpress";

export interface WebsiteFixBundle {
  domain: string;
  target: FixTarget;
  filename: string;
  applied_rules: string[];
  manual_items: Array<{
    title: string;
    category: string;
    severity: string;
    recommendation: string;
  }>;
  content: string;
}

export interface ApplyFixPayload {
  protocol: "ftps" | "ftp" | "sftp";
  host: string;
  port: number;
  username: string;
  password: string;
  remote_path: string;
  auto_rollback: boolean;
}

export interface ApplyFixResult {
  ok: boolean;
  rolled_back: boolean;
  backup_path: string;
  applied_rules: string[];
  score_before: number | null;
  score_after: number | null;
  http_status: number | null;
  remaining_findings: number | null;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const key = getStoredApiKey();
  if (key) {
    headers.set("X-API-Key", key);
  }
  const token = getSessionToken();
  if (token) {
    headers.set("X-Session-Token", token);
  }
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!response.ok) {
    let detail = `Permintaan gagal (HTTP ${response.status})`;
    try {
      const body = await response.json();
      if (body?.detail) {
        detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // Keep HTTP status fallback.
    }
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

function authQuerySuffix(prefix: "?" | "&" = "?"): string {
  const parts: string[] = [];
  const key = getStoredApiKey();
  const token = getSessionToken();
  if (key) parts.push(`key=${encodeURIComponent(key)}`);
  if (token) parts.push(`token=${encodeURIComponent(token)}`);
  return parts.length ? `${prefix}${parts.join("&")}` : "";
}

export function reportUrl(
  kind: "network" | "websites" | "alerts",
  format: "json" | "csv" | "pdf"
): string {
  return `${API_BASE}/api/reports/${kind}.${format}${authQuerySuffix("?")}`;
}

export function executiveReportUrl(): string {
  return `${API_BASE}/api/reports/executive.pdf${authQuerySuffix("?")}`;
}

export function incidentExportUrl(id: number): string {
  return `${API_BASE}/api/incidents/${id}/export${authQuerySuffix("?")}`;
}

export function eventsStreamUrl(): string {
  return `${API_BASE}/api/events/stream${authQuerySuffix("?")}`;
}

export function siemReportUrl(format: "sarif" | "cef"): string {
  return `${API_BASE}/api/reports/siem.${format}${authQuerySuffix("?")}`;
}

export function securityBadgeUrl(domain: string): string {
  return `${API_BASE}/api/badge/${encodeURIComponent(domain)}.svg`;
}

export function publicStatusUrl(domain: string): string {
  return `${API_BASE}/api/status/${encodeURIComponent(domain)}`;
}

export const sendWeeklyDigest = () =>
  request<{ ok: boolean; telegram: boolean | null; webhook: boolean | null; digest: string }>(
    "/api/reports/send-digest",
    { method: "POST" }
  );

export const getHealth = () => request<{ ok: boolean; auth_required: boolean }>("/api/health");
export const getNodes = () => request<NodeInfo[]>("/api/nodes");
export const getAnomalies = (node?: string) =>
  request<AnomalyReport>(node ? `/api/anomalies?node=${encodeURIComponent(node)}` : "/api/anomalies");
export const getOverview = (node?: string) =>
  request<Overview>(node ? `/api/overview?node=${encodeURIComponent(node)}` : "/api/overview");
export const triggerNetworkScan = (scanPorts = false) =>
  request<{ ok: boolean; status: string; devices_recorded: number }>(
    `/api/network/scan-now?scan_ports=${scanPorts ? "true" : "false"}`,
    { method: "POST" }
  );
export const getHostPorts = () => request<HostListeningPort[]>("/api/host/ports");
export const getHostConnections = () => request<HostOutboundConnection[]>("/api/host/connections");
export const getThreatIntelStatus = () => request<ThreatIntelStatus>("/api/threat-intel/status");
export const refreshThreatIntel = () =>
  request<ThreatIntelStatus>("/api/threat-intel/refresh", { method: "POST" });
export const getFirewallBlocks = () => request<FirewallBlock[]>("/api/host/firewall");
export const blockHostIp = (ip: string, reason: string) =>
  request<{ ok: boolean; block: FirewallBlock; error: string | null }>("/api/host/firewall/block", {
    method: "POST",
    body: JSON.stringify({ ip, reason }),
  });
export const unblockHostIp = (id: number) =>
  request<{ ok: boolean; ip: string }>(`/api/host/firewall/${id}`, { method: "DELETE" });

export const getDevices = (node?: string) =>
  request<Device[]>(node ? `/api/devices?node=${encodeURIComponent(node)}` : "/api/devices");
export const updateDevice = (
  id: number,
  patch: { custom_name?: string; trusted?: boolean; blocked?: boolean }
) => request<Device>(`/api/devices/${id}`, { method: "PATCH", body: JSON.stringify(patch) });
export const blockDevice = (id: number) =>
  request<RouterBlockResult>(`/api/devices/${id}/block`, { method: "POST" });
export const unblockDevice = (id: number) =>
  request<RouterBlockResult>(`/api/devices/${id}/unblock`, { method: "POST" });
export const deleteDevice = (id: number) =>
  request<{ ok: boolean }>(`/api/devices/${id}`, { method: "DELETE" });
export const getDeviceHistory = (id: number) =>
  request<DeviceHistoryEntry[]>(`/api/devices/${id}/history`);
export const scanDevicePorts = (id: number) =>
  request<{ device_id: number; ip: string; open_ports: OpenPort[] }>(
    `/api/devices/${id}/scan-ports`,
    { method: "POST" }
  );
export const reconcileDevices = () =>
  request<{ offline_devices_updated: number }>("/api/devices/reconcile", { method: "POST" });

export const getNetworkHistory = () => request<NetworkHistoryEntry[]>("/api/networks/history");

export const getWebsites = () => request<Website[]>("/api/websites");
export const addWebsite = (domain: string) =>
  request<{ id: number; domain: string; ok: boolean }>("/api/websites", {
    method: "POST",
    body: JSON.stringify({ domain }),
  });
export const updateWebsite = (id: number, monitoring_status: "ACTIVE" | "PAUSED") =>
  request<{ ok: boolean }>(`/api/websites/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ monitoring_status }),
  });
export const deleteWebsite = (id: number) =>
  request<{ ok: boolean }>(`/api/websites/${id}`, { method: "DELETE" });
export const scanWebsite = (id: number) =>
  request<unknown>(`/api/websites/${id}/scan`, { method: "POST" });
export const getWebsiteFindings = (id: number) =>
  request<WebsiteFinding[]>(`/api/websites/${id}/findings`);
export const getWebsiteHistory = (id: number) =>
  request<WebsiteScanHistoryEntry[]>(`/api/websites/${id}/history`);
export const getWebsiteDns = (id: number) => request<DnsRecords>(`/api/websites/${id}/dns`);
export const getWebsiteSubdomains = (id: number) =>
  request<SubdomainResult>(`/api/websites/${id}/subdomains`);
export const getWebsiteFixBundle = (id: number, target: FixTarget) =>
  request<WebsiteFixBundle>(`/api/websites/${id}/fix-bundle?target=${target}`);
export function websiteFixDownloadUrl(id: number, target: FixTarget): string {
  const key = getStoredApiKey();
  const suffix = key ? `&key=${encodeURIComponent(key)}` : "";
  return `${API_BASE}/api/websites/${id}/fix-bundle/download?target=${target}${suffix}`;
}
export const applyWebsiteFix = (id: number, payload: ApplyFixPayload) =>
  request<ApplyFixResult>(`/api/websites/${id}/apply-fix`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
export const scanWebsiteWebshells = (
  id: number,
  payload: {
    protocol: "ftps" | "ftp" | "sftp";
    host: string;
    port: number;
    username: string;
    password: string;
    root_path: string;
  }
) =>
  request<WebshellScanResult>(`/api/websites/${id}/scan-webshells`, {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const getAlerts = (status: "all" | "open" = "all") =>
  request<SecurityAlert[]>(`/api/alerts?status=${status}`);
export const acknowledgeAlert = (id: number) =>
  request<{ ok: boolean }>(`/api/alerts/${id}/acknowledge`, { method: "POST" });
export const acknowledgeAllAlerts = () =>
  request<{ acknowledged: number }>("/api/alerts/acknowledge-all", { method: "POST" });

export const getRemediationPlans = () => request<RemediationPlan[]>("/api/remediation/plans");
export const createRemediationPlan = (finding_id: number, change_plan: string) =>
  request<{ id: number; status: string }>("/api/remediation/plans", {
    method: "POST",
    body: JSON.stringify({ finding_id, change_plan }),
  });
export const approveRemediationPlan = (id: number) =>
  request<{ status: string }>(`/api/remediation/plans/${id}/approve`, { method: "POST" });
export const rejectRemediationPlan = (id: number) =>
  request<{ status: string }>(`/api/remediation/plans/${id}/reject`, { method: "POST" });
export const verifyRemediationPlan = (id: number) =>
  request<{ status: string }>(`/api/remediation/plans/${id}/verify`, { method: "POST" });

export const getAiSummary = () => request<AiPostureSummary>("/api/ai/summary");
export const getAiRemediationDraft = (finding_id: number) =>
  request<AiRemediationDraft>("/api/ai/remediation-draft", {
    method: "POST",
    body: JSON.stringify({ finding_id }),
  });
export const getAiAlertExplanation = (alert_id: number) =>
  request<AiAlertExplanation>("/api/ai/explain-alert", {
    method: "POST",
    body: JSON.stringify({ alert_id }),
  });

export const getSettings = () => request<AppSettings>("/api/settings");
export const updateSetting = (key: string, value: string) =>
  request<{ key: string; value: string }>(`/api/settings/${key}`, {
    method: "PUT",
    body: JSON.stringify({ value }),
  });
export const testNotifications = () =>
  request<{ desktop: boolean; telegram: boolean | null; webhook: boolean | null }>(
    "/api/notifications/test",
    { method: "POST" }
  );
export const getAutostart = () => request<AutostartStatus>("/api/system/autostart");
export const setAutostart = (enabled: boolean) =>
  request<AutostartStatus>("/api/system/autostart", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
export const syncCloud = () =>
  request<{ sent: number; failed: number }>("/api/cloud/sync", { method: "POST" });
export const createBackup = () =>
  request<{ backup_path: string }>("/api/maintenance/backup", { method: "POST" });
export const purgeOldData = (days: number) =>
  request<Record<string, number>>(`/api/maintenance/purge?days=${days}`, { method: "POST" });

export const getHostAudit = () => request<HostAuditReport>("/api/host/audit");
export const getIncidents = () => request<IncidentCase[]>("/api/incidents");
export const createIncident = (payload: {
  title: string;
  severity: "Info" | "Low" | "Medium" | "High";
  summary?: string;
  notes?: string;
  alert_ids?: number[];
}) =>
  request<IncidentCase>("/api/incidents", {
    method: "POST",
    body: JSON.stringify(payload),
  });
export const updateIncident = (
  id: number,
  patch: {
    status?: "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED";
    severity?: "Info" | "Low" | "Medium" | "High";
    notes?: string;
  }
) =>
  request<IncidentCase>(`/api/incidents/${id}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
export const getRecentEvents = () => request<LiveSocEvent[]>("/api/events/recent");

export const getAuthStatus = () => request<AuthStatus>("/api/auth/status");
export const setupAdmin = (username: string, password: string) =>
  request<{ token: string; username: string; role: "admin" | "viewer" }>("/api/auth/setup", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
export const loginUser = (username: string, password: string) =>
  request<{ token: string; username: string; role: "admin" | "viewer" }>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
export const logoutUser = () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" });
export const getUsers = () => request<UserAccount[]>("/api/auth/users");
export const createUser = (username: string, password: string, role: "admin" | "viewer") =>
  request<UserAccount>("/api/auth/users", {
    method: "POST",
    body: JSON.stringify({ username, password, role }),
  });
export const deleteUser = (id: number) =>
  request<{ ok: boolean }>(`/api/auth/users/${id}`, { method: "DELETE" });
export const getAuditLogs = () => request<AuditLogEntry[]>("/api/audit-logs");
export const verifyAuditLogs = () =>
  request<{ valid: boolean; checked_entries: number; broken_ids: number[] }>("/api/audit-logs/verify");

export const getMitreMatrix = () => request<MitreMatrixReport>("/api/mitre/matrix");
export const getComplianceScorecard = () => request<ComplianceScorecard>("/api/compliance/scorecard");

export const deployCanary = () => request<{ files: Array<{ file_path: string; status: string }> }>("/api/defense/canary/deploy", { method: "POST" });
export const checkCanary = () => request<CanaryStatus>("/api/defense/canary/check");
export const getHoneypot = () => request<HoneypotStatus>("/api/defense/honeypot");
export const startHoneypot = (port = 2323) =>
  request<HoneypotStatus>(`/api/defense/honeypot/start?port=${port}`, { method: "POST" });
export const stopHoneypot = () => request<HoneypotStatus>("/api/defense/honeypot/stop", { method: "POST" });
export const getWindowsEvents = () => request<WindowsEventsReport>("/api/defense/events");
export const getDnsCache = () => request<DnsCacheReport>("/api/defense/dns-cache");
export const getUsbDevices = () => request<UsbGuardReport>("/api/defense/usb");
export const trustUsbDevice = (instance_id: string, name: string, manufacturer: string) =>
  request<{ ok: boolean }>("/api/defense/usb/trust", {
    method: "POST",
    body: JSON.stringify({ instance_id, name, manufacturer }),
  });
export const getSuspiciousProcesses = () => request<SuspiciousProcessReport>("/api/defense/processes");

export const getWebsiteDiff = (id: number) => request<WebsiteDiffReport>(`/api/websites/${id}/diff`);
export const getWebsiteTyposquat = (id: number) => request<TyposquatReport>(`/api/websites/${id}/typosquat`);
export const getWebsiteCves = (id: number) => request<TechCveReport>(`/api/websites/${id}/cves`);
export const runWebsiteCtWatch = (id: number) =>
  request<CtWatchResult>(`/api/websites/${id}/ct-watch`, { method: "POST" });

export const askAiAnalyst = (question: string) =>
  request<{ answer: string; source: "llm" | "rule-engine" }>("/api/ai/chat", {
    method: "POST",
    body: JSON.stringify({ question }),
  });

export const getBreachHistory = () => request<BreachCheckEntry[]>("/api/breach/history");
export const checkEmailBreach = (email: string) =>
  request<BreachCheckEntry>("/api/breach/check", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
