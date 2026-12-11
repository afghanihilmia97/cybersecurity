import { FormEvent, useEffect, useRef, useState } from "react";
import {
  acknowledgeAlert,
  acknowledgeAllAlerts,
  addWebsite,
  AiAlertExplanation,
  AiPostureSummary,
  AnomalyReport,
  applyWebsiteFix,
  AppSettings,
  approveRemediationPlan,
  askAiAnalyst,
  AuditLogEntry,
  AuthStatus,
  AutostartStatus,
  blockDevice,
  blockHostIp,
  BreachCheckEntry,
  CanaryStatus,
  checkCanary,
  checkEmailBreach,
  ComplianceScorecard,
  createBackup,
  createIncident,
  createRemediationPlan,
  createUser,
  CtWatchResult,
  deleteDevice,
  deleteUser,
  deleteWebsite,
  deployCanary,
  Device,
  DeviceHistoryEntry,
  DnsCacheReport,
  DnsRecords,
  eventsStreamUrl,
  executiveReportUrl,
  FirewallBlock,
  FixTarget,
  getAiAlertExplanation,
  getAiRemediationDraft,
  getAiSummary,
  getAlerts,
  getAnomalies,
  getAuditLogs,
  getAuthStatus,
  getAutostart,
  getBreachHistory,
  getComplianceScorecard,
  getDeviceHistory,
  getDevices,
  getDnsCache,
  getFirewallBlocks,
  getHoneypot,
  getHostAudit,
  getHostConnections,
  getHostPorts,
  getIncidents,
  getMitreMatrix,
  getNetworkHistory,
  getNodes,
  getOverview,
  getRecentEvents,
  getRemediationPlans,
  getSettings,
  getStoredApiKey,
  getSuspiciousProcesses,
  getThreatIntelStatus,
  getUsbDevices,
  getUsers,
  getWebsiteCves,
  getWebsiteDiff,
  getWebsiteDns,
  getWebsiteFindings,
  getWebsiteFixBundle,
  getWebsiteHistory,
  getWebsites,
  getWebsiteSubdomains,
  getWebsiteTyposquat,
  getWindowsEvents,
  HoneypotStatus,
  HostAuditReport,
  HostListeningPort,
  HostOutboundConnection,
  IncidentCase,
  incidentExportUrl,
  LiveSocEvent,
  loginUser,
  logoutUser,
  MitreMatrixReport,
  NetworkHistoryEntry,
  NodeInfo,
  Overview,
  publicStatusUrl,
  purgeOldData,
  reconcileDevices,
  refreshThreatIntel,
  rejectRemediationPlan,
  RemediationPlan,
  reportUrl,
  runWebsiteCtWatch,
  scanDevicePorts,
  scanWebsite,
  scanWebsiteWebshells,
  SecurityAlert,
  securityBadgeUrl,
  sendWeeklyDigest,
  setAutostart,
  setSessionToken,
  setStoredApiKey,
  setupAdmin,
  siemReportUrl,
  startHoneypot,
  stopHoneypot,
  SubdomainResult,
  SuspiciousProcessReport,
  syncCloud,
  TechCveReport,
  testNotifications,
  ThreatIntelStatus,
  triggerNetworkScan,
  trustUsbDevice,
  TyposquatReport,
  unblockDevice,
  unblockHostIp,
  updateDevice,
  updateIncident,
  updateSetting,
  updateWebsite,
  UsbGuardReport,
  UserAccount,
  verifyAuditLogs,
  verifyRemediationPlan,
  Website,
  WebsiteDiffReport,
  WebsiteFinding,
  WebsiteFixBundle,
  websiteFixDownloadUrl,
  WebsiteScanHistoryEntry,
  WebshellScanResult,
  WindowsEventsReport,
} from "./services/api";

type ViewId = "overview" | "network" | "devices" | "websites" | "alerts" | "defense" | "settings";

interface NavItem {
  id: ViewId;
  code: string;
  label: string;
  group: "Jaringan" | "Website" | "Operasi";
}

const NAV_ITEMS: NavItem[] = [
  { id: "overview", code: "RK", label: "Ringkasan", group: "Jaringan" },
  { id: "network", code: "JR", label: "Jaringan & Riwayat", group: "Jaringan" },
  { id: "devices", code: "PR", label: "Perangkat", group: "Jaringan" },
  { id: "websites", code: "WB", label: "Website & Temuan", group: "Website" },
  { id: "alerts", code: "AL", label: "Peringatan & Incident", group: "Operasi" },
  { id: "defense", code: "DF", label: "Pertahanan & SOC", group: "Operasi" },
  { id: "settings", code: "LP", label: "Laporan & Pengaturan", group: "Operasi" },
];

const GROUPS: Array<NavItem["group"]> = ["Jaringan", "Website", "Operasi"];

function formatLocalTime(raw: string | null | undefined): string {
  if (!raw) return "Belum pernah";
  const normalized = raw.includes("T") ? raw : `${raw.replace(" ", "T")}Z`;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) return raw;
  return parsed.toLocaleString("id-ID", {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function severityTagClass(severity: string): string {
  if (severity === "High") return "tag tag-high";
  if (severity === "Medium") return "tag tag-warn";
  if (severity === "Low") return "tag";
  return "tag tag-good";
}

function initialTheme(): "dark" | "light" {
  try {
    const saved = localStorage.getItem("ai_security_theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore storage error.
  }
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export default function App() {
  const [view, setView] = useState<ViewId>("overview");
  const [theme, setTheme] = useState<"dark" | "light">(initialTheme);
  const [railCollapsed, setRailCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [overview, setOverview] = useState<Overview | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [networkHistory, setNetworkHistory] = useState<NetworkHistoryEntry[]>([]);
  const [websites, setWebsites] = useState<Website[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [plans, setPlans] = useState<RemediationPlan[]>([]);
  const [settings, setSettings] = useState<AppSettings | null>(null);

  const [deviceFilter, setDeviceFilter] = useState<"all" | "online" | "untrusted" | "blocked" | "offline">("all");
  const [blockModalDevice, setBlockModalDevice] = useState<Device | null>(null);
  const [blockingDeviceId, setBlockingDeviceId] = useState<number | null>(null);
  const [deviceQuery, setDeviceQuery] = useState("");
  const [editingDeviceId, setEditingDeviceId] = useState<number | null>(null);
  const [customNameDraft, setCustomNameDraft] = useState("");
  const [historyDevice, setHistoryDevice] = useState<Device | null>(null);
  const [deviceHistoryRows, setDeviceHistoryRows] = useState<DeviceHistoryEntry[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const [domainInput, setDomainInput] = useState("");
  const [selectedWebsiteId, setSelectedWebsiteId] = useState<number | null>(null);
  const [findings, setFindings] = useState<WebsiteFinding[]>([]);
  const [dnsRecords, setDnsRecords] = useState<DnsRecords | null>(null);
  const [dnsLoading, setDnsLoading] = useState(false);
  const [scanningId, setScanningId] = useState<number | null>(null);
  const [planFinding, setPlanFinding] = useState<WebsiteFinding | null>(null);
  const [planText, setPlanText] = useState("");

  const [alertFilter, setAlertFilter] = useState<"open" | "all">("open");

  const [apiKeyDraft, setApiKeyDraft] = useState(getStoredApiKey);
  const [purgeDays, setPurgeDays] = useState(30);

  const [scanningNetwork, setScanningNetwork] = useState(false);
  const [portScanningDeviceId, setPortScanningDeviceId] = useState<number | null>(null);
  const [hostPorts, setHostPorts] = useState<HostListeningPort[]>([]);
  const [hostPortsLoading, setHostPortsLoading] = useState(false);
  const [siteHistory, setSiteHistory] = useState<WebsiteScanHistoryEntry[]>([]);
  const [aiSummary, setAiSummary] = useState<AiPostureSummary | null>(null);
  const [aiSummaryLoading, setAiSummaryLoading] = useState(false);
  const [draftingFindingId, setDraftingFindingId] = useState<number | null>(null);
  const [alertExplanations, setAlertExplanations] = useState<Record<number, AiAlertExplanation>>({});
  const [explainingAlertId, setExplainingAlertId] = useState<number | null>(null);

  const [notifyMinDraft, setNotifyMinDraft] = useState<"Info" | "Low" | "Medium" | "High">("Medium");
  const [tgTokenDraft, setTgTokenDraft] = useState("");
  const [tgChatDraft, setTgChatDraft] = useState("");
  const [webhookDraft, setWebhookDraft] = useState("");
  const [scanMinDraft, setScanMinDraft] = useState(15);
  const [offlineMinDraft, setOfflineMinDraft] = useState(5);
  const [llmUrlDraft, setLlmUrlDraft] = useState("");
  const [llmModelDraft, setLlmModelDraft] = useState("");
  const [llmKeyDraft, setLlmKeyDraft] = useState("");
  const [autostart, setAutostartState] = useState<AutostartStatus | null>(null);
  const [testingNotify, setTestingNotify] = useState(false);

  const [fixTarget, setFixTarget] = useState<FixTarget>("htaccess");
  const [fixBundle, setFixBundle] = useState<WebsiteFixBundle | null>(null);
  const [fixBundleLoading, setFixBundleLoading] = useState(false);
  const [ftpProtocol, setFtpProtocol] = useState<"ftps" | "ftp" | "sftp">("ftps");
  const [ftpHost, setFtpHost] = useState("");
  const [ftpPort, setFtpPort] = useState(21);
  const [ftpUser, setFtpUser] = useState("");
  const [ftpPass, setFtpPass] = useState("");
  const [ftpPath, setFtpPath] = useState("/public_html/.htaccess");
  const [ftpAutoRollback, setFtpAutoRollback] = useState(true);
  const [applyingFix, setApplyingFix] = useState(false);

  const [hostConnections, setHostConnections] = useState<HostOutboundConnection[]>([]);
  const [hostConnsLoading, setHostConnsLoading] = useState(false);
  const [subdomains, setSubdomains] = useState<SubdomainResult | null>(null);
  const [subdomainsLoading, setSubdomainsLoading] = useState(false);
  const [routerTypeDraft, setRouterTypeDraft] = useState<"manual" | "mikrotik" | "openwrt">("manual");
  const [routerHostDraft, setRouterHostDraft] = useState("");
  const [routerUserDraft, setRouterUserDraft] = useState("");
  const [routerPassDraft, setRouterPassDraft] = useState("");
  const [sendingDigest, setSendingDigest] = useState(false);

  const [nodes, setNodes] = useState<NodeInfo[]>([]);
  const [selectedNode, setSelectedNode] = useState<string>("");
  const [anomalies, setAnomalies] = useState<AnomalyReport | null>(null);
  const [threatStatus, setThreatStatus] = useState<ThreatIntelStatus | null>(null);
  const [refreshingThreat, setRefreshingThreat] = useState(false);
  const [firewallBlocks, setFirewallBlocks] = useState<FirewallBlock[]>([]);
  const [selectedTopoDevice, setSelectedTopoDevice] = useState<Device | null>(null);
  const [webshellResult, setWebshellResult] = useState<WebshellScanResult | null>(null);
  const [scanningWebshells, setScanningWebshells] = useState(false);

  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [loginUserDraft, setLoginUserDraft] = useState("");
  const [loginPassDraft, setLoginPassDraft] = useState("");
  const [hostAudit, setHostAudit] = useState<HostAuditReport | null>(null);
  const [hostAuditLoading, setHostAuditLoading] = useState(false);
  const [incidents, setIncidents] = useState<IncidentCase[]>([]);
  const [liveEvents, setLiveEvents] = useState<LiveSocEvent[]>([]);
  const [sseConnected, setSseConnected] = useState(false);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [newUserDraft, setNewUserDraft] = useState("");
  const [newPassDraft, setNewPassDraft] = useState("");
  const [newRoleDraft, setNewRoleDraft] = useState<"admin" | "viewer">("viewer");

  const [mitre, setMitre] = useState<MitreMatrixReport | null>(null);
  const [compliance, setCompliance] = useState<ComplianceScorecard | null>(null);
  const [canary, setCanary] = useState<CanaryStatus | null>(null);
  const [honeypot, setHoneypot] = useState<HoneypotStatus | null>(null);
  const [winEvents, setWinEvents] = useState<WindowsEventsReport | null>(null);
  const [dnsCache, setDnsCache] = useState<DnsCacheReport | null>(null);
  const [usbGuard, setUsbGuard] = useState<UsbGuardReport | null>(null);
  const [suspProcs, setSuspProcs] = useState<SuspiciousProcessReport | null>(null);
  const [siteDiff, setSiteDiff] = useState<WebsiteDiffReport | null>(null);
  const [typosquat, setTyposquat] = useState<TyposquatReport | null>(null);
  const [techCves, setTechCves] = useState<TechCveReport | null>(null);
  const [brandLoading, setBrandLoading] = useState(false);

  const [chatQuestion, setChatQuestion] = useState("");
  const [chatHistory, setChatHistory] = useState<
    Array<{ q: string; a: string; source: string }>
  >([]);
  const [chatLoading, setChatLoading] = useState(false);
  const [breachEmail, setBreachEmail] = useState("");
  const [breachHistory, setBreachHistory] = useState<BreachCheckEntry[]>([]);
  const [breachLoading, setBreachLoading] = useState(false);
  const [ctWatch, setCtWatch] = useState<CtWatchResult | null>(null);
  const [ctWatchLoading, setCtWatchLoading] = useState(false);

  const mobileMenuBtnRef = useRef<HTMLButtonElement | null>(null);
  const historyCloseBtnRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem("ai_security_theme", theme);
    } catch {
      // Ignore storage error.
    }
  }, [theme]);

  useEffect(() => {
    const hash = window.location.hash.replace("#", "") as ViewId;
    if (NAV_ITEMS.some((item) => item.id === hash)) {
      setView(hash);
    }
  }, []);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        if (blockModalDevice) {
          setBlockModalDevice(null);
        } else if (historyDevice) {
          setHistoryDevice(null);
        } else if (planFinding) {
          setPlanFinding(null);
        } else if (mobileMenuOpen) {
          setMobileMenuOpen(false);
          mobileMenuBtnRef.current?.focus();
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [blockModalDevice, historyDevice, planFinding, mobileMenuOpen]);

  async function loadAll(showSpinner = false) {
    if (showSpinner) setLoading(true);
    try {
      const auth = await getAuthStatus();
      setAuthStatus(auth);
      if (auth.auth_enabled && !auth.authenticated) {
        setLoading(false);
        return;
      }
      const nodeParam = selectedNode || undefined;
      const [nextOverview, nextDevices, nextWebsites, nextAlerts, nextSettings, nextNodes] =
        await Promise.all([
          getOverview(nodeParam),
          getDevices(nodeParam),
          getWebsites(),
          getAlerts("all"),
          getSettings(),
          getNodes(),
        ]);
      setOverview(nextOverview);
      setDevices(nextDevices);
      setWebsites(nextWebsites);
      setAlerts(nextAlerts);
      setSettings(nextSettings);
      setNodes(nextNodes);
      setPurgeDays(nextSettings.retention_days);
      setNotifyMinDraft(nextSettings.notify_min_severity);
      setTgChatDraft(nextSettings.telegram_chat_id);
      setWebhookDraft(nextSettings.webhook_url);
      setScanMinDraft(nextSettings.website_scan_minutes);
      setOfflineMinDraft(nextSettings.offline_after_minutes);
      setLlmUrlDraft(nextSettings.llm_api_url);
      setLlmModelDraft(nextSettings.llm_model);
      setRouterTypeDraft(nextSettings.router_type);
      setRouterHostDraft(nextSettings.router_host);
      setRouterUserDraft(nextSettings.router_user);
      setError("");

      const activeSiteId =
        selectedWebsiteId && nextWebsites.some((w) => w.id === selectedWebsiteId)
          ? selectedWebsiteId
          : nextWebsites[0]?.id ?? null;
      setSelectedWebsiteId(activeSiteId);

      if (view === "overview") {
        const [summaryData, anomalyData, recentEv] = await Promise.all([
          getAiSummary(),
          getAnomalies(selectedNode || undefined),
          getRecentEvents(),
        ]);
        setAiSummary(summaryData);
        setAnomalies(anomalyData);
        setLiveEvents(recentEv);
      }
      if (view === "network") {
        const [netHist, ports, conns, intel, fw, auditData] = await Promise.all([
          getNetworkHistory(),
          getHostPorts(),
          getHostConnections(),
          getThreatIntelStatus(),
          getFirewallBlocks(),
          getHostAudit(),
        ]);
        setNetworkHistory(netHist);
        setHostPorts(ports);
        setHostConnections(conns);
        setThreatStatus(intel);
        setFirewallBlocks(fw);
        setHostAudit(auditData);
      }
      if (view === "alerts") {
        setIncidents(await getIncidents());
      }
      if (view === "defense") {
        const [m, c, can, hp, ev, dns, usb, pr, bh] = await Promise.all([
          getMitreMatrix(),
          getComplianceScorecard(),
          checkCanary(),
          getHoneypot(),
          getWindowsEvents(),
          getDnsCache(),
          getUsbDevices(),
          getSuspiciousProcesses(),
          getBreachHistory(),
        ]);
        setMitre(m);
        setCompliance(c);
        setCanary(can);
        setHoneypot(hp);
        setWinEvents(ev);
        setDnsCache(dns);
        setUsbGuard(usb);
        setSuspProcs(pr);
        setBreachHistory(bh);
      }
      if (view === "settings") {
        const [auto, userRows, logs] = await Promise.all([
          getAutostart(),
          getUsers(),
          getAuditLogs(),
        ]);
        setAutostartState(auto);
        setUsers(userRows);
        setAuditLogs(logs);
      }
      if (view === "websites") {
        setPlans(await getRemediationPlans());
        if (activeSiteId) {
          const [siteFindings, historyRows] = await Promise.all([
            getWebsiteFindings(activeSiteId),
            getWebsiteHistory(activeSiteId),
          ]);
          setFindings(siteFindings);
          setSiteHistory(historyRows);
        } else {
          setFindings([]);
          setSiteHistory([]);
        }
      }
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : "Tidak dapat terhubung ke server lokal di port 8000."
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll(loading);
    const timer = window.setInterval(() => void loadAll(false), 30_000);
    return () => window.clearInterval(timer);
  }, [view, selectedNode]);

  useEffect(() => {
    if (authStatus?.auth_enabled && !authStatus.authenticated) return;
    let source: EventSource | null = null;
    try {
      source = new EventSource(eventsStreamUrl());
      source.onopen = () => setSseConnected(true);
      source.onerror = () => setSseConnected(false);
      source.addEventListener("soc_event", (evt) => {
        try {
          const parsed = JSON.parse((evt as MessageEvent).data) as LiveSocEvent;
          setLiveEvents((prev) => [parsed, ...prev.filter((e) => e.id !== parsed.id)].slice(0, 30));
        } catch {
          // Ignore malformed event.
        }
      });
    } catch {
      setSseConnected(false);
    }
    return () => {
      source?.close();
      setSseConnected(false);
    };
  }, [authStatus?.authenticated, authStatus?.auth_enabled]);

  useEffect(() => {
    if (view === "websites" && selectedWebsiteId) {
      setDnsRecords(null);
      setSubdomains(null);
      setTyposquat(null);
      setTechCves(null);
      setFixBundleLoading(true);
      void Promise.all([
        getWebsiteFindings(selectedWebsiteId),
        getWebsiteHistory(selectedWebsiteId),
        getWebsiteFixBundle(selectedWebsiteId, fixTarget),
        getWebsiteDiff(selectedWebsiteId),
      ])
        .then(([nextFindings, nextHistory, nextBundle, nextDiff]) => {
          setFindings(nextFindings);
          setSiteHistory(nextHistory);
          setFixBundle(nextBundle);
          setSiteDiff(nextDiff);
          setFtpHost((prev) => prev || nextBundle.domain);
        })
        .catch((err) => setError(err instanceof Error ? err.message : "Gagal memuat temuan."))
        .finally(() => setFixBundleLoading(false));
    }
  }, [selectedWebsiteId, view, fixTarget]);

  function selectView(next: ViewId) {
    setView(next);
    window.location.hash = next;
    setNotice("");
    if (mobileMenuOpen) {
      setMobileMenuOpen(false);
      mobileMenuBtnRef.current?.focus();
    }
  }

  async function handleAddWebsite(event: FormEvent) {
    event.preventDefault();
    if (!domainInput.trim()) return;
    setError("");
    setNotice("");
    try {
      const created = await addWebsite(domainInput.trim());
      setDomainInput("");
      setSelectedWebsiteId(created.id);
      setNotice(`Domain ${created.domain} ditambahkan. Klik Pindai Sekarang untuk mengambil baseline awal.`);
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menambahkan domain.");
    }
  }

  async function handleScanWebsite(website: Website) {
    setScanningId(website.id);
    setError("");
    setNotice("");
    try {
      await scanWebsite(website.id);
      setSelectedWebsiteId(website.id);
      const [updatedFindings, updatedPlans] = await Promise.all([
        getWebsiteFindings(website.id),
        getRemediationPlans(),
      ]);
      setFindings(updatedFindings);
      setPlans(updatedPlans);
      setNotice(`Pemindaian pasif ${website.domain} selesai.`);
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memindai website.");
    } finally {
      setScanningId(null);
    }
  }

  async function handleInspectDns(websiteId: number) {
    setDnsLoading(true);
    setError("");
    try {
      setDnsRecords(await getWebsiteDns(websiteId));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memeriksa catatan DNS.");
    } finally {
      setDnsLoading(false);
    }
  }

  async function openDeviceHistory(device: Device) {
    setHistoryDevice(device);
    setHistoryLoading(true);
    setDeviceHistoryRows([]);
    try {
      setDeviceHistoryRows(await getDeviceHistory(device.id));
      window.setTimeout(() => historyCloseBtnRef.current?.focus(), 20);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memuat riwayat perangkat.");
    } finally {
      setHistoryLoading(false);
    }
  }

  async function saveDeviceLabel(deviceId: number, event: FormEvent) {
    event.preventDefault();
    try {
      await updateDevice(deviceId, { custom_name: customNameDraft });
      setEditingDeviceId(null);
      setNotice("Nama perangkat disimpan.");
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menyimpan nama perangkat.");
    }
  }

  async function toggleDeviceTrust(device: Device) {
    try {
      const nextTrust = device.trusted === 0;
      await updateDevice(device.id, { trusted: nextTrust });
      setNotice(
        nextTrust
          ? `${device.custom_name || device.hostname || device.ip} ditandai sebagai perangkat dikenal.`
          : `Status perangkat dikenal dicabut.`
      );
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memperbarui status perangkat.");
    }
  }

  async function handleCreatePlan(event: FormEvent) {
    event.preventDefault();
    if (!planFinding || planText.trim().length < 10) return;
    try {
      await createRemediationPlan(planFinding.id, planText.trim());
      setPlanFinding(null);
      setPlanText("");
      setPlans(await getRemediationPlans());
      setNotice("Rencana perbaikan dicatat. Setujui lalu klik Verifikasi setelah perubahan diterapkan di server.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menyimpan rencana perbaikan.");
    }
  }

  async function handleNetworkScanNow() {
    setScanningNetwork(true);
    setError("");
    setNotice("");
    try {
      const scanPorts = settings?.port_scan_enabled === "true";
      const res = await triggerNetworkScan(scanPorts);
      setNotice(`Pemindaian jaringan selesai (${res.status}), ${res.devices_recorded} perangkat tercatat.`);
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memindai jaringan lokal.");
    } finally {
      setScanningNetwork(false);
    }
  }

  async function handleScanDevicePorts(device: Device) {
    setPortScanningDeviceId(device.id);
    setError("");
    try {
      const res = await scanDevicePorts(device.id);
      const count = res.open_ports.length;
      setNotice(
        count > 0
          ? `Audit port ${device.ip}: ditemukan ${count} port terbuka.`
          : `Audit port ${device.ip}: tidak ada port umum yang terbuka.`
      );
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal melakukan audit port perangkat.");
    } finally {
      setPortScanningDeviceId(null);
    }
  }

  async function handleRefreshHostPorts() {
    setHostPortsLoading(true);
    setError("");
    try {
      setHostPorts(await getHostPorts());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memuat port host lokal.");
    } finally {
      setHostPortsLoading(false);
    }
  }

  async function handleRefreshAiSummary() {
    setAiSummaryLoading(true);
    setError("");
    try {
      setAiSummary(await getAiSummary());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memuat ringkasan analisis.");
    } finally {
      setAiSummaryLoading(false);
    }
  }

  async function handleDraftRemediation(finding: WebsiteFinding) {
    setDraftingFindingId(finding.id);
    setError("");
    try {
      const draft = await getAiRemediationDraft(finding.id);
      setPlanFinding(finding);
      setPlanText(draft.change_plan);
      setNotice(
        draft.source === "llm"
          ? "Draf rencana perbaikan dibuat menggunakan LLM. Tinjau sebelum menyimpan."
          : "Draf rencana perbaikan dibuat menggunakan playbook lokal. Tinjau sebelum menyimpan."
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal membuat draf perbaikan.");
    } finally {
      setDraftingFindingId(null);
    }
  }

  async function handleExplainAlert(alert: SecurityAlert) {
    setExplainingAlertId(alert.id);
    setError("");
    try {
      const explanation = await getAiAlertExplanation(alert.id);
      setAlertExplanations((prev) => ({ ...prev, [alert.id]: explanation }));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memuat penjelasan peringatan.");
    } finally {
      setExplainingAlertId(null);
    }
  }

  async function handleSaveNotificationSettings(event: FormEvent) {
    event.preventDefault();
    setError("");
    setNotice("");
    try {
      const updates: Array<Promise<unknown>> = [
        updateSetting("notify_min_severity", notifyMinDraft),
        updateSetting("telegram_chat_id", tgChatDraft),
        updateSetting("webhook_url", webhookDraft),
        updateSetting("website_scan_minutes", String(scanMinDraft)),
        updateSetting("offline_after_minutes", String(offlineMinDraft)),
      ];
      if (tgTokenDraft.trim()) {
        updates.push(updateSetting("telegram_bot_token", tgTokenDraft.trim()));
      }
      await Promise.all(updates);
      setTgTokenDraft("");
      setNotice("Pengaturan notifikasi dan jadwal berhasil disimpan.");
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menyimpan pengaturan notifikasi.");
    }
  }

  async function handleTestNotifications() {
    setTestingNotify(true);
    setError("");
    setNotice("");
    try {
      const res = await testNotifications();
      const parts = [
        `Desktop: ${res.desktop ? "terkirim" : "tidak didukung"}`,
        `Telegram: ${res.telegram === null ? "belum diatur" : res.telegram ? "terkirim" : "gagal"}`,
        `Webhook: ${res.webhook === null ? "belum diatur" : res.webhook ? "terkirim" : "gagal"}`,
      ];
      setNotice(`Hasil tes notifikasi: ${parts.join(" | ")}`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal mengirim notifikasi tes.");
    } finally {
      setTestingNotify(false);
    }
  }

  async function handleSaveLlmSettings(event: FormEvent) {
    event.preventDefault();
    setError("");
    setNotice("");
    try {
      const updates: Array<Promise<unknown>> = [
        updateSetting("llm_api_url", llmUrlDraft),
        updateSetting("llm_model", llmModelDraft),
      ];
      if (llmKeyDraft.trim()) {
        updates.push(updateSetting("llm_api_key", llmKeyDraft.trim()));
      }
      await Promise.all(updates);
      setLlmKeyDraft("");
      setNotice("Pengaturan LLM opsional disimpan.");
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menyimpan pengaturan LLM.");
    }
  }

  async function handleToggleAutostart() {
    if (!autostart) return;
    setError("");
    try {
      const next = await setAutostart(!autostart.enabled);
      setAutostartState(next);
      setNotice(
        next.enabled
          ? "Agent didaftarkan ke Windows Task Scheduler agar berjalan otomatis saat login."
          : "Tugas auto-start agent dihapus dari Windows Task Scheduler."
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal mengatur auto-start Windows.");
    }
  }

  async function handleCopyFixBundle() {
    if (!fixBundle) return;
    try {
      await navigator.clipboard.writeText(fixBundle.content);
      setNotice(`Konfigurasi ${fixBundle.filename} berhasil disalin ke clipboard.`);
    } catch {
      setError("Gagal menyalin otomatis. Silakan blok teks konfigurasi lalu tekan Ctrl+C.");
    }
  }

  async function handleApplyWebsiteFix(event: FormEvent, site: Website) {
    event.preventDefault();
    setApplyingFix(true);
    setError("");
    setNotice("");
    try {
      const res = await applyWebsiteFix(site.id, {
        protocol: ftpProtocol,
        host: ftpHost.trim() || site.domain,
        port: ftpPort,
        username: ftpUser.trim(),
        password: ftpPass,
        remote_path: ftpPath.trim() || "/public_html/.htaccess",
        auto_rollback: ftpAutoRollback,
      });
      setFtpPass("");
      if (res.rolled_back) {
        setError(
          `Website merespons error setelah perubahan, sehingga .htaccess otomatis dikembalikan ke backup (${res.backup_path}).`
        );
      } else {
        setNotice(
          `Perbaikan berhasil diterapkan dan diverifikasi! Skor ${res.score_before ?? "-"} -> ${res.score_after ?? "-"}/100. Backup tersimpan di ${res.backup_path}`
        );
      }
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menerapkan perbaikan ke server.");
    } finally {
      setApplyingFix(false);
    }
  }

  async function handleRefreshHostConnections() {
    setHostConnsLoading(true);
    setError("");
    try {
      setHostConnections(await getHostConnections());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memuat koneksi keluar PC.");
    } finally {
      setHostConnsLoading(false);
    }
  }

  async function handleDiscoverSubdomains(websiteId: number) {
    setSubdomainsLoading(true);
    setError("");
    try {
      const res = await getWebsiteSubdomains(websiteId);
      setSubdomains(res);
      setNotice(`Ditemukan ${res.count} subdomain publik untuk ${res.domain} dari catatan sertifikat.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal mencari subdomain.");
    } finally {
      setSubdomainsLoading(false);
    }
  }

  async function handleBlockDevice(device: Device) {
    setBlockingDeviceId(device.id);
    setError("");
    try {
      const res = await blockDevice(device.id);
      setNotice(res.message);
      if (res.applied_on_router) {
        setBlockModalDevice(null);
      }
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memblokir perangkat.");
    } finally {
      setBlockingDeviceId(null);
    }
  }

  async function handleUnblockDevice(device: Device) {
    setBlockingDeviceId(device.id);
    setError("");
    try {
      const res = await unblockDevice(device.id);
      setNotice(res.message);
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal membuka blokir perangkat.");
    } finally {
      setBlockingDeviceId(null);
    }
  }

  async function handleSendDigest() {
    setSendingDigest(true);
    setError("");
    try {
      const res = await sendWeeklyDigest();
      const parts = [
        `Telegram: ${res.telegram === null ? "belum diatur" : res.telegram ? "terkirim" : "gagal"}`,
        `Webhook: ${res.webhook === null ? "belum diatur" : res.webhook ? "terkirim" : "gagal"}`,
      ];
      setNotice(`Rekap mingguan diproses: ${parts.join(" | ")}`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal mengirim rekap mingguan.");
    } finally {
      setSendingDigest(false);
    }
  }

  async function handleSaveRouterSettings(event: FormEvent) {
    event.preventDefault();
    setError("");
    setNotice("");
    try {
      const updates: Array<Promise<unknown>> = [
        updateSetting("router_type", routerTypeDraft),
        updateSetting("router_host", routerHostDraft),
        updateSetting("router_user", routerUserDraft),
      ];
      if (routerPassDraft.trim()) {
        updates.push(updateSetting("router_password", routerPassDraft.trim()));
      }
      await Promise.all(updates);
      setRouterPassDraft("");
      setNotice("Pengaturan integrasi router berhasil disimpan.");
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menyimpan pengaturan router.");
    }
  }

  async function handleRefreshThreatIntel() {
    setRefreshingThreat(true);
    setError("");
    try {
      const res = await refreshThreatIntel();
      setThreatStatus(res);
      setHostConnections(await getHostConnections());
      setNotice(
        `Feed Threat Intelligence diperbarui: ${res.ip_count} IP C2 & ${res.cidr_count} rentang DROP aktif.`
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memperbarui feed Threat Intelligence.");
    } finally {
      setRefreshingThreat(false);
    }
  }

  async function handleBlockHostIp(ip: string, processName: string) {
    setError("");
    try {
      const res = await blockHostIp(ip, `Karantina koneksi proses ${processName}`);
      setFirewallBlocks(await getFirewallBlocks());
      if (res.ok) {
        setNotice(`IP ${ip} berhasil diblokir di Windows Defender Firewall.`);
      } else {
        setError(res.error || `Rule firewall untuk ${ip} belum aktif (butuh hak Administrator).`);
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memblokir IP di Windows Firewall.");
    }
  }

  async function handleUnblockHostIp(block: FirewallBlock) {
    setError("");
    try {
      await unblockHostIp(block.id);
      setFirewallBlocks(await getFirewallBlocks());
      setNotice(`Blokir Windows Firewall untuk IP ${block.ip} telah dicabut.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal mencabut blokir firewall.");
    }
  }

  async function handleScanWebshells(site: Website) {
    if (!ftpUser.trim() || !ftpPass) {
      setError("Isi Username dan Password FTP/FTPS/SFTP terlebih dahulu pada form di samping.");
      return;
    }
    setScanningWebshells(true);
    setError("");
    setWebshellResult(null);
    try {
      const rootDir = ftpPath.trim().replace(/\/\.htaccess$/i, "") || "/public_html";
      const res = await scanWebsiteWebshells(site.id, {
        protocol: ftpProtocol,
        host: ftpHost.trim() || site.domain,
        port: ftpPort,
        username: ftpUser.trim(),
        password: ftpPass,
        root_path: rootDir,
      });
      setWebshellResult(res);
      setNotice(
        `Pemindaian integritas PHP selesai: ${res.scanned_count} file dipindai, ${res.suspicious_count} indikasi webshell.`
      );
      await loadAll(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal memindai webshell/integritas PHP.");
    } finally {
      setScanningWebshells(false);
    }
  }

  async function handleLogin(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const res = await loginUser(loginUserDraft.trim(), loginPassDraft);
      setSessionToken(res.token);
      setLoginPassDraft("");
      setNotice(`Berhasil masuk sebagai ${res.username} (${res.role}).`);
      await loadAll(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Login gagal.");
    }
  }

  async function handleLogout() {
    try {
      await logoutUser();
    } catch {
      // Ignore logout network error.
    }
    setSessionToken("");
    await loadAll(true);
  }

  async function handleSetupAdmin(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      const res = await setupAdmin(newUserDraft.trim(), newPassDraft);
      setSessionToken(res.token);
      setNewUserDraft("");
      setNewPassDraft("");
      setNotice(`Login multi-user aktif. Anda masuk sebagai admin ${res.username}.`);
      await loadAll(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal mengaktifkan mode login.");
    }
  }

  async function handleCreateUser(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      await createUser(newUserDraft.trim(), newPassDraft, newRoleDraft);
      setNewUserDraft("");
      setNewPassDraft("");
      setNotice("Akun pengguna baru berhasil dibuat.");
      setUsers(await getUsers());
      setAuditLogs(await getAuditLogs());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal membuat pengguna baru.");
    }
  }

  async function handleRefreshHostAudit() {
    setHostAuditLoading(true);
    setError("");
    try {
      setHostAudit(await getHostAudit());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal menjalankan audit keamanan PC.");
    } finally {
      setHostAuditLoading(false);
    }
  }

  async function handlePromoteAlertToIncident(alert: SecurityAlert) {
    setError("");
    try {
      const created = await createIncident({
        title: alert.title,
        severity: alert.severity,
        summary: alert.message || "",
        alert_ids: [alert.id],
      });
      setIncidents(await getIncidents());
      setNotice(`Incident Case #${created.id} dibuat dari peringatan ini.`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Gagal membuat Incident Case.");
    }
  }

  const currentNav = NAV_ITEMS.find((item) => item.id === view) || NAV_ITEMS[0];
  const openAlerts = alerts.filter((item) => item.acknowledged === 0);
  const untrustedDevices = devices.filter(
    (d) => d.trusted === 0 && (!d.custom_name || d.custom_name.trim() === "")
  );

  function navBadge(id: ViewId): number | null {
    if (id === "alerts" && openAlerts.length > 0) return openAlerts.length;
    if (id === "devices" && untrustedDevices.length > 0) return untrustedDevices.length;
    return null;
  }

  function renderNavList() {
    return (
      <nav className="nav-groups" aria-label="Menu utama">
        {GROUPS.map((group) => (
          <div className="nav-group" key={group}>
            <p className="nav-group-label">{group}</p>
            {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
              const count = navBadge(item.id);
              return (
                <button
                  type="button"
                  key={item.id}
                  className="nav-btn"
                  aria-current={view === item.id ? "page" : undefined}
                  aria-label={count ? `${item.label} (${count} perlu ditinjau)` : item.label}
                  title={railCollapsed ? item.label : undefined}
                  onClick={() => selectView(item.id)}
                >
                  <span className="nav-btn-main">
                    <span className="nav-code" aria-hidden="true">
                      {item.code}
                    </span>
                    <span className="nav-label">{item.label}</span>
                  </span>
                  {count !== null && <span className="nav-count">{count}</span>}
                </button>
              );
            })}
          </div>
        ))}
      </nav>
    );
  }

  function renderOverview() {
    const net = overview?.network;
    const netTitle =
      net?.status === "CONNECTED"
        ? net.ssid || `${net.connection_type || "Jaringan Kabel"} (${net.interface_name || "LAN"})`
        : "Tidak terhubung ke jaringan";
    const agentStatus = overview?.agent_status || "OFFLINE";
    const agentTagClass =
      agentStatus === "ONLINE"
        ? "tag tag-good"
        : agentStatus === "STALE"
        ? "tag tag-warn"
        : "tag tag-high";

    return (
      <>
        <section className={openAlerts.length > 0 ? "banner banner-high" : "banner"}>
          <div>
            <div className="record-tags" style={{ marginBottom: "6px" }}>
              <span className={agentTagClass}>AGENT {agentStatus}</span>
              {agentStatus === "STALE" && (
                <span className="panel-sub">Agent belum melapor lebih dari 2 menit</span>
              )}
            </div>
            <h2>
              {openAlerts.length > 0
                ? `${openAlerts.length} peringatan keamanan belum ditinjau`
                : "Tidak ada peringatan terbuka saat ini"}
            </h2>
            <p>
              Jaringan aktif: <strong>{netTitle}</strong>
              {net?.local_ip ? ` | IP lokal ${net.local_ip}` : ""}
              {overview?.agent_last_seen
                ? ` | Laporan agent terakhir: ${formatLocalTime(overview.agent_last_seen)}`
                : " | Menunggu laporan pertama dari agent"}
            </p>
          </div>
          <div className="record-actions">
            <button
              type="button"
              className="btn"
              disabled={scanningNetwork}
              onClick={() => void handleNetworkScanNow()}
            >
              {scanningNetwork ? "Memindai Jaringan..." : "Pindai Jaringan Sekarang"}
            </button>
            {openAlerts.length > 0 ? (
              <button type="button" className="btn btn-primary" onClick={() => selectView("alerts")}>
                Tinjau Peringatan ({openAlerts.length})
              </button>
            ) : (
              <button type="button" className="btn" onClick={() => selectView("devices")}>
                Periksa Daftar Perangkat
              </button>
            )}
          </div>
        </section>

        <section className="panel" aria-labelledby="ai-summary-heading">
          <div className="panel-head">
            <div>
              <h2 id="ai-summary-heading">Ringkasan Analisis Postur Keamanan</h2>
              <span className="panel-sub">
                Sumber:{" "}
                {aiSummary?.source === "llm" ? "Model LLM" : "Mesin Aturan Lokal"}
              </span>
            </div>
            <button
              type="button"
              className="btn"
              disabled={aiSummaryLoading}
              onClick={() => void handleRefreshAiSummary()}
            >
              {aiSummaryLoading ? "Menganalisis..." : "Perbarui Analisis"}
            </button>
          </div>
          {!aiSummary ? (
            <div className="state-box">
              <p>Memuat analisis postur keamanan dari data lokal...</p>
            </div>
          ) : (
            <div className="explain-box">
              <p style={{ margin: 0 }}>{aiSummary.summary}</p>
              {aiSummary.anomalies.length > 0 && (
                <div>
                  <strong>Anomali terdeteksi:</strong>
                  <ul>
                    {aiSummary.anomalies.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}
              <div>
                <strong>Prioritas tindakan:</strong>
                <ul>
                  {aiSummary.priorities.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
              {anomalies && anomalies.anomaly_count > 0 && (
                <div>
                  <strong>Anomali perilaku jaringan ({anomalies.anomaly_count}):</strong>
                  <ul>
                    {anomalies.anomalies.map((item, idx) => (
                      <li key={idx}>
                        <strong>[{item.severity.toUpperCase()}] {item.title}:</strong> {item.detail}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="ai-chat-heading">
          <div className="panel-head">
            <div>
              <h2 id="ai-chat-heading">Analis Keamanan (Tanya Data SOC)</h2>
              <span className="panel-sub">
                Menjawab berdasarkan data nyata perangkat, website, temuan, dan alert di database Anda
              </span>
            </div>
          </div>
          <div className="record-actions">
            {[
              "Kenapa skor website saya masih rendah?",
              "Perangkat mana yang paling berisiko?",
              "Buatkan draf laporan untuk tim developer",
            ].map((prompt) => (
              <button
                key={prompt}
                type="button"
                className="btn"
                disabled={chatLoading}
                onClick={async () => {
                  setChatLoading(true);
                  setError("");
                  try {
                    const res = await askAiAnalyst(prompt);
                    setChatHistory((prev) => [{ q: prompt, a: res.answer, source: res.source }, ...prev].slice(0, 10));
                  } catch (err) {
                    setError(err instanceof Error ? err.message : "Gagal memproses pertanyaan.");
                  } finally {
                    setChatLoading(false);
                  }
                }}
              >
                {prompt}
              </button>
            ))}
          </div>
          <form
            className="toolbar"
            onSubmit={async (e) => {
              e.preventDefault();
              const q = chatQuestion.trim();
              if (q.length < 2) return;
              setChatLoading(true);
              setError("");
              try {
                const res = await askAiAnalyst(q);
                setChatHistory((prev) => [{ q, a: res.answer, source: res.source }, ...prev].slice(0, 10));
                setChatQuestion("");
              } catch (err) {
                setError(err instanceof Error ? err.message : "Gagal memproses pertanyaan.");
              } finally {
                setChatLoading(false);
              }
            }}
          >
            <div className="field">
              <label htmlFor="soc-chat-input">Ajukan pertanyaan keamanan</label>
              <input
                id="soc-chat-input"
                value={chatQuestion}
                onChange={(e) => setChatQuestion(e.target.value)}
                placeholder="Contoh: Apa 3 risiko utama yang harus dibereskan hari ini?"
                minLength={2}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={chatLoading}>
              {chatLoading ? "Menganalisis..." : "Tanya Analis"}
            </button>
          </form>
          {chatHistory.length > 0 && (
            <div className="record-list">
              {chatHistory.map((item, idx) => (
                <div className="explain-box" key={idx}>
                  <div className="record-top">
                    <strong>Anda: {item.q}</strong>
                    <span className="tag">{item.source === "llm" ? "LLM" : "ANALIS LOKAL"}</span>
                  </div>
                  <p style={{ margin: 0, whiteSpace: "pre-line" }}>{item.a}</p>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="live-feed-heading">
          <div className="panel-head">
            <div>
              <h2 id="live-feed-heading">Live SOC Event Stream</h2>
              <span className="panel-sub">Kejadian keamanan real-time lewat Server-Sent Events (SSE)</span>
            </div>
            <span className={sseConnected ? "tag tag-good" : "tag tag-warn"}>
              {sseConnected ? "LIVE TERHUBUNG" : "MENYAMBUNG ULANG"}
            </span>
          </div>
          {liveEvents.length === 0 ? (
            <div className="state-box">
              <p>Belum ada event real-time sejak server dimulai. Alert, scan, dan incident baru akan langsung muncul di sini.</p>
            </div>
          ) : (
            <div className="record-list">
              {liveEvents.slice(0, 8).map((ev) => (
                <article className="record-card" key={ev.id}>
                  <div className="record-top">
                    <span className="record-title">{ev.title}</span>
                    <div className="record-tags">
                      <span className="tag">{ev.type.toUpperCase()}</span>
                      <span className={severityTagClass(ev.severity)}>{ev.severity.toUpperCase()}</span>
                    </div>
                  </div>
                  {ev.detail && <p style={{ margin: 0, fontSize: "0.86rem", color: "var(--muted)" }}>{ev.detail}</p>}
                  <span className="panel-sub">{formatLocalTime(ev.timestamp)}</span>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="posture-heading">
          <div className="panel-head">
            <h2 id="posture-heading">Kondisi Jaringan & Website</h2>
            <span className="panel-sub">Data nyata dari database SQLite lokal</span>
          </div>
          <div className="kv-grid">
            <div className="kv-item">
              <span>Perangkat aktif / total</span>
              <strong className="mono">
                {overview?.online_devices ?? 0} / {overview?.total_devices ?? 0}
              </strong>
            </div>
            <div className="kv-item">
              <span>Perangkat belum dikenal</span>
              <strong className="mono">{overview?.unknown_devices ?? 0}</strong>
            </div>
            <div className="kv-item">
              <span>Gateway & MAC router</span>
              <strong className="mono">
                {net?.gateway || "-"} {net?.gateway_mac ? `(${net.gateway_mac})` : ""}
              </strong>
            </div>
            <div className="kv-item">
              <span>Enkripsi koneksi</span>
              <strong>
                {net?.connection_type === "Ethernet"
                  ? "Kabel Ethernet"
                  : net?.authentication
                  ? `${net.authentication} (${net.cipher || "-"})`
                  : "Belum terdeteksi"}
              </strong>
            </div>
            <div className="kv-item">
              <span>Website aktif / bermasalah</span>
              <strong className="mono">
                {overview?.websites_online ?? 0} online, {overview?.websites_down ?? 0} down
              </strong>
            </div>
            <div className="kv-item">
              <span>Rata-rata skor website</span>
              <strong className="mono">
                {overview?.average_security_score !== null && overview?.average_security_score !== undefined
                  ? `${overview.average_security_score}/100`
                  : "Belum dipindai"}
              </strong>
            </div>
          </div>
        </section>

        <div className="split-grid">
          <section className="panel" aria-labelledby="untrusted-heading">
            <div className="panel-head">
              <h2 id="untrusted-heading">Perangkat yang Perlu Dikenali</h2>
              <button type="button" className="btn" onClick={() => selectView("devices")}>
                Kelola Semua ({devices.length})
              </button>
            </div>
            {untrustedDevices.length === 0 ? (
              <div className="state-box">
                <strong>Semua perangkat yang tercatat sudah diberi nama atau ditandai aman.</strong>
                <p>
                  Jika belum ada perangkat sama sekali, pastikan jendela AI Security Agent berjalan agar
                  subnet lokal dipindai setiap 30 detik.
                </p>
              </div>
            ) : (
              <div className="record-list">
                {untrustedDevices.slice(0, 6).map((device) => (
                  <article className="record-card" key={device.id}>
                    <div className="record-top">
                      <span className="record-title">
                        {device.hostname || device.vendor || "Perangkat Tanpa Nama"}
                      </span>
                      <span className="tag tag-warn">BELUM DIKENAL</span>
                    </div>
                    <div className="record-meta">
                      <span className="mono">IP: {device.ip || "-"}</span>
                      <span className="mono">MAC: {device.mac}</span>
                      <span>Tipe: {device.device_type}</span>
                    </div>
                    <div className="record-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() => void toggleDeviceTrust(device)}
                      >
                        Tandai Dikenal
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          selectView("devices");
                          setEditingDeviceId(device.id);
                          setCustomNameDraft(device.custom_name || device.hostname || "");
                        }}
                      >
                        Beri Nama
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="panel" aria-labelledby="recent-alerts-heading">
            <div className="panel-head">
              <h2 id="recent-alerts-heading">Peringatan Terbaru</h2>
              <button type="button" className="btn" onClick={() => selectView("alerts")}>
                Buka Semua ({alerts.length})
              </button>
            </div>
            {openAlerts.length === 0 ? (
              <div className="state-box">
                <strong>Tidak ada peringatan terbuka.</strong>
                <p>
                  Perubahan gateway, DNS, MAC router, Wi-Fi tanpa enkripsi, perangkat baru, dan perubahan
                  konten website akan muncul di sini.
                </p>
              </div>
            ) : (
              <div className="record-list">
                {openAlerts.slice(0, 5).map((alert) => (
                  <article className="record-card" key={alert.id}>
                    <div className="record-top">
                      <span className="record-title">{alert.title}</span>
                      <span className={severityTagClass(alert.severity)}>{alert.severity.toUpperCase()}</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.9rem" }}>{alert.message}</p>
                    <div className="record-top">
                      <span className="panel-sub">{formatLocalTime(alert.created_at)}</span>
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          await acknowledgeAlert(alert.id);
                          await loadAll(false);
                        }}
                      >
                        Tandai Selesai
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>
        </div>
      </>
    );
  }

  function renderNetworkView() {
    const net = overview?.network;
    const fields: Array<[string, string | null | undefined, boolean?]> = [
      ["Status Koneksi", net?.status, false],
      ["Jenis Koneksi", net?.connection_type || net?.network_type, false],
      ["SSID Wi-Fi", net?.ssid || (net?.connection_type === "Ethernet" ? "Kabel LAN (tanpa SSID)" : "-"), false],
      ["BSSID Access Point", net?.bssid, true],
      ["Autentikasi & Cipher", net?.authentication ? `${net.authentication} / ${net.cipher || "-"}` : "-", false],
      ["Kekuatan Sinyal", net?.signal, true],
      ["Adaptor Jaringan", net?.interface_name, false],
      ["Alamat IP Lokal", net?.local_ip, true],
      ["Subnet Mask", net?.subnet_mask, true],
      ["Gateway Default", net?.gateway, true],
      ["MAC Address Gateway", net?.gateway_mac, true],
      ["Server DNS", net?.dns, true],
    ];

    return (
      <>
        <section className="panel" aria-labelledby="net-detail-heading">
          <div className="panel-head">
            <h2 id="net-detail-heading">Konfigurasi Jaringan Aktif</h2>
            <span className="panel-sub">
              Diperbarui: {formatLocalTime(overview?.agent_last_seen)}
            </span>
          </div>
          {!net ? (
            <div className="state-box">
              <strong>Belum ada snapshot jaringan.</strong>
              <p>
                Jalankan <code>start.bat</code> atau perintah{" "}
                <code>python -m agent.main --once</code> untuk membaca konfigurasi adaptor Windows.
              </p>
            </div>
          ) : (
            <div className="kv-grid">
              {fields.map(([label, value, isMono]) => (
                <div className="kv-item" key={label}>
                  <span>{label}</span>
                  <strong className={isMono ? "mono" : undefined}>{value || "-"}</strong>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="host-ports-heading">
          <div className="panel-head">
            <div>
              <h2 id="host-ports-heading">Port Terbuka di PC Ini (Host Listening)</h2>
              <span className="panel-sub">
                {hostPorts.length} port aktif,{" "}
                {hostPorts.filter((p) => p.exposed).length} terbuka ke jaringan (0.0.0.0 / ::)
              </span>
            </div>
            <button
              type="button"
              className="btn"
              disabled={hostPortsLoading}
              onClick={() => void handleRefreshHostPorts()}
            >
              {hostPortsLoading ? "Memuat..." : "Muat Ulang Port"}
            </button>
          </div>
          {hostPorts.length === 0 ? (
            <div className="state-box">
              <strong>Tidak ada port listening TCP yang terbaca.</strong>
              <p>Klik Muat Ulang Port untuk memeriksa layanan lokal yang sedang aktif di perangkat ini.</p>
            </div>
          ) : (
            <div className="record-list">
              {hostPorts.slice(0, 25).map((entry) => (
                <article className="record-card" key={`${entry.ip}:${entry.port}:${entry.pid}`}>
                  <div className="record-top">
                    <span className="record-title mono">
                      {entry.ip}:{entry.port} ({entry.service})
                    </span>
                    <div className="record-tags">
                      <span className={entry.exposed ? "tag tag-warn" : "tag tag-good"}>
                        {entry.exposed ? "EXPOSED" : "LOCAL"}
                      </span>
                      <span className={severityTagClass(entry.risk)}>{entry.risk.toUpperCase()}</span>
                    </div>
                  </div>
                  <div className="record-meta">
                    <span>Proses: {entry.process}</span>
                    <span className="mono">PID: {entry.pid ?? "-"}</span>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="host-audit-heading">
          <div className="panel-head">
            <div>
              <h2 id="host-audit-heading">Audit Keamanan & Persistence Windows (PC Ini)</h2>
              <span className="panel-sub">
                Firewall, Defender Real-Time, RDP, SMBv1, dan Registry Startup Run
              </span>
            </div>
            <div className="record-actions">
              {hostAudit && (
                <span
                  className={
                    hostAudit.score >= 80
                      ? "tag tag-good"
                      : hostAudit.score >= 60
                      ? "tag tag-warn"
                      : "tag tag-high"
                  }
                >
                  SKOR PC: {hostAudit.score}/100
                </span>
              )}
              <button
                type="button"
                className="btn"
                disabled={hostAuditLoading}
                onClick={() => void handleRefreshHostAudit()}
              >
                {hostAuditLoading ? "Mengaudit..." : "Audit Ulang PC"}
              </button>
            </div>
          </div>
          {!hostAudit ? (
            <div className="state-box">
              <p>Memuat hasil audit keamanan host Windows...</p>
            </div>
          ) : (
            <>
              <div className="record-list">
                {hostAudit.checks.map((chk) => (
                  <article className="record-card" key={chk.id}>
                    <div className="record-top">
                      <span className="record-title">{chk.title}</span>
                      <span
                        className={
                          chk.status === "PASS"
                            ? "tag tag-good"
                            : chk.status === "FAIL"
                            ? "tag tag-high"
                            : chk.status === "WARN"
                            ? "tag tag-warn"
                            : "tag"
                        }
                      >
                        {chk.status}
                      </span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.88rem" }}>{chk.detail}</p>
                    {chk.recommendation && (
                      <p style={{ margin: 0, fontSize: "0.85rem", color: "var(--accent-text)" }}>
                        Saran: {chk.recommendation}
                      </p>
                    )}
                  </article>
                ))}
              </div>
              {hostAudit.startup_entries.length > 0 && (
                <details>
                  <summary style={{ fontWeight: 600, fontSize: "0.9rem" }}>
                    Lihat {hostAudit.startup_entries.length} Entri Startup Registry Run (
                    {hostAudit.suspicious_startup_count} mencurigakan)
                  </summary>
                  <div className="record-list" style={{ marginTop: "10px" }}>
                    {hostAudit.startup_entries.map((entry, idx) => (
                      <div className="kv-item" key={`${entry.scope}-${entry.name}-${idx}`}>
                        <span>
                          {entry.scope} | {entry.name}{" "}
                          {entry.suspicious ? "[MENCURIGAKAN]" : ""}
                        </span>
                        <strong className="mono">{entry.command}</strong>
                      </div>
                    ))}
                  </div>
                </details>
              )}
            </>
          )}
        </section>

        <section className="panel" aria-labelledby="topology-heading">
          <div className="panel-head">
            <div>
              <h2 id="topology-heading">Peta Topologi Jaringan Interaktif</h2>
              <span className="panel-sub">
                Klik perangkat pada peta untuk melihat detail IP, MAC, vendor, dan port terbuka
              </span>
            </div>
            <span className="tag">{devices.filter((d) => d.status !== "DEVICE OFFLINE").length} AKTIF</span>
          </div>
          {devices.length === 0 ? (
            <div className="state-box">
              <p>Belum ada perangkat untuk digambarkan pada peta topologi.</p>
            </div>
          ) : (
            <div className="split-grid">
              <div className="topology-canvas">
                {(() => {
                  const activeDevs = devices
                    .filter((d) => d.status !== "DEVICE OFFLINE")
                    .slice(0, 10);
                  const shownDevs = activeDevs.length > 0 ? activeDevs : devices.slice(0, 10);
                  const svgHeight = Math.max(220, shownDevs.length * 46 + 32);
                  const gwY = Math.round(svgHeight / 2);
                  return (
                    <svg
                      className="topology-svg"
                      viewBox={`0 0 640 ${svgHeight}`}
                      role="img"
                      aria-label="Diagram topologi Internet ke Router dan perangkat LAN"
                    >
                      {/* Internet -> Gateway */}
                      <line x1="110" y1={gwY} x2="215" y2={gwY} stroke="var(--control-border)" strokeWidth="2" />
                      <rect x="14" y={gwY - 22} width="96" height="44" rx="6" fill="var(--surface-2)" stroke="var(--accent)" strokeWidth="1.5" />
                      <text x="62" y={gwY + 4} textAnchor="middle" fill="var(--text)" fontSize="12" fontWeight="700">
                        INTERNET
                      </text>

                      {/* Gateway node */}
                      <rect x="215" y={gwY - 28} width="145" height="56" rx="6" fill="var(--surface-2)" stroke="var(--good)" strokeWidth="2" />
                      <text x="287" y={gwY - 5} textAnchor="middle" fill="var(--text)" fontSize="12" fontWeight="700">
                        ROUTER / GATEWAY
                      </text>
                      <text x="287" y={gwY + 14} textAnchor="middle" fill="var(--muted)" fontSize="11" fontFamily="monospace">
                        {net?.gateway || "192.168.1.1"}
                      </text>

                      {/* Device nodes */}
                      {shownDevs.map((dev, idx) => {
                        const y = 32 + idx * 46;
                        const isSel = selectedTopoDevice?.id === dev.id;
                        const hasRiskyPort = (dev.open_ports || []).some((p) => p.risk === "High");
                        const stroke =
                          dev.blocked === 1 || hasRiskyPort
                            ? "var(--high)"
                            : dev.trusted === 1
                            ? "var(--good)"
                            : "var(--warn)";
                        const label = (dev.custom_name || dev.hostname || dev.ip || dev.mac).slice(0, 22);
                        return (
                          <g
                            key={dev.id}
                            className="topology-node"
                            tabIndex={0}
                            role="button"
                            aria-label={`Pilih perangkat ${label}`}
                            onClick={() => setSelectedTopoDevice(dev)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                setSelectedTopoDevice(dev);
                              }
                            }}
                          >
                            <line x1="360" y1={gwY} x2="430" y2={y} stroke={stroke} strokeWidth={isSel ? "2.5" : "1.5"} />
                            <rect
                              x="430"
                              y={y - 18}
                              width="196"
                              height="36"
                              rx="6"
                              fill="var(--surface-2)"
                              stroke={stroke}
                              strokeWidth={isSel ? "2.5" : "1.5"}
                            />
                            <text x="440" y={y - 2} fill="var(--text)" fontSize="11.5" fontWeight="700">
                              {label}
                            </text>
                            <text x="440" y={y + 12} fill="var(--muted)" fontSize="10" fontFamily="monospace">
                              {dev.ip || "-"} | {dev.blocked ? "BLOCKED" : dev.trusted ? "TRUSTED" : "UNTRUSTED"}
                            </text>
                          </g>
                        );
                      })}
                    </svg>
                  );
                })()}
              </div>

              <div className="record-card">
                <h3>Detail Node Terpilih</h3>
                {!selectedTopoDevice ? (
                  <p className="panel-sub" style={{ margin: 0 }}>
                    Pilih salah satu perangkat pada diagram di sebelah kiri untuk melihat detailnya.
                  </p>
                ) : (
                  <>
                    <div className="record-top">
                      <span className="record-title">
                        {selectedTopoDevice.custom_name || selectedTopoDevice.hostname || "Tanpa Nama"}
                      </span>
                      <span
                        className={
                          selectedTopoDevice.blocked
                            ? "tag tag-high"
                            : selectedTopoDevice.trusted
                            ? "tag tag-good"
                            : "tag tag-warn"
                        }
                      >
                        {selectedTopoDevice.blocked
                          ? "BLOCKED"
                          : selectedTopoDevice.trusted
                          ? "TRUSTED"
                          : "BELUM DIKENAL"}
                      </span>
                    </div>
                    <div className="record-meta">
                      <span className="mono">IP: {selectedTopoDevice.ip || "-"}</span>
                      <span className="mono">MAC: {selectedTopoDevice.mac}</span>
                      <span>Vendor: {selectedTopoDevice.vendor || "Tidak diketahui"}</span>
                      <span>Tipe: {selectedTopoDevice.device_type}</span>
                    </div>
                    <div className="record-actions">
                      <button
                        type="button"
                        className="btn"
                        onClick={() => selectView("devices")}
                      >
                        Kelola di Tab Perangkat
                      </button>
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="host-conns-heading">
          <div className="panel-head">
            <div>
              <h2 id="host-conns-heading">Koneksi Keluar Aktif & Threat Intelligence (PC Ini)</h2>
              <span className="panel-sub">
                {hostConnections.length} koneksi aktif | Feed Threat Intel:{" "}
                {threatStatus
                  ? `${threatStatus.ip_count} IP C2 & ${threatStatus.cidr_count} rentang DROP`
                  : "belum dimuat"}
              </span>
            </div>
            <div className="record-actions">
              <button
                type="button"
                className="btn"
                disabled={refreshingThreat}
                onClick={() => void handleRefreshThreatIntel()}
              >
                {refreshingThreat ? "Memperbarui Feed..." : "Perbarui Threat Feed"}
              </button>
              <button
                type="button"
                className="btn"
                disabled={hostConnsLoading}
                onClick={() => void handleRefreshHostConnections()}
              >
                {hostConnsLoading ? "Memuat..." : "Muat Ulang Koneksi"}
              </button>
            </div>
          </div>
          {hostConnections.length === 0 ? (
            <div className="state-box">
              <strong>Tidak ada koneksi keluar ESTABLISHED yang terbaca.</strong>
              <p>Klik Muat Ulang Koneksi untuk memeriksa proses Windows yang sedang terhubung ke internet.</p>
            </div>
          ) : (
            <div className="record-list">
              {hostConnections.slice(0, 25).map((conn) => (
                <article
                  className="record-card"
                  key={`${conn.remote_ip}:${conn.remote_port}:${conn.pid}`}
                >
                  <div className="record-top">
                    <span className="record-title">
                      {conn.process}{" "}
                      <span className="mono">
                        ({conn.remote_ip}:{conn.remote_port})
                      </span>
                    </span>
                    <div className="record-tags">
                      {conn.threat?.malicious && (
                        <span className="tag tag-high">
                          THREAT: {conn.threat.source}
                        </span>
                      )}
                      <span className={conn.is_private ? "tag" : "tag tag-good"}>
                        {conn.is_private ? "LAN/LOKAL" : "PUBLIK"}
                      </span>
                      <span className={severityTagClass(conn.risk)}>{conn.risk.toUpperCase()}</span>
                    </div>
                  </div>
                  {conn.threat?.malicious && (
                    <p style={{ margin: 0, color: "var(--high)", fontSize: "0.86rem" }}>
                      {conn.threat.reason}
                    </p>
                  )}
                  <div className="record-top">
                    <div className="record-meta">
                      <span className="mono">
                        Asal: {conn.local_ip}:{conn.local_port}
                      </span>
                      <span className="mono">PID: {conn.pid ?? "-"}</span>
                    </div>
                    {!conn.is_private && (
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => void handleBlockHostIp(conn.remote_ip, conn.process)}
                      >
                        Karantina IP (Firewall)
                      </button>
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="fw-heading">
          <div className="panel-head">
            <h2 id="fw-heading">Karantina Windows Defender Firewall</h2>
            <span className="panel-sub">{firewallBlocks.length} IP dikarantina</span>
          </div>
          {firewallBlocks.length === 0 ? (
            <div className="state-box">
              <p>
                Belum ada IP yang dikarantina. Klik Karantina IP pada koneksi keluar yang mencurigakan
                untuk memblokirnya langsung di Windows Firewall.
              </p>
            </div>
          ) : (
            <div className="record-list">
              {firewallBlocks.map((fb) => (
                <div className="setting-row" key={fb.id}>
                  <div className="setting-info">
                    <strong className="mono">{fb.ip}</strong>
                    <span>
                      {fb.reason || fb.rule_name} | Status OS:{" "}
                      {fb.applied ? "Aktif di Windows Firewall" : "Tercatat (perlu Run as Administrator)"}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void handleUnblockHostIp(fb)}
                  >
                    Cabut Blokir
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="net-history-heading">
          <div className="panel-head">
            <h2 id="net-history-heading">Riwayat Perubahan Jaringan</h2>
            <span className="panel-sub">{networkHistory.length} perubahan tercatat</span>
          </div>
          {networkHistory.length === 0 ? (
            <div className="state-box">
              <strong>Belum ada riwayat perubahan jaringan.</strong>
              <p>Snapshot baru hanya disimpan ketika IP, gateway, BSSID, DNS, atau status koneksi berubah.</p>
            </div>
          ) : (
            <div className="record-list">
              {networkHistory.map((item) => (
                <article className="record-card" key={item.id}>
                  <div className="record-top">
                    <span className="record-title">
                      {item.ssid || item.interface_name || "Jaringan Lokal"}
                    </span>
                    <span className="tag">{item.event_type || item.status}</span>
                  </div>
                  <div className="record-meta">
                    <span className="mono">IP: {item.local_ip || "-"}</span>
                    <span className="mono">
                      Gateway: {item.gateway || "-"}{" "}
                      {item.gateway_mac ? `(${item.gateway_mac})` : ""}
                    </span>
                    <span className="mono">BSSID: {item.bssid || "-"}</span>
                    <span className="mono">DNS: {item.dns || "-"}</span>
                    <span>Waktu: {formatLocalTime(item.changed_at)}</span>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      </>
    );
  }

  function renderDevicesView() {
    const q = deviceQuery.trim().toLowerCase();
    const filtered = devices.filter((device) => {
      if (deviceFilter === "online" && device.status === "DEVICE OFFLINE") return false;
      if (deviceFilter === "offline" && device.status !== "DEVICE OFFLINE") return false;
      if (deviceFilter === "blocked" && device.blocked !== 1) return false;
      if (
        deviceFilter === "untrusted" &&
        (device.trusted === 1 || Boolean(device.custom_name && device.custom_name.trim()))
      ) {
        return false;
      }
      if (!q) return true;
      return [device.custom_name, device.hostname, device.ip, device.mac, device.vendor, device.device_type]
        .filter(Boolean)
        .some((val) => String(val).toLowerCase().includes(q));
    });

    return (
      <section className="panel" aria-labelledby="devices-heading">
        <div className="panel-head">
          <h2 id="devices-heading">Inventaris Perangkat Jaringan</h2>
          <div className="record-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={scanningNetwork}
              onClick={() => void handleNetworkScanNow()}
            >
              {scanningNetwork ? "Memindai Subnet..." : "Pindai Subnet"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={async () => {
                const res = await reconcileDevices();
                setNotice(`${res.offline_devices_updated} perangkat lama ditandai offline.`);
                await loadAll(false);
              }}
            >
              Rekonsiliasi Offline
            </button>
          </div>
        </div>

        <div className="toolbar">
          <div className="field">
            <label htmlFor="device-search">Cari nama, IP, MAC, atau vendor</label>
            <input
              id="device-search"
              type="search"
              value={deviceQuery}
              onChange={(e) => setDeviceQuery(e.target.value)}
              placeholder="Contoh: 192.168.1.1 atau dc:a6:32"
            />
          </div>
          <div className="filter-tabs" role="group" aria-label="Filter status perangkat">
            {(
              [
                ["all", `Semua (${devices.length})`],
                ["online", `Aktif (${devices.filter((d) => d.status !== "DEVICE OFFLINE").length})`],
                ["untrusted", `Belum Dikenal (${untrustedDevices.length})`],
                ["blocked", `Diblokir (${devices.filter((d) => d.blocked === 1).length})`],
                ["offline", `Offline (${devices.filter((d) => d.status === "DEVICE OFFLINE").length})`],
              ] as const
            ).map(([id, label]) => (
              <button
                type="button"
                key={id}
                className="btn tab-btn"
                aria-pressed={deviceFilter === id}
                onClick={() => setDeviceFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="state-box">
            <strong>Tidak ada perangkat yang cocok dengan filter ini.</strong>
            <p>
              {devices.length === 0
                ? "Pastikan agent sedang berjalan agar perangkat di subnet lokal terdeteksi melalui ARP dan ICMP."
                : "Ubah kata kunci pencarian atau pilih tab Semua untuk melihat seluruh perangkat."}
            </p>
          </div>
        ) : (
          <div className="record-list">
            {filtered.map((device) => {
              const online = device.status !== "DEVICE OFFLINE";
              return (
                <article className="record-card" key={device.id}>
                  <div className="record-top">
                    <span className="record-title">
                      {device.custom_name || device.hostname || "Perangkat Tanpa Hostname"}
                    </span>
                    <div className="record-tags">
                      <span className={online ? "tag tag-good" : "tag"}>{device.status}</span>
                      {device.blocked === 1 ? (
                        <span className="tag tag-high">BLOCKED</span>
                      ) : (
                        <span className={device.trusted ? "tag tag-good" : "tag tag-warn"}>
                          {device.trusted ? "TRUSTED" : "BELUM DIKENAL"}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="record-meta">
                    <span className="mono">IP: {device.ip || "-"}</span>
                    <span className="mono">MAC: {device.mac}</span>
                    <span>Vendor: {device.vendor || "Tidak diketahui"}</span>
                    <span>Tipe: {device.device_type}</span>
                    <span>Jaringan: {device.ssid || "Kabel LAN"}</span>
                    <span>Terakhir terlihat: {formatLocalTime(device.last_seen)}</span>
                  </div>
                  {device.open_ports && device.open_ports.length > 0 && (
                    <div className="record-tags" aria-label="Port terbuka pada perangkat">
                      {device.open_ports.map((p) => (
                        <span className={severityTagClass(p.risk)} key={p.port}>
                          PORT {p.port} ({p.service})
                        </span>
                      ))}
                    </div>
                  )}
                  <div className="record-actions">
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void toggleDeviceTrust(device)}
                    >
                      {device.trusted ? "Cabut Trust" : "Tandai Dikenal"}
                    </button>
                    {device.ip && (
                      <button
                        type="button"
                        className="btn"
                        disabled={portScanningDeviceId === device.id}
                        onClick={() => void handleScanDevicePorts(device)}
                      >
                        {portScanningDeviceId === device.id ? "Memindai Port..." : "Audit Port"}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        setEditingDeviceId(editingDeviceId === device.id ? null : device.id);
                        setCustomNameDraft(device.custom_name || device.hostname || "");
                      }}
                    >
                      {editingDeviceId === device.id ? "Tutup Edit Nama" : "Ubah Nama"}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void openDeviceHistory(device)}
                    >
                      Riwayat
                    </button>
                    {device.blocked === 1 ? (
                      <button
                        type="button"
                        className="btn"
                        disabled={blockingDeviceId === device.id}
                        onClick={() => void handleUnblockDevice(device)}
                      >
                        Buka Blokir
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => setBlockModalDevice(device)}
                      >
                        Blokir / Putus
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={async () => {
                        await deleteDevice(device.id);
                        setNotice("Perangkat dihapus dari inventaris.");
                        await loadAll(false);
                      }}
                    >
                      Hapus
                    </button>
                  </div>
                  {editingDeviceId === device.id && (
                    <form className="inline-edit" onSubmit={(e) => void saveDeviceLabel(device.id, e)}>
                      <div className="field">
                        <label htmlFor={`name-${device.id}`}>Nama khusus perangkat</label>
                        <input
                          id={`name-${device.id}`}
                          value={customNameDraft}
                          onChange={(e) => setCustomNameDraft(e.target.value)}
                          placeholder="Contoh: Laptop Kerja Budi"
                        />
                      </div>
                      <button type="submit" className="btn btn-primary">
                        Simpan Nama
                      </button>
                    </form>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>
    );
  }

  function renderWebsitesView() {
    const selectedSite = websites.find((w) => w.id === selectedWebsiteId) || null;
    const sitePlans = plans.filter((p) => !selectedSite || p.website_id === selectedSite.id);

    return (
      <>
        <section className="panel" aria-labelledby="add-site-heading">
          <div className="panel-head">
            <h2 id="add-site-heading">Pemantauan Website Pasif</h2>
            <span className="panel-sub">Hanya memeriksa HTTP, header keamanan, sertifikat TLS, dan DNS publik</span>
          </div>
          <form className="toolbar" onSubmit={(e) => void handleAddWebsite(e)}>
            <div className="field">
              <label htmlFor="domain-input">Nama domain yang diizinkan untuk dipantau</label>
              <input
                id="domain-input"
                value={domainInput}
                onChange={(e) => setDomainInput(e.target.value)}
                placeholder="example.com"
                required
              />
            </div>
            <button type="submit" className="btn btn-primary">
              Tambahkan Domain
            </button>
          </form>

          {websites.length === 0 ? (
            <div className="state-box">
              <strong>Belum ada website yang dipantau.</strong>
              <p>Masukkan domain milik Anda di atas, lalu klik Tambahkan Domain untuk memulai pemeriksaan.</p>
            </div>
          ) : (
            <div className="record-list">
              {websites.map((site) => {
                const isSelected = site.id === selectedWebsiteId;
                return (
                  <article
                    className={isSelected ? "record-card selected" : "record-card"}
                    key={site.id}
                  >
                    <div className="record-top">
                      <span className="record-title">{site.domain}</span>
                      <div className="record-tags">
                        <span className={site.status === "ONLINE" ? "tag tag-good" : "tag tag-high"}>
                          {site.status}
                          {site.http_status ? ` (${site.http_status})` : ""}
                        </span>
                        <span
                          className={
                            site.ssl_status === "VALID"
                              ? "tag tag-good"
                              : site.ssl_status === "EXPIRING"
                              ? "tag tag-warn"
                              : "tag tag-high"
                          }
                        >
                          TLS: {site.ssl_grade ? `${site.ssl_grade} (${site.tls_version || site.ssl_status})` : site.ssl_status}
                        </span>
                        <span className="tag">
                          Skor: {site.security_score !== null ? `${site.security_score}/100` : "-"}
                        </span>
                      </div>
                    </div>
                    <div className="record-meta">
                      <span>Temuan: {site.vulnerability_count}</span>
                      <span className="mono">
                        Respon: {site.response_time_ms !== null ? `${site.response_time_ms} ms` : "-"}
                      </span>
                      <span>
                        Masa berlaku TLS:{" "}
                        {site.ssl_expires_at ? formatLocalTime(site.ssl_expires_at) : "-"}
                      </span>
                      {site.ssl_issuer && <span>Penerbit TLS: {site.ssl_issuer}</span>}
                      {site.ssl_cipher && <span className="mono">Cipher: {site.ssl_cipher}</span>}
                      {site.domain_expires_at && (
                        <span>
                          Kedaluwarsa domain: {formatLocalTime(site.domain_expires_at)}
                        </span>
                      )}
                      <span>Pemindaian terakhir: {formatLocalTime(site.last_scan)}</span>
                      <span>Jadwal: {site.monitoring_status}</span>
                    </div>
                    {site.last_error && (
                      <p style={{ margin: 0, color: "var(--high)", fontSize: "0.86rem" }}>
                        Catatan error terakhir: {site.last_error}
                      </p>
                    )}
                    <div className="record-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={scanningId === site.id}
                        onClick={() => void handleScanWebsite(site)}
                      >
                        {scanningId === site.id ? "Memindai..." : "Pindai Sekarang"}
                      </button>
                      <button
                        type="button"
                        className="btn"
                        aria-pressed={isSelected}
                        onClick={() => setSelectedWebsiteId(site.id)}
                      >
                        {isSelected ? "Sedang Ditampilkan" : "Lihat Temuan"}
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          setSelectedWebsiteId(site.id);
                          void handleInspectDns(site.id);
                        }}
                      >
                        Periksa DNS & Email
                      </button>
                      <button
                        type="button"
                        className="btn"
                        disabled={subdomainsLoading && selectedWebsiteId === site.id}
                        onClick={() => {
                          setSelectedWebsiteId(site.id);
                          void handleDiscoverSubdomains(site.id);
                        }}
                      >
                        Temukan Subdomain
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          const next = site.monitoring_status === "ACTIVE" ? "PAUSED" : "ACTIVE";
                          await updateWebsite(site.id, next);
                          await loadAll(false);
                        }}
                      >
                        {site.monitoring_status === "ACTIVE" ? "Jeda Jadwal" : "Aktifkan Jadwal"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={async () => {
                          await deleteWebsite(site.id);
                          setNotice(`Domain ${site.domain} dihapus.`);
                          await loadAll(false);
                        }}
                      >
                        Hapus
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>

        {selectedSite && (
          <>
            <section className="panel" aria-labelledby="autofix-heading">
              <div className="panel-head">
                <div>
                  <h2 id="autofix-heading">
                    Perbaikan Otomatis & Paket Konfigurasi ({selectedSite.domain})
                  </h2>
                  <span className="panel-sub">
                    Menggabungkan seluruh temuan header, cookie, dan dotfile menjadi 1 paket siap pasang
                  </span>
                </div>
                <div className="filter-tabs" role="group" aria-label="Pilih format konfigurasi">
                  {(
                    [
                      ["htaccess", ".htaccess (cPanel/Apache)"],
                      ["nginx", "Nginx"],
                      ["wordpress", "WordPress Plugin (.php)"],
                    ] as const
                  ).map(([targetId, label]) => (
                    <button
                      type="button"
                      key={targetId}
                      className="btn tab-btn"
                      aria-pressed={fixTarget === targetId}
                      onClick={() => setFixTarget(targetId)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {fixBundleLoading ? (
                <div className="state-box">
                  <p>Menyusun paket konfigurasi perbaikan...</p>
                </div>
              ) : !fixBundle || fixBundle.applied_rules.length === 0 ? (
                <div className="state-box">
                  <strong>Tidak ada temuan header atau file sensitif yang perlu diperbaiki otomatis.</strong>
                  <p>
                    {selectedSite.last_scan
                      ? "Jika masih ada temuan DNS/Email (SPF, DMARC, CAA), tambahkan catatan tersebut di panel DNS registrar Anda."
                      : "Klik Pindai Sekarang terlebih dahulu agar sistem dapat membuatkan paket perbaikan."}
                  </p>
                </div>
              ) : (
                <div className="split-grid">
                  <div className="record-list">
                    <div className="record-tags">
                      <span className="tag tag-good">
                        {fixBundle.applied_rules.length} ATURAN SIAP DIPASANG
                      </span>
                      <span className="tag">{fixBundle.filename}</span>
                    </div>
                    <pre className="code-block">{fixBundle.content}</pre>
                    <div className="record-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() => void handleCopyFixBundle()}
                      >
                        Salin Konfigurasi
                      </button>
                      <a
                        className="btn"
                        href={websiteFixDownloadUrl(selectedSite.id, fixTarget)}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Unduh {fixBundle.filename}
                      </a>
                    </div>
                    {fixBundle.manual_items.length > 0 && (
                      <div className="explain-box">
                        <strong>Perlu diterapkan di panel DNS / Hosting ({fixBundle.manual_items.length}):</strong>
                        <ul>
                          {fixBundle.manual_items.map((item, idx) => (
                            <li key={idx}>
                              <strong>{item.title}:</strong> {item.recommendation}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  <form
                    className="record-card"
                    onSubmit={(e) => void handleApplyWebsiteFix(e, selectedSite)}
                  >
                    <div className="panel-head">
                      <h3>Terapkan .htaccess Langsung via FTP / FTPS / SFTP</h3>
                      <span className="tag">BACKUP + AUTO-ROLLBACK</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.86rem", color: "var(--muted)" }}>
                      Aplikasi akan mengunduh cadangan .htaccess lama ke folder lokal, menyisipkan blok
                      keamanan, lalu memindai ulang. Jika website error 500/DOWN, .htaccess lama otomatis
                      dikembalikan. Kredensial tidak disimpan ke database.
                    </p>
                    <div className="form-grid">
                      <div className="field">
                        <label htmlFor="ftp-proto">Protokol</label>
                        <select
                          id="ftp-proto"
                          value={ftpProtocol}
                          onChange={(e) => {
                            const next = e.target.value as "ftps" | "ftp" | "sftp";
                            setFtpProtocol(next);
                            setFtpPort(next === "sftp" ? 22 : 21);
                          }}
                        >
                          <option value="ftps">FTPS (FTP + TLS, port 21)</option>
                          <option value="ftp">FTP standar (port 21)</option>
                          <option value="sftp">SFTP / SSH (port 22)</option>
                        </select>
                      </div>
                      <div className="field">
                        <label htmlFor="ftp-host">Host Server / cPanel</label>
                        <input
                          id="ftp-host"
                          value={ftpHost}
                          onChange={(e) => setFtpHost(e.target.value)}
                          placeholder={selectedSite.domain}
                          required
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="ftp-port">Port</label>
                        <input
                          id="ftp-port"
                          type="number"
                          min={1}
                          max={65535}
                          value={ftpPort}
                          onChange={(e) => setFtpPort(Number(e.target.value) || 21)}
                          required
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="ftp-path">Lokasi .htaccess</label>
                        <input
                          id="ftp-path"
                          value={ftpPath}
                          onChange={(e) => setFtpPath(e.target.value)}
                          placeholder="/public_html/.htaccess"
                          required
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="ftp-user">Username FTP/cPanel</label>
                        <input
                          id="ftp-user"
                          value={ftpUser}
                          onChange={(e) => setFtpUser(e.target.value)}
                          required
                        />
                      </div>
                      <div className="field">
                        <label htmlFor="ftp-pass">Password FTP/cPanel</label>
                        <input
                          id="ftp-pass"
                          type="password"
                          value={ftpPass}
                          onChange={(e) => setFtpPass(e.target.value)}
                          required
                        />
                      </div>
                    </div>
                    <label style={{ display: "flex", alignItems: "center", gap: "8px", fontSize: "0.88rem" }}>
                      <input
                        type="checkbox"
                        checked={ftpAutoRollback}
                        onChange={(e) => setFtpAutoRollback(e.target.checked)}
                      />
                      Auto-rollback ke backup lama bila website error 500 / DOWN setelah diterapkan
                    </label>
                    <div className="record-actions">
                      <button type="submit" className="btn btn-primary" disabled={applyingFix}>
                        {applyingFix
                          ? "Menerapkan & Memverifikasi..."
                          : "Terapkan & Verifikasi Sekarang"}
                      </button>
                      <button
                        type="button"
                        className="btn"
                        disabled={scanningWebshells}
                        onClick={() => void handleScanWebshells(selectedSite)}
                      >
                        {scanningWebshells
                          ? "Memindai File PHP..."
                          : "Pindai Webshell & Integritas PHP"}
                      </button>
                    </div>
                    {webshellResult && webshellResult.domain === selectedSite.domain && (
                      <div className="explain-box">
                        <strong>
                          Hasil Audit Integritas PHP ({webshellResult.scanned_count} file dipindai)
                        </strong>
                        <p style={{ margin: 0 }}>
                          Indikasi webshell: <strong>{webshellResult.suspicious_count}</strong> | File
                          baru: <strong>{webshellResult.new_files.length}</strong> | File berubah:{" "}
                          <strong>{webshellResult.modified_files.length}</strong>
                        </p>
                        {webshellResult.suspicious.length > 0 && (
                          <ul>
                            {webshellResult.suspicious.map((hit, idx) => (
                              <li key={idx}>
                                <span className="mono">{hit.path}</span>: {hit.reason}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </form>
                </div>
              )}
            </section>

            <div className="split-grid">
            <section className="panel" aria-labelledby="findings-heading">
              <div className="panel-head">
                <h2 id="findings-heading">Temuan pada {selectedSite.domain}</h2>
                <span className="panel-sub">{findings.length} temuan</span>
              </div>
              {findings.length === 0 ? (
                <div className="state-box">
                  <strong>
                    {selectedSite.last_scan
                      ? "Tidak ada temuan terbuka dari pemeriksaan pasif terakhir."
                      : "Website ini belum pernah dipindai."}
                  </strong>
                  <p>
                    {selectedSite.last_scan
                      ? "Header keamanan utama, sertifikat TLS, dan konfigurasi dasar sudah memenuhi pemeriksaan pasif."
                      : "Klik tombol Pindai Sekarang pada kartu domain untuk menjalankan pemeriksaan pertama."}
                  </p>
                </div>
              ) : (
                <div className="record-list">
                  {findings.map((finding) => (
                    <article className="record-card" key={finding.id}>
                      <div className="record-top">
                        <span className="record-title">{finding.title}</span>
                        <div className="record-tags">
                          <span className="tag">{finding.category}</span>
                          <span className={severityTagClass(finding.severity)}>
                            {finding.severity.toUpperCase()}
                          </span>
                        </div>
                      </div>
                      <p style={{ margin: 0, fontSize: "0.9rem" }}>{finding.description}</p>
                      <p style={{ margin: 0, fontSize: "0.86rem", color: "var(--accent-text)" }}>
                        Saran perbaikan: {finding.recommendation}
                      </p>
                      {finding.evidence && (
                        <span className="mono panel-sub">Bukti: {finding.evidence}</span>
                      )}
                      <div className="record-actions">
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={draftingFindingId === finding.id}
                          onClick={() => void handleDraftRemediation(finding)}
                        >
                          {draftingFindingId === finding.id
                            ? "Menyusun Draf..."
                            : "Buat Draf Perbaikan"}
                        </button>
                        <button
                          type="button"
                          className="btn"
                          onClick={() => {
                            setPlanFinding(finding);
                            setPlanText(finding.recommendation);
                          }}
                        >
                          Catat Manual
                        </button>
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>

            <div style={{ display: "grid", gap: "18px" }}>
              <section className="panel" aria-labelledby="history-heading">
                <div className="panel-head">
                  <h2 id="history-heading">Riwayat Skor & Uptime ({selectedSite.domain})</h2>
                  <span className="panel-sub">{siteHistory.length} pemindaian terakhir</span>
                </div>
                {siteHistory.length === 0 ? (
                  <div className="state-box">
                    <p>Belum ada riwayat pemindaian. Klik Pindai Sekarang untuk mulai mencatat tren skor.</p>
                  </div>
                ) : (
                  <>
                    <div className="trend-strip" role="list" aria-label="Grafik batang skor keamanan">
                      {[...siteHistory]
                        .slice(0, 14)
                        .reverse()
                        .map((entry) => {
                          const score = entry.security_score ?? 0;
                          const heightPx = Math.max(8, Math.round((score / 100) * 56));
                          return (
                            <div
                              className="trend-bar-col"
                              role="listitem"
                              key={entry.id}
                              title={`${formatLocalTime(entry.scanned_at)} | ${entry.status} | Skor ${score}/100`}
                            >
                              <div
                                className={entry.status === "ONLINE" ? "trend-bar" : "trend-bar down"}
                                style={{ height: `${heightPx}px` }}
                              />
                              <span className="trend-bar-label">{score}</span>
                            </div>
                          );
                        })}
                    </div>
                    <div className="record-meta">
                      <span>
                        Uptime tercatat:{" "}
                        {Math.round(
                          (siteHistory.filter((h) => h.status === "ONLINE").length /
                            siteHistory.length) *
                            100
                        )}
                        %
                      </span>
                      <span>
                        Scan terakhir: {formatLocalTime(siteHistory[0]?.scanned_at)}
                      </span>
                      {siteDiff?.has_diff && (
                        <span className="mono">
                          Diff: skor {(siteDiff.score_delta ?? 0) >= 0 ? `+${siteDiff.score_delta}` : siteDiff.score_delta}
                          {siteDiff.latency_delta_ms !== null && siteDiff.latency_delta_ms !== undefined
                            ? ` | latency ${siteDiff.latency_delta_ms >= 0 ? `+${siteDiff.latency_delta_ms}` : siteDiff.latency_delta_ms}ms`
                            : ""}
                        </span>
                      )}
                    </div>
                  </>
                )}
              </section>

              <section className="panel" aria-labelledby="brand-cve-heading">
                <div className="panel-head">
                  <h2 id="brand-cve-heading">Typosquatting & CVE Stack ({selectedSite.domain})</h2>
                  <div className="record-actions">
                    <button
                      type="button"
                      className="btn"
                      disabled={brandLoading}
                      onClick={async () => {
                        setBrandLoading(true);
                        setError("");
                        try {
                          const [ts, cve] = await Promise.all([
                            getWebsiteTyposquat(selectedSite.id),
                            getWebsiteCves(selectedSite.id),
                          ]);
                          setTyposquat(ts);
                          setTechCves(cve);
                        } catch (err) {
                          setError(err instanceof Error ? err.message : "Gagal memeriksa typosquatting/CVE.");
                        } finally {
                          setBrandLoading(false);
                        }
                      }}
                    >
                      {brandLoading ? "Memeriksa..." : "Cek Kembaran & CVE"}
                    </button>
                  </div>
                </div>
                {!typosquat && !techCves ? (
                  <div className="state-box">
                    <p>
                      Klik Cek Kembaran & CVE untuk mencari domain phishing tiruan aktif dan memeriksa
                      CVE pada versi library publik via OSV.dev.
                    </p>
                  </div>
                ) : (
                  <div className="record-list">
                    {typosquat && (
                      <div className="explain-box">
                        <strong>
                          Domain Tiruan Aktif: {typosquat.live_lookalikes.length} dari {typosquat.checked} variasi dicek
                        </strong>
                        {typosquat.live_lookalikes.length === 0 ? (
                          <p style={{ margin: 0 }}>Tidak ada domain kembaran aktif yang ditemukan.</p>
                        ) : (
                          <ul>
                            {typosquat.live_lookalikes.map((item) => (
                              <li key={item.domain} className="mono">
                                {item.domain} ({item.ips.join(", ")})
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                    {techCves && (
                      <div className="explain-box">
                        <strong>Teknologi & CVE (OSV.dev): {techCves.technologies.length} terdeteksi</strong>
                        {techCves.technologies.length === 0 ? (
                          <p style={{ margin: 0 }}>Tidak ada versi library/server yang terekspos secara publik.</p>
                        ) : (
                          <ul>
                            {techCves.technologies.map((t, idx) => (
                              <li key={idx}>
                                <strong>{t.name} {t.version}</strong>:{" "}
                                {t.cves.length > 0
                                  ? t.cves.map((c) => c.id).join(", ")
                                  : "Tidak ada CVE tercatat"}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </section>

              <section className="panel" aria-labelledby="subdomains-heading">
                <div className="panel-head">
                  <h2 id="subdomains-heading">Subdomain Publik &amp; CT Watch ({selectedSite.domain})</h2>
                  <div className="record-actions">
                    <button
                      type="button"
                      className="btn"
                      disabled={ctWatchLoading}
                      onClick={async () => {
                        setCtWatchLoading(true);
                        setError("");
                        try {
                          const res = await runWebsiteCtWatch(selectedSite.id);
                          setCtWatch(res);
                          setNotice(
                            res.baseline_initialized
                              ? `Baseline CT Watch dibuat (${res.total_subdomains} subdomain). Sertifikat baru di masa depan akan memicu alert High.`
                              : res.new_subdomains.length > 0
                              ? `CT Watch: ditemukan ${res.new_subdomains.length} sertifikat/subdomain baru!`
                              : `CT Watch: aman, tidak ada subdomain baru dari ${res.total_subdomains} tercatat.`
                          );
                          await loadAll(false);
                        } catch (err) {
                          setError(err instanceof Error ? err.message : "Gagal menjalankan CT Watch.");
                        } finally {
                          setCtWatchLoading(false);
                        }
                      }}
                    >
                      {ctWatchLoading ? "Memeriksa CT..." : "Pantau Sertifikat Baru (CT Watch)"}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={subdomainsLoading}
                      onClick={() => void handleDiscoverSubdomains(selectedSite.id)}
                    >
                      {subdomainsLoading ? "Mencari..." : "Cari via crt.sh"}
                    </button>
                  </div>
                </div>
                {ctWatch && ctWatch.domain === selectedSite.domain && (
                  <div className="explain-box">
                    <strong>
                      Status CT Watch: {ctWatch.total_subdomains} subdomain terpantau,{" "}
                      {ctWatch.new_subdomains.length} baru
                    </strong>
                    {ctWatch.new_subdomains.length > 0 && (
                      <p className="mono" style={{ margin: 0 }}>
                        Baru: {ctWatch.new_subdomains.join(", ")}
                      </p>
                    )}
                  </div>
                )}
                <div className="setting-row">
                  <div className="setting-info">
                    <strong>Security Trust Badge (SVG Publik)</strong>
                    <img
                      src={securityBadgeUrl(selectedSite.domain)}
                      alt={`Security badge untuk ${selectedSite.domain}`}
                      height={24}
                      style={{ marginTop: "6px", maxWidth: "100%" }}
                    />
                  </div>
                  <div className="record-actions">
                    <button
                      type="button"
                      className="btn"
                      onClick={async () => {
                        const origin = typeof window !== "undefined" ? window.location.origin : "";
                        const fullBadge = securityBadgeUrl(selectedSite.domain).startsWith("http")
                          ? securityBadgeUrl(selectedSite.domain)
                          : `${origin}${securityBadgeUrl(selectedSite.domain)}`;
                        const embed = `<img src="${fullBadge}" alt="Security Status ${selectedSite.domain}" />`;
                        try {
                          await navigator.clipboard.writeText(embed);
                          setNotice("Kode HTML embed SVG Trust Badge disalin ke clipboard.");
                        } catch {
                          setError("Gagal menyalin embed badge.");
                        }
                      }}
                    >
                      Salin Embed Badge
                    </button>
                    <a
                      className="btn"
                      href={publicStatusUrl(selectedSite.domain)}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Status JSON
                    </a>
                  </div>
                </div>
                {!subdomains ? (
                  <div className="state-box">
                    <p>
                      Klik Cari via crt.sh untuk menemukan subdomain dari log sertifikat publik tanpa
                      pemindaian aktif.
                    </p>
                  </div>
                ) : subdomains.subdomains.length === 0 ? (
                  <div className="state-box">
                    <p>Tidak ditemukan subdomain tambahan pada catatan sertifikat publik.</p>
                  </div>
                ) : (
                  <div className="record-list">
                    {subdomains.subdomains.slice(0, 15).map((sub) => {
                      const exists = websites.some((w) => w.domain === sub);
                      return (
                        <div className="setting-row" key={sub}>
                          <span className="mono">{sub}</span>
                          <button
                            type="button"
                            className="btn"
                            disabled={exists}
                            onClick={async () => {
                              try {
                                await addWebsite(sub);
                                setNotice(`Subdomain ${sub} ditambahkan ke daftar pemantauan.`);
                                await loadAll(false);
                              } catch (err) {
                                setError(
                                  err instanceof Error ? err.message : "Gagal menambahkan subdomain."
                                );
                              }
                            }}
                          >
                            {exists ? "Sudah Dipantau" : "Pantau"}
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              <section className="panel" aria-labelledby="dns-heading">
                <div className="panel-head">
                  <h2 id="dns-heading">Catatan DNS ({selectedSite.domain})</h2>
                  <button
                    type="button"
                    className="btn"
                    disabled={dnsLoading}
                    onClick={() => void handleInspectDns(selectedSite.id)}
                  >
                    {dnsLoading ? "Memuat DNS..." : "Muat DNS"}
                  </button>
                </div>
                {!dnsRecords ? (
                  <div className="state-box">
                    <p>Klik Muat DNS untuk membaca catatan A, AAAA, MX, NS, TXT, dan _dmarc secara langsung.</p>
                  </div>
                ) : (
                  <div className="record-list">
                    {Object.entries(dnsRecords).map(([type, values]) => (
                      <div className="kv-item" key={type}>
                        <span>{type}</span>
                        <strong className="mono">
                          {values.length > 0 ? values.join(", ") : "Tidak ada catatan"}
                        </strong>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="panel" aria-labelledby="plans-heading">
                <div className="panel-head">
                  <h2 id="plans-heading">Rencana Perbaikan & Verifikasi</h2>
                  <span className="panel-sub">{sitePlans.length} rencana</span>
                </div>
                {sitePlans.length === 0 ? (
                  <div className="state-box">
                    <p>
                      Pilih tombol Catat Rencana Perbaikan pada salah satu temuan untuk melacak persetujuan
                      dan memverifikasi hasil perbaikan lewat pemindaian ulang.
                    </p>
                  </div>
                ) : (
                  <div className="record-list">
                    {sitePlans.map((plan) => (
                      <article className="record-card" key={plan.id}>
                        <div className="record-top">
                          <span className="record-title">{plan.finding_title || "Temuan"}</span>
                          <span
                            className={
                              plan.status === "VERIFIED"
                                ? "tag tag-good"
                                : plan.status === "REJECTED"
                                ? "tag tag-high"
                                : "tag tag-warn"
                            }
                          >
                            {plan.status}
                          </span>
                        </div>
                        <p style={{ margin: 0, fontSize: "0.88rem" }}>{plan.change_plan}</p>
                        <div className="record-actions">
                          {plan.status === "PROPOSED" && (
                            <>
                              <button
                                type="button"
                                className="btn btn-primary"
                                onClick={async () => {
                                  await approveRemediationPlan(plan.id);
                                  setPlans(await getRemediationPlans());
                                }}
                              >
                                Setujui Rencana
                              </button>
                              <button
                                type="button"
                                className="btn btn-danger"
                                onClick={async () => {
                                  await rejectRemediationPlan(plan.id);
                                  setPlans(await getRemediationPlans());
                                }}
                              >
                                Tolak
                              </button>
                            </>
                          )}
                          {plan.status === "APPROVED" && (
                            <button
                              type="button"
                              className="btn btn-primary"
                              onClick={async () => {
                                try {
                                  await verifyRemediationPlan(plan.id);
                                  setPlans(await getRemediationPlans());
                                  setNotice("Perbaikan terverifikasi: temuan sudah tidak muncul lagi.");
                                  await loadAll(false);
                                } catch (err) {
                                  setError(
                                    err instanceof Error
                                      ? err.message
                                      : "Temuan masih ada pada pemindaian ulang."
                                  );
                                }
                              }}
                            >
                              Pindai Ulang & Verifikasi
                            </button>
                          )}
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </section>
            </div>
          </div>
          </>
        )}
      </>
    );
  }

  function renderAlertsView() {
    const shown = alertFilter === "open" ? openAlerts : alerts;
    return (
      <>
      <section className="panel" aria-labelledby="alerts-heading">
        <div className="panel-head">
          <h2 id="alerts-heading">Daftar Peringatan Keamanan</h2>
          <div className="record-actions">
            <div className="filter-tabs" role="group" aria-label="Filter status peringatan">
              <button
                type="button"
                className="btn tab-btn"
                aria-pressed={alertFilter === "open"}
                onClick={() => setAlertFilter("open")}
              >
                Belum Ditinjau ({openAlerts.length})
              </button>
              <button
                type="button"
                className="btn tab-btn"
                aria-pressed={alertFilter === "all"}
                onClick={() => setAlertFilter("all")}
              >
                Semua ({alerts.length})
              </button>
            </div>
            {openAlerts.length > 0 && (
              <button
                type="button"
                className="btn btn-primary"
                onClick={async () => {
                  const res = await acknowledgeAllAlerts();
                  setNotice(`${res.acknowledged} peringatan ditandai selesai.`);
                  await loadAll(false);
                }}
              >
                Tandai Semua Selesai
              </button>
            )}
          </div>
        </div>

        {shown.length === 0 ? (
          <div className="state-box">
            <strong>
              {alertFilter === "open"
                ? "Semua peringatan sudah ditinjau."
                : "Belum ada peringatan keamanan yang tercatat."}
            </strong>
            <p>
              {alertFilter === "open" && alerts.length > 0
                ? "Pilih tab Semua untuk melihat arsip peringatan yang sudah diselesaikan."
                : "Sistem akan mencatat peringatan ketika ada perangkat asing atau perubahan berisiko."}
            </p>
          </div>
        ) : (
          <div className="record-list">
            {shown.map((alert) => (
              <article className="record-card" key={alert.id}>
                <div className="record-top">
                  <span className="record-title">{alert.title}</span>
                  <div className="record-tags">
                    <span className="tag">{alert.category}</span>
                    <span className={severityTagClass(alert.severity)}>
                      {alert.severity.toUpperCase()}
                    </span>
                    {alert.acknowledged === 1 && <span className="tag tag-good">SELESAI</span>}
                  </div>
                </div>
                <p style={{ margin: 0, fontSize: "0.92rem" }}>{alert.message}</p>
                <div className="record-top">
                  <span className="panel-sub">Dibuat: {formatLocalTime(alert.created_at)}</span>
                  <div className="record-actions">
                    <button
                      type="button"
                      className="btn"
                      disabled={explainingAlertId === alert.id}
                      onClick={() => void handleExplainAlert(alert)}
                    >
                      {explainingAlertId === alert.id ? "Menganalisis..." : "Jelaskan Risiko"}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void handlePromoteAlertToIncident(alert)}
                    >
                      Jadikan Incident Case
                    </button>
                    {alert.acknowledged === 0 && (
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          await acknowledgeAlert(alert.id);
                          await loadAll(false);
                        }}
                      >
                        Tandai Selesai
                      </button>
                    )}
                  </div>
                </div>
                {alertExplanations[alert.id] && (
                  <div className="explain-box">
                    <div className="record-top">
                      <strong>Ringkasan & Langkah Cepat</strong>
                      <span className="tag">
                        {alertExplanations[alert.id].source === "llm"
                          ? "LLM"
                          : "PLAYBOOK LOKAL"}
                      </span>
                    </div>
                    <p style={{ margin: 0 }}>{alertExplanations[alert.id].plain_summary}</p>
                    <p style={{ margin: 0, color: "var(--muted)" }}>
                      Dampak: {alertExplanations[alert.id].impact}
                    </p>
                    <ul>
                      {alertExplanations[alert.id].immediate_actions.map((act, idx) => (
                        <li key={idx}>{act}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="panel" aria-labelledby="incidents-heading">
        <div className="panel-head">
          <div>
            <h2 id="incidents-heading">Manajemen Incident Case & Bukti Forensik</h2>
            <span className="panel-sub">
              {incidents.length} kasus tercatat | Kelola status investigasi dan unduh paket bukti JSON
            </span>
          </div>
        </div>
        {incidents.length === 0 ? (
          <div className="state-box">
            <p>
              Belum ada Incident Case. Klik tombol Jadikan Incident Case pada salah satu peringatan di
              atas untuk memulai investigasi terstruktur.
            </p>
          </div>
        ) : (
          <div className="record-list">
            {incidents.map((inc) => (
              <article className="record-card" key={inc.id}>
                <div className="record-top">
                  <span className="record-title">
                    #{inc.id} {inc.title}
                  </span>
                  <div className="record-tags">
                    <span className={severityTagClass(inc.severity)}>{inc.severity.toUpperCase()}</span>
                    <span
                      className={
                        inc.status === "RESOLVED"
                          ? "tag tag-good"
                          : inc.status === "CONTAINED"
                          ? "tag tag-warn"
                          : "tag tag-high"
                      }
                    >
                      {inc.status}
                    </span>
                  </div>
                </div>
                {inc.summary && <p style={{ margin: 0, fontSize: "0.88rem" }}>{inc.summary}</p>}
                <div className="record-meta">
                  <span>Dibuat oleh: {inc.created_by}</span>
                  <span>Diperbarui: {formatLocalTime(inc.updated_at)}</span>
                </div>
                <div className="record-actions">
                  {(["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"] as const).map((st) => (
                    <button
                      type="button"
                      key={st}
                      className="btn tab-btn"
                      aria-pressed={inc.status === st}
                      onClick={async () => {
                        await updateIncident(inc.id, { status: st });
                        setIncidents(await getIncidents());
                        setNotice(`Status Incident #${inc.id} diubah menjadi ${st}.`);
                      }}
                    >
                      {st}
                    </button>
                  ))}
                  <a
                    className="btn btn-primary"
                    href={incidentExportUrl(inc.id)}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Ekspor Bukti Forensik (JSON)
                  </a>
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
      </>
    );
  }

  function renderDefenseView() {
    return (
      <>
        <div className="split-grid">
          <section className="panel" aria-labelledby="nist-heading">
            <div className="panel-head">
              <div>
                <h2 id="nist-heading">Skor Kepatuhan NIST CSF 2.0</h2>
                <span className="panel-sub">Dihitung langsung dari kondisi jaringan, PC, dan website</span>
              </div>
              {compliance && (
                <span className={compliance.overall_score >= 75 ? "tag tag-good" : "tag tag-warn"}>
                  SKOR: {compliance.overall_score}/100
                </span>
              )}
            </div>
            {!compliance ? (
              <div className="state-box"><p>Memuat scorecard NIST CSF 2.0...</p></div>
            ) : (
              <div className="record-list">
                {compliance.nist_csf_2.map((fn) => (
                  <div className="kv-item" key={fn.function}>
                    <span>{fn.function} ({fn.score}/100)</span>
                    <strong>{fn.detail}</strong>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="panel" aria-labelledby="mitre-heading">
            <div className="panel-head">
              <h2 id="mitre-heading">Peta Deteksi MITRE ATT&amp;CK</h2>
              <span className="panel-sub">{mitre?.tactics_count ?? 0} taktik terpetakan</span>
            </div>
            {!mitre || mitre.matrix.length === 0 ? (
              <div className="state-box"><p>Belum ada alert atau temuan yang terpetakan ke teknik MITRE ATT&amp;CK.</p></div>
            ) : (
              <div className="record-list">
                {mitre.matrix.map((row) => (
                  <article className="record-card" key={row.tactic}>
                    <div className="record-top">
                      <span className="record-title">{row.tactic}</span>
                      <span className="tag">{row.techniques.length} teknik</span>
                    </div>
                    <div className="record-tags">
                      {row.techniques.map((t) => (
                        <span className={t.high > 0 ? "tag tag-high" : "tag"} key={t.technique_id}>
                          {t.technique_id} {t.technique} ({t.count})
                        </span>
                      ))}
                    </div>
                  </article>
                ))}
              </div>
            )}
          </section>
        </div>

        <div className="split-grid">
          <section className="panel" aria-labelledby="honeypot-heading">
            <div className="panel-head">
              <div>
                <h2 id="honeypot-heading">LAN Honeypot (Port Jebakan TCP)</h2>
                <span className="panel-sub">Menangkap perangkat LAN yang melakukan port scan / lateral movement</span>
              </div>
              <span className={honeypot?.running ? "tag tag-good" : "tag"}>
                {honeypot?.running ? `AKTIF PORT ${honeypot.port}` : "NONAKTIF"}
              </span>
            </div>
            <div className="record-actions">
              {honeypot?.running ? (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={async () => {
                    setHoneypot(await stopHoneypot());
                    setNotice("LAN Honeypot dihentikan.");
                  }}
                >
                  Hentikan Honeypot
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={async () => {
                    try {
                      setHoneypot(await startHoneypot(2323));
                      setNotice("LAN Honeypot aktif mendengarkan port TCP 2323.");
                    } catch (err) {
                      setError(err instanceof Error ? err.message : "Gagal menyalakan honeypot.");
                    }
                  }}
                >
                  Aktifkan Honeypot (Port 2323)
                </button>
              )}
            </div>
            {honeypot && honeypot.recent_hits.length > 0 ? (
              <div className="record-list">
                {honeypot.recent_hits.map((hit, idx) => (
                  <div className="kv-item" key={idx}>
                    <span>INTRUDER TERDETEKSI ({formatLocalTime(hit.timestamp)})</span>
                    <strong className="mono">{hit.ip}:{hit.remote_port} -&gt; TCP {hit.honeypot_port}</strong>
                  </div>
                ))}
              </div>
            ) : (
              <div className="state-box"><p>Belum ada koneksi penyusup ke port jebakan.</p></div>
            )}
          </section>

          <section className="panel" aria-labelledby="canary-heading">
            <div className="panel-head">
              <div>
                <h2 id="canary-heading">Anti-Ransomware Canary Files</h2>
                <span className="panel-sub">File umpan tersembunyi di Documents untuk mendeteksi enkripsi massal</span>
              </div>
              <span className={canary && canary.tampered > 0 ? "tag tag-high" : "tag tag-good"}>
                {canary ? `${canary.total} FILE (${canary.tampered} BERUBAH)` : "-"}
              </span>
            </div>
            <div className="record-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={async () => {
                  await deployCanary();
                  setCanary(await checkCanary());
                  setNotice("File umpan anti-ransomware berhasil dipasang di Documents.");
                }}
              >
                Pasang File Umpan
              </button>
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  setCanary(await checkCanary());
                  setNotice("Integritas file umpan telah diperiksa.");
                }}
              >
                Cek Integritas Sekarang
              </button>
            </div>
            {canary && canary.files.length > 0 ? (
              <div className="record-list">
                {canary.files.map((f, idx) => (
                  <div className="kv-item" key={idx}>
                    <span>Status: {f.status}</span>
                    <strong className="mono">{f.file_path}</strong>
                  </div>
                ))}
              </div>
            ) : (
              <div className="state-box"><p>Klik Pasang File Umpan untuk mengaktifkan proteksi canary lokal.</p></div>
            )}
          </section>
        </div>

        <div className="split-grid">
          <section className="panel" aria-labelledby="lolbin-heading">
            <div className="panel-head">
              <h2 id="lolbin-heading">Process Tree &amp; LOLBins Monitor</h2>
              <span className={suspProcs && suspProcs.count > 0 ? "tag tag-high" : "tag tag-good"}>
                {suspProcs ? `${suspProcs.count} MENCURIGAKAN` : "-"}
              </span>
            </div>
            {!suspProcs || suspProcs.processes.length === 0 ? (
              <div className="state-box"><p>Tidak ditemukan rantai proses berbahaya (Office -&gt; PowerShell/CMD atau proses Temp).</p></div>
            ) : (
              <div className="record-list">
                {suspProcs.processes.map((p) => (
                  <article className="record-card" key={`${p.pid}-${p.process}`}>
                    <div className="record-top">
                      <span className="record-title">{p.parent} -&gt; {p.process} (PID {p.pid})</span>
                      <span className={severityTagClass(p.severity)}>{p.severity.toUpperCase()}</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.86rem" }}>{p.reason}</p>
                    <span className="mono panel-sub">{p.exe}</span>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="panel" aria-labelledby="winev-heading">
            <div className="panel-head">
              <h2 id="winev-heading">Windows Security Event Log Hunter</h2>
              <span className="panel-sub">Event 4625, 4720, 4732, 1102 (24 jam)</span>
            </div>
            {winEvents && winEvents.events.length > 0 ? (
              <div className="record-list">
                {winEvents.events.slice(0, 12).map((ev, idx) => (
                  <article className="record-card" key={idx}>
                    <div className="record-top">
                      <span className="record-title">Event {ev.event_id}: {ev.label}</span>
                      <span className={severityTagClass(ev.severity)}>{ev.severity.toUpperCase()}</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.85rem", color: "var(--muted)" }}>{ev.message}</p>
                  </article>
                ))}
              </div>
            ) : (
              <div className="state-box"><p>{winEvents?.note || "Tidak ada event keamanan berisiko dalam 24 jam terakhir."}</p></div>
            )}
          </section>
        </div>

        <div className="split-grid">
          <section className="panel" aria-labelledby="dnscache-heading">
            <div className="panel-head">
              <h2 id="dnscache-heading">DNS Cache Phishing Guard</h2>
              <span className="panel-sub">
                {dnsCache ? `${dnsCache.total_domains} domain di cache, ${dnsCache.flagged.length} ditandai` : "-"}
              </span>
            </div>
            {!dnsCache || dnsCache.flagged.length === 0 ? (
              <div className="state-box"><p>Tidak ada domain berpola phishing atau TLD berisiko di cache DNS Windows saat ini.</p></div>
            ) : (
              <div className="record-list">
                {dnsCache.flagged.map((item) => (
                  <article className="record-card" key={item.domain}>
                    <div className="record-top">
                      <span className="record-title mono">{item.domain}</span>
                      <span className={severityTagClass(item.severity)}>{item.severity.toUpperCase()}</span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.85rem" }}>{item.reason}</p>
                  </article>
                ))}
              </div>
            )}
          </section>

          <section className="panel" aria-labelledby="usb-heading">
            <div className="panel-head">
              <h2 id="usb-heading">USB Device Guard (Windows)</h2>
              <span className={usbGuard && usbGuard.untrusted_count > 0 ? "tag tag-warn" : "tag tag-good"}>
                {usbGuard ? `${usbGuard.total} USB (${usbGuard.untrusted_count} baru)` : "-"}
              </span>
            </div>
            {!usbGuard || usbGuard.devices.length === 0 ? (
              <div className="state-box"><p>Tidak ada perangkat USB yang terbaca.</p></div>
            ) : (
              <div className="record-list">
                {usbGuard.devices.slice(0, 12).map((u) => (
                  <div className="setting-row" key={u.instance_id}>
                    <div className="setting-info">
                      <strong>{u.name}</strong>
                      <span className="mono">{u.manufacturer} | {u.trusted ? "TERPERCAYA" : "BELUM DIKENAL"}</span>
                    </div>
                    {!u.trusted && (
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          await trustUsbDevice(u.instance_id, u.name, u.manufacturer);
                          setUsbGuard(await getUsbDevices());
                          setNotice(`USB ${u.name} ditandai terpercaya.`);
                        }}
                      >
                        Tandai Aman
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>

        <section className="panel" aria-labelledby="breach-heading">
          <div className="panel-head">
            <div>
              <h2 id="breach-heading">Email &amp; Data Breach Monitor (XposedOrNot)</h2>
              <span className="panel-sub">
                Periksa apakah email admin/bisnis Anda pernah bocor di insiden kebocoran data publik
              </span>
            </div>
          </div>
          <form
            className="toolbar"
            onSubmit={async (e) => {
              e.preventDefault();
              if (!breachEmail.trim()) return;
              setBreachLoading(true);
              setError("");
              try {
                const res = await checkEmailBreach(breachEmail.trim());
                setBreachEmail("");
                setBreachHistory(await getBreachHistory());
                setNotice(
                  res.status === "BREACHED"
                    ? `PERINGATAN: ${res.email} ditemukan pada ${res.breach_count} kebocoran data!`
                    : res.status === "CLEAN"
                    ? `${res.email} tidak ditemukan pada daftar kebocoran data publik.`
                    : res.error || "Gagal memeriksa kebocoran data."
                );
                await loadAll(false);
              } catch (err) {
                setError(err instanceof Error ? err.message : "Gagal memeriksa email breach.");
              } finally {
                setBreachLoading(false);
              }
            }}
          >
            <div className="field">
              <label htmlFor="breach-email">Alamat email bisnis atau admin</label>
              <input
                id="breach-email"
                type="email"
                value={breachEmail}
                onChange={(e) => setBreachEmail(e.target.value)}
                placeholder="admin@jakartafotocopy.com"
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={breachLoading}>
              {breachLoading ? "Memeriksa..." : "Cek Kebocoran Data"}
            </button>
          </form>
          {breachHistory.length === 0 ? (
            <div className="state-box">
              <p>Belum ada email yang diperiksa. Masukkan email di atas untuk mengecek riwayat kebocoran data.</p>
            </div>
          ) : (
            <div className="record-list">
              {breachHistory.map((item) => (
                <article className="record-card" key={item.email}>
                  <div className="record-top">
                    <span className="record-title mono">{item.email}</span>
                    <span
                      className={
                        item.status === "CLEAN"
                          ? "tag tag-good"
                          : item.status === "BREACHED"
                          ? "tag tag-high"
                          : "tag tag-warn"
                      }
                    >
                      {item.status === "BREACHED"
                        ? `BOCOR (${item.breach_count})`
                        : item.status}
                    </span>
                  </div>
                  {item.breaches.length > 0 && (
                    <p style={{ margin: 0, fontSize: "0.85rem", color: "var(--high)" }}>
                      Sumber kebocoran: {item.breaches.slice(0, 10).join(", ")}
                    </p>
                  )}
                </article>
              ))}
            </div>
          )}
        </section>
      </>
    );
  }

  function renderSettingsView() {
    const toggleRows: Array<{
      key:
        | "monitoring_enabled"
        | "notifications_enabled"
        | "port_scan_enabled"
        | "soar_auto_incident_high"
        | "soar_auto_firewall_c2"
        | "telegram_bot_enabled"
        | "cloud_sync_enabled"
        | "cloud_device_sharing";
      title: string;
      desc: string;
    }> = [
      {
        key: "monitoring_enabled",
        title: "Pemantauan agent aktif",
        desc: "Jika dimatikan, agent lokal melewati siklus pemindaian Wi-Fi dan subnet.",
      },
      {
        key: "notifications_enabled",
        title: "Notifikasi desktop Windows, Telegram & Webhook",
        desc: "Kirim peringatan otomatis sesuai batas tingkat severity di bawah.",
      },
      {
        key: "port_scan_enabled",
        title: "Audit port perangkat LAN otomatis saat siklus agent",
        desc: "Memeriksa port umum berisiko (Telnet, FTP, SMB, RDP, VNC, Redis) pada perangkat lokal.",
      },
      {
        key: "soar_auto_incident_high",
        title: "SOAR: Buat Incident Case otomatis untuk setiap Alert High",
        desc: "Otomatis membuka kasus investigasi baru setiap kali ancaman tingkat High terdeteksi.",
      },
      {
        key: "soar_auto_firewall_c2",
        title: "SOAR: Karantina otomatis IP Threat Intel C2 di Windows Firewall",
        desc: "Langsung memblokir IP berbahaya jika terdeteksi koneksi keluar dari PC ini.",
      },
      {
        key: "telegram_bot_enabled",
        title: "Bot Telegram Interaktif 2 Arah (/status, /alerts, /block)",
        desc: "Mengizinkan perintah remote SOC hanya dari Telegram Chat ID pemilik yang tersimpan.",
      },
      {
        key: "cloud_sync_enabled",
        title: "Antrean sinkronisasi cloud",
        desc: settings?.cloud_configured
          ? "Endpoint cloud terdeteksi dari variabel lingkungan."
          : "Endpoint cloud belum dikonfigurasi (AI_SECURITY_CLOUD_URL kosong); data tetap tersimpan di outbox lokal.",
      },
      {
        key: "cloud_device_sharing",
        title: "Izinkan berbagi daftar perangkat ke cloud",
        desc: "Membutuhkan persetujuan eksplisit dan variabel AI_SECURITY_ALLOW_DEVICE_CLOUD.",
      },
    ];

    return (
      <div className="split-grid">
        <section className="panel" aria-labelledby="reports-heading">
          <div className="panel-head">
            <h2 id="reports-heading">Unduh Laporan</h2>
            <span className="panel-sub">Ekspor langsung dari database lokal</span>
          </div>
          <div className="setting-row">
            <div className="setting-info">
              <strong>Laporan Eksekutif PDF (Siap Cetak / Klien)</strong>
              <span>Ringkasan KPI jaringan, daftar website, temuan prioritas, dan peringatan terbuka</span>
            </div>
            <div className="record-actions">
              <a
                className="btn btn-primary"
                href={executiveReportUrl()}
                target="_blank"
                rel="noreferrer"
              >
                Unduh Laporan Eksekutif PDF
              </a>
              <button
                type="button"
                className="btn"
                disabled={sendingDigest}
                onClick={() => void handleSendDigest()}
              >
                {sendingDigest ? "Mengirim..." : "Kirim Rekap ke Telegram/Webhook"}
              </button>
              <a className="btn" href={siemReportUrl("sarif")} target="_blank" rel="noreferrer">
                SIEM SARIF
              </a>
              <a className="btn" href={siemReportUrl("cef")} target="_blank" rel="noreferrer">
                SIEM CEF
              </a>
            </div>
          </div>

          {(
            [
              ["network", "Inventaris Perangkat Jaringan"],
              ["websites", "Pemeriksaan Keamanan Website"],
              ["alerts", "Riwayat Peringatan Keamanan"],
            ] as const
          ).map(([kind, label]) => (
            <div className="setting-row" key={kind}>
              <div className="setting-info">
                <strong>{label}</strong>
                <span>Tersedia dalam format JSON, CSV, dan PDF cetak</span>
              </div>
              <div className="record-actions">
                <a className="btn" href={reportUrl(kind, "json")} target="_blank" rel="noreferrer">
                  JSON
                </a>
                <a className="btn" href={reportUrl(kind, "csv")} target="_blank" rel="noreferrer">
                  CSV
                </a>
                <a className="btn" href={reportUrl(kind, "pdf")} target="_blank" rel="noreferrer">
                  PDF
                </a>
              </div>
            </div>
          ))}

          <div className="setting-row">
            <div className="setting-info">
              <strong>Cadangan & Retensi Database SQLite</strong>
              <span>Buat salinan konsisten database atau hapus riwayat lama yang sudah selesai</span>
            </div>
            <div className="record-actions">
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const res = await createBackup();
                  setNotice(`Backup database disimpan di ${res.backup_path}`);
                }}
              >
                Backup Database
              </button>
            </div>
          </div>

          <form
            className="toolbar"
            onSubmit={async (e) => {
              e.preventDefault();
              const removed = await purgeOldData(purgeDays);
              const total = Object.values(removed).reduce((a, b) => a + b, 0);
              setNotice(`Pembersihan selesai: ${total} baris riwayat lama dihapus.`);
            }}
          >
            <div className="field">
              <label htmlFor="purge-days">Simpan riwayat selama (hari)</label>
              <input
                id="purge-days"
                type="number"
                min={1}
                max={3650}
                value={purgeDays}
                onChange={(e) => setPurgeDays(Number(e.target.value) || 30)}
              />
            </div>
            <button type="submit" className="btn">
              Bersihkan Data Lama
            </button>
          </form>
        </section>

        <section className="panel" aria-labelledby="prefs-heading">
          <div className="panel-head">
            <h2 id="prefs-heading">Pengaturan Kontrol & Keamanan API</h2>
          </div>

          {settings &&
            toggleRows.map((row) => {
              const enabled = settings[row.key] === "true";
              return (
                <div className="setting-row" key={row.key}>
                  <div className="setting-info">
                    <strong>{row.title}</strong>
                    <span>{row.desc}</span>
                  </div>
                  <button
                    type="button"
                    className={enabled ? "btn btn-primary" : "btn"}
                    aria-pressed={enabled}
                    onClick={async () => {
                      await updateSetting(row.key, enabled ? "false" : "true");
                      await loadAll(false);
                    }}
                  >
                    {enabled ? "Aktif" : "Nonaktif"}
                  </button>
                </div>
              );
            })}

          {autostart?.supported && (
            <div className="setting-row">
              <div className="setting-info">
                <strong>Jalankan Agent otomatis saat login Windows</strong>
                <span>
                  Mengelola jadwal Task Scheduler Windows (<code>AINetworkSecurityAgent</code>)
                </span>
              </div>
              <button
                type="button"
                className={autostart.enabled ? "btn btn-primary" : "btn"}
                aria-pressed={autostart.enabled}
                onClick={() => void handleToggleAutostart()}
              >
                {autostart.enabled ? "Aktif" : "Nonaktif"}
              </button>
            </div>
          )}

          {settings?.cloud_configured && (
            <div className="setting-row">
              <div className="setting-info">
                <strong>Sinkronisasi Outbox Cloud</strong>
                <span>Kirim antrean tertunda ke server cloud yang dikonfigurasi</span>
              </div>
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  try {
                    const res = await syncCloud();
                    setNotice(`Sinkronisasi selesai: ${res.sent} terkirim, ${res.failed} gagal.`);
                  } catch (err) {
                    setError(err instanceof Error ? err.message : "Sinkronisasi cloud gagal.");
                  }
                }}
              >
                Sinkronkan Sekarang
              </button>
            </div>
          )}

          <form
            className="record-list"
            style={{ paddingTop: "10px", borderTop: "1px solid var(--divider)" }}
            onSubmit={(e) => void handleSaveNotificationSettings(e)}
          >
            <div className="panel-head">
              <h3>Notifikasi & Jadwal Pemantauan</h3>
              <div className="record-tags">
                <span className={settings?.telegram_configured ? "tag tag-good" : "tag"}>
                  TELEGRAM: {settings?.telegram_configured ? "AKTIF" : "BELUM DIATUR"}
                </span>
                <span className={settings?.webhook_configured ? "tag tag-good" : "tag"}>
                  WEBHOOK: {settings?.webhook_configured ? "AKTIF" : "BELUM DIATUR"}
                </span>
              </div>
            </div>
            <div className="form-grid">
              <div className="field">
                <label htmlFor="notify-min">Batas severity notifikasi</label>
                <select
                  id="notify-min"
                  value={notifyMinDraft}
                  onChange={(e) =>
                    setNotifyMinDraft(e.target.value as "Info" | "Low" | "Medium" | "High")
                  }
                >
                  <option value="Info">Info (semua)</option>
                  <option value="Low">Low ke atas</option>
                  <option value="Medium">Medium ke atas</option>
                  <option value="High">High saja</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="scan-minutes">Interval scan website (menit)</label>
                <input
                  id="scan-minutes"
                  type="number"
                  min={1}
                  max={1440}
                  value={scanMinDraft}
                  onChange={(e) => setScanMinDraft(Number(e.target.value) || 15)}
                />
              </div>
              <div className="field">
                <label htmlFor="offline-minutes">Batas perangkat offline (menit)</label>
                <input
                  id="offline-minutes"
                  type="number"
                  min={1}
                  max={1440}
                  value={offlineMinDraft}
                  onChange={(e) => setOfflineMinDraft(Number(e.target.value) || 5)}
                />
              </div>
              <div className="field">
                <label htmlFor="tg-token">Telegram Bot Token (opsional)</label>
                <input
                  id="tg-token"
                  type="password"
                  value={tgTokenDraft}
                  onChange={(e) => setTgTokenDraft(e.target.value)}
                  placeholder={
                    settings?.telegram_configured
                      ? "Sudah tersimpan (isi untuk mengganti)"
                      : "123456:ABC-DEF..."
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="tg-chat">Telegram Chat ID</label>
                <input
                  id="tg-chat"
                  value={tgChatDraft}
                  onChange={(e) => setTgChatDraft(e.target.value)}
                  placeholder="Contoh: 123456789"
                />
              </div>
              <div className="field">
                <label htmlFor="webhook-url">Webhook URL (Discord / Slack)</label>
                <input
                  id="webhook-url"
                  type="url"
                  value={webhookDraft}
                  onChange={(e) => setWebhookDraft(e.target.value)}
                  placeholder="https://discord.com/api/webhooks/..."
                />
              </div>
            </div>
            <div className="record-actions">
              <button type="submit" className="btn btn-primary">
                Simpan Pengaturan Notifikasi
              </button>
              <button
                type="button"
                className="btn"
                disabled={testingNotify}
                onClick={() => void handleTestNotifications()}
              >
                {testingNotify ? "Mengirim Tes..." : "Kirim Notifikasi Tes"}
              </button>
            </div>
          </form>

          <form
            className="record-list"
            style={{ paddingTop: "10px", borderTop: "1px solid var(--divider)" }}
            onSubmit={(e) => void handleSaveLlmSettings(e)}
          >
            <div className="panel-head">
              <h3>Integrasi LLM Opsional (Analisis & Draf Perbaikan)</h3>
              <span className={settings?.llm_configured ? "tag tag-good" : "tag"}>
                {settings?.llm_configured ? "LLM AKTIF" : "MODE PLAYBOOK LOKAL"}
              </span>
            </div>
            <div className="form-grid">
              <div className="field">
                <label htmlFor="llm-url">Endpoint Chat Completions</label>
                <input
                  id="llm-url"
                  type="url"
                  value={llmUrlDraft}
                  onChange={(e) => setLlmUrlDraft(e.target.value)}
                  placeholder="https://api.openai.com/v1/chat/completions"
                />
              </div>
              <div className="field">
                <label htmlFor="llm-model">Nama Model</label>
                <input
                  id="llm-model"
                  value={llmModelDraft}
                  onChange={(e) => setLlmModelDraft(e.target.value)}
                  placeholder="gpt-4o-mini"
                />
              </div>
              <div className="field">
                <label htmlFor="llm-key">API Key LLM</label>
                <input
                  id="llm-key"
                  type="password"
                  value={llmKeyDraft}
                  onChange={(e) => setLlmKeyDraft(e.target.value)}
                  placeholder={
                    settings?.llm_configured
                      ? "Sudah tersimpan (isi untuk mengganti)"
                      : "Kosongkan untuk tetap memakai playbook lokal"
                  }
                />
              </div>
            </div>
            <div className="record-actions">
              <button type="submit" className="btn">
                Simpan Pengaturan LLM
              </button>
            </div>
          </form>

          <form
            className="record-list"
            style={{ paddingTop: "10px", borderTop: "1px solid var(--divider)" }}
            onSubmit={(e) => void handleSaveRouterSettings(e)}
          >
            <div className="panel-head">
              <h3>Integrasi Router (Blokir Perangkat Wi-Fi)</h3>
              <span className={settings?.router_configured ? "tag tag-good" : "tag"}>
                {settings?.router_configured
                  ? `TERHUBUNG (${settings.router_type.toUpperCase()})`
                  : "MODE MANUAL / INDIHOME"}
              </span>
            </div>
            <div className="form-grid">
              <div className="field">
                <label htmlFor="router-type">Tipe Router</label>
                <select
                  id="router-type"
                  value={routerTypeDraft}
                  onChange={(e) =>
                    setRouterTypeDraft(e.target.value as "manual" | "mikrotik" | "openwrt")
                  }
                >
                  <option value="manual">Manual / IndiHome ZTE, Huawei, FiberHome</option>
                  <option value="mikrotik">MikroTik (RouterOS v7 REST API)</option>
                  <option value="openwrt">OpenWrt (SSH Firewall)</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="router-host">IP / Host Router</label>
                <input
                  id="router-host"
                  value={routerHostDraft}
                  onChange={(e) => setRouterHostDraft(e.target.value)}
                  placeholder={overview?.network?.gateway || "192.168.1.1"}
                />
              </div>
              <div className="field">
                <label htmlFor="router-user">Username Admin Router</label>
                <input
                  id="router-user"
                  value={routerUserDraft}
                  onChange={(e) => setRouterUserDraft(e.target.value)}
                  placeholder="admin / root"
                />
              </div>
              <div className="field">
                <label htmlFor="router-pass">Password Admin Router</label>
                <input
                  id="router-pass"
                  type="password"
                  value={routerPassDraft}
                  onChange={(e) => setRouterPassDraft(e.target.value)}
                  placeholder={
                    settings?.router_configured
                      ? "Sudah tersimpan (isi untuk mengganti)"
                      : "Kosongkan bila memakai mode manual"
                  }
                />
              </div>
            </div>
            <div className="record-actions">
              <button type="submit" className="btn">
                Simpan Pengaturan Router
              </button>
            </div>
          </form>

          <form
            className="toolbar"
            style={{ paddingTop: "10px", borderTop: "1px solid var(--divider)" }}
            onSubmit={(e) => {
              e.preventDefault();
              setStoredApiKey(apiKeyDraft);
              setNotice("Kunci API lokal disimpan untuk sesi browser ini.");
              void loadAll(true);
            }}
          >
            <div className="field">
              <label htmlFor="api-key-input">
                Kunci API Lokal (isi jika AI_SECURITY_API_KEY diaktifkan)
              </label>
              <input
                id="api-key-input"
                type="password"
                value={apiKeyDraft}
                onChange={(e) => setApiKeyDraft(e.target.value)}
                placeholder="Kosongkan jika autentikasi kunci lokal tidak diaktifkan"
              />
            </div>
            <button type="submit" className="btn">
              Simpan Kunci
            </button>
          </form>

          <div
            className="record-list"
            style={{ paddingTop: "10px", borderTop: "1px solid var(--divider)" }}
          >
            <div className="panel-head">
              <h3>Autentikasi Multi-User (Admin / Viewer) & Audit Trail</h3>
              <span className={authStatus?.auth_enabled ? "tag tag-good" : "tag"}>
                {authStatus?.auth_enabled ? "LOGIN AKTIF" : "MODE LOKAL TERBUKA"}
              </span>
            </div>
            {!authStatus?.auth_enabled ? (
              <form className="record-list" onSubmit={(e) => void handleSetupAdmin(e)}>
                <p style={{ margin: 0, fontSize: "0.86rem", color: "var(--muted)" }}>
                  Buat akun Admin pertama untuk mengaktifkan layar login dan pemisahan role Admin vs
                  Viewer (hanya baca).
                </p>
                <div className="form-grid">
                  <div className="field">
                    <label htmlFor="setup-user">Username Admin</label>
                    <input
                      id="setup-user"
                      value={newUserDraft}
                      onChange={(e) => setNewUserDraft(e.target.value)}
                      minLength={3}
                      required
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="setup-pass">Password Admin (min 6 karakter)</label>
                    <input
                      id="setup-pass"
                      type="password"
                      value={newPassDraft}
                      onChange={(e) => setNewPassDraft(e.target.value)}
                      minLength={6}
                      required
                    />
                  </div>
                </div>
                <div className="record-actions">
                  <button type="submit" className="btn btn-primary">
                    Aktifkan Mode Login Multi-User
                  </button>
                </div>
              </form>
            ) : (
              <>
                <form className="record-list" onSubmit={(e) => void handleCreateUser(e)}>
                  <div className="form-grid">
                    <div className="field">
                      <label htmlFor="new-user">Tambah Pengguna</label>
                      <input
                        id="new-user"
                        value={newUserDraft}
                        onChange={(e) => setNewUserDraft(e.target.value)}
                        minLength={3}
                        required
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="new-pass">Password</label>
                      <input
                        id="new-pass"
                        type="password"
                        value={newPassDraft}
                        onChange={(e) => setNewPassDraft(e.target.value)}
                        minLength={6}
                        required
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="new-role">Role</label>
                      <select
                        id="new-role"
                        value={newRoleDraft}
                        onChange={(e) => setNewRoleDraft(e.target.value as "admin" | "viewer")}
                      >
                        <option value="viewer">Viewer (hanya baca)</option>
                        <option value="admin">Admin (kendali penuh)</option>
                      </select>
                    </div>
                  </div>
                  <div className="record-actions">
                    <button type="submit" className="btn">
                      Tambah Akun
                    </button>
                  </div>
                </form>
                <div className="record-list">
                  {users.map((u) => (
                    <div className="setting-row" key={u.id}>
                      <span>
                        <strong>{u.username}</strong> ({u.role.toUpperCase()})
                      </span>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={async () => {
                          try {
                            await deleteUser(u.id);
                            setUsers(await getUsers());
                            setAuditLogs(await getAuditLogs());
                          } catch (err) {
                            setError(err instanceof Error ? err.message : "Gagal menghapus pengguna.");
                          }
                        }}
                      >
                        Hapus
                      </button>
                    </div>
                  ))}
                </div>
              </>
            )}

            {auditLogs.length > 0 && (
              <details>
                <summary style={{ fontWeight: 600, fontSize: "0.9rem" }}>
                  Riwayat Audit Trail ({auditLogs.length} aksi terakhir)
                </summary>
                <div className="record-actions" style={{ marginTop: "8px" }}>
                  <button
                    type="button"
                    className="btn"
                    onClick={async () => {
                      const check = await verifyAuditLogs();
                      setNotice(
                        check.valid
                          ? `Integritas Audit Log VALID (${check.checked_entries} entri terverifikasi rantai SHA-256).`
                          : `PERINGATAN: Rantai hash Audit Log rusak pada ID: ${check.broken_ids.join(", ")}`
                      );
                    }}
                  >
                    Verifikasi Rantai Hash Audit Log
                  </button>
                </div>
                <div className="record-list" style={{ marginTop: "8px" }}>
                  {auditLogs.slice(0, 20).map((log) => (
                    <div className="kv-item" key={log.id}>
                      <span>
                        {log.actor} | {log.action} ({formatLocalTime(log.created_at)})
                      </span>
                      <strong className="mono">
                        {log.target || "-"} {log.detail ? `(${log.detail})` : ""}
                      </strong>
                    </div>
                  ))}
                </div>
              </details>
            )}
          </div>
        </section>
      </div>
    );
  }

  if (authStatus?.auth_enabled && !authStatus.authenticated) {
    return (
      <main
        style={{
          minHeight: "100dvh",
          display: "grid",
          placeItems: "center",
          padding: "20px",
        }}
      >
        <form
          className="panel"
          style={{ width: "min(420px, 100%)" }}
          onSubmit={(e) => void handleLogin(e)}
        >
          <div className="panel-head">
            <h1>Masuk ke AI Network Security</h1>
          </div>
          <p className="panel-sub" style={{ margin: 0 }}>
            Autentikasi multi-user aktif. Masukkan akun Admin atau Viewer Anda.
          </p>
          {error && (
            <div className="state-box error-box" role="alert">
              <strong>{error}</strong>
            </div>
          )}
          <div className="field">
            <label htmlFor="login-username">Username</label>
            <input
              id="login-username"
              value={loginUserDraft}
              onChange={(e) => setLoginUserDraft(e.target.value)}
              autoComplete="username"
              required
            />
          </div>
          <div className="field">
            <label htmlFor="login-password">Password</label>
            <input
              id="login-password"
              type="password"
              value={loginPassDraft}
              onChange={(e) => setLoginPassDraft(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>
          <button type="submit" className="btn btn-primary">
            Masuk
          </button>
        </form>
      </main>
    );
  }

  return (
    <>
      <a className="skip-link" href="#main-content">
        Lewati ke konten utama
      </a>

      <div className={railCollapsed ? "shell rail-collapsed" : "shell"}>
        <aside className="sidebar" aria-label="Bilah navigasi samping">
          <div className="sidebar-top">
            <span className="wordmark">AI Network Security</span>
            <button
              type="button"
              className="btn"
              aria-expanded={!railCollapsed}
              aria-label={railCollapsed ? "Perluas bilah menu" : "Ciutkan bilah menu"}
              onClick={() => setRailCollapsed((prev) => !prev)}
            >
              {railCollapsed ? ">>" : "<<"}
            </button>
          </div>
          {renderNavList()}
        </aside>

        <div className="workspace">
          <header className="topbar">
            <div className="topbar-title">
              <button
                ref={mobileMenuBtnRef}
                type="button"
                className="btn mobile-menu-btn"
                aria-expanded={mobileMenuOpen}
                aria-controls="mobile-drawer"
                onClick={() => setMobileMenuOpen(true)}
              >
                Menu
              </button>
              <div>
                <h1>{currentNav.label}</h1>
                <p className="topbar-meta">
                  Pemantau jaringan & website lokal Windows (hanya pemeriksaan pasif berizin)
                </p>
              </div>
            </div>
            <div className="topbar-actions">
              {nodes.length > 0 && (
                <select
                  className="node-select"
                  aria-label="Pilih lokasi atau node jaringan"
                  value={selectedNode}
                  onChange={(e) => setSelectedNode(e.target.value)}
                >
                  <option value="">Semua Lokasi ({nodes.length})</option>
                  {nodes.map((n) => (
                    <option key={n.node_name} value={n.node_name}>
                      {n.node_name} ({n.device_count} perangkat)
                    </option>
                  ))}
                </select>
              )}
              <button
                type="button"
                className="btn"
                aria-label={theme === "dark" ? "Ganti ke tema terang" : "Ganti ke tema gelap"}
                onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              >
                Tema: {theme === "dark" ? "Gelap" : "Terang"}
              </button>
              <button type="button" className="btn" onClick={() => void loadAll(true)}>
                Muat Ulang
              </button>
              {authStatus?.auth_enabled && authStatus.user && (
                <button type="button" className="btn" onClick={() => void handleLogout()}>
                  Keluar ({authStatus.user.username})
                </button>
              )}
            </div>
          </header>

          <main id="main-content" className="content">
            {error && (
              <div className="state-box error-box" role="alert">
                <strong>Gagal memuat atau memproses data: {error}</strong>
                <p>
                  Pastikan server API FastAPI berjalan di <code>127.0.0.1:8000</code> (jalankan{" "}
                  <code>start.bat</code>), dan periksa Kunci API Lokal di menu Laporan & Pengaturan bila
                  autentikasi diaktifkan.
                </p>
                <button type="button" className="btn" onClick={() => void loadAll(true)}>
                  Coba Lagi
                </button>
              </div>
            )}

            {notice && (
              <div className="notice-box" role="status">
                {notice}
              </div>
            )}

            {loading ? (
              <div className="state-box" role="status" aria-live="polite">
                <strong>Memuat data keamanan lokal dari server API...</strong>
                <p>Mengambil snapshot jaringan, daftar perangkat, website, dan peringatan terbaru.</p>
              </div>
            ) : (
              <>
                {view === "overview" && renderOverview()}
                {view === "network" && renderNetworkView()}
                {view === "devices" && renderDevicesView()}
                {view === "websites" && renderWebsitesView()}
                {view === "alerts" && renderAlertsView()}
                {view === "defense" && renderDefenseView()}
                {view === "settings" && renderSettingsView()}
              </>
            )}
          </main>

          <footer className="site-footer">
            <span>Penyimpanan lokal SQLite | Tanpa eksploitasi atau pemblokiran aktif</span>
            <span>Tampilan draf tanpa spesifikasi brand (ENERGY 1 / RHYTHM 1 / MOTION 1)</span>
          </footer>
        </div>
      </div>

      {mobileMenuOpen && (
        <div
          className="drawer-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setMobileMenuOpen(false);
              mobileMenuBtnRef.current?.focus();
            }
          }}
        >
          <div
            id="mobile-drawer"
            className="drawer-sheet"
            role="dialog"
            aria-modal="true"
            aria-label="Menu navigasi"
          >
            <div className="sidebar-top">
              <span className="wordmark">AI Network Security</span>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setMobileMenuOpen(false);
                  mobileMenuBtnRef.current?.focus();
                }}
              >
                Tutup
              </button>
            </div>
            {renderNavList()}
          </div>
        </div>
      )}

      {historyDevice && (
        <div
          className="backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setHistoryDevice(null);
          }}
        >
          <div
            className="dialog-box"
            role="dialog"
            aria-modal="true"
            aria-labelledby="device-history-title"
          >
            <div className="panel-head">
              <h2 id="device-history-title">
                Riwayat Perangkat:{" "}
                {historyDevice.custom_name || historyDevice.hostname || historyDevice.ip}
              </h2>
              <button
                ref={historyCloseBtnRef}
                type="button"
                className="btn"
                onClick={() => setHistoryDevice(null)}
              >
                Tutup
              </button>
            </div>
            {historyLoading ? (
              <p>Memuat riwayat perubahan perangkat...</p>
            ) : deviceHistoryRows.length === 0 ? (
              <p>Belum ada catatan perubahan untuk perangkat ini.</p>
            ) : (
              <div className="record-list">
                {deviceHistoryRows.map((row) => (
                  <div className="kv-item" key={row.id}>
                    <span>
                      {row.event_type} ({formatLocalTime(row.created_at)})
                    </span>
                    <strong className="mono">
                      {row.old_value ? `${row.old_value} -> ` : ""}
                      {row.new_value || "-"}
                    </strong>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {blockModalDevice && (
        <div
          className="backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setBlockModalDevice(null);
          }}
        >
          <div
            className="dialog-box"
            role="dialog"
            aria-modal="true"
            aria-labelledby="block-dialog-title"
          >
            <div className="panel-head">
              <h2 id="block-dialog-title">
                Blokir Perangkat:{" "}
                {blockModalDevice.custom_name ||
                  blockModalDevice.hostname ||
                  blockModalDevice.ip ||
                  blockModalDevice.mac}
              </h2>
              <button type="button" className="btn" onClick={() => setBlockModalDevice(null)}>
                Tutup
              </button>
            </div>
            <div className="kv-grid">
              <div className="kv-item">
                <span>MAC Address</span>
                <strong className="mono">{blockModalDevice.mac}</strong>
              </div>
              <div className="kv-item">
                <span>IP Terakhir</span>
                <strong className="mono">{blockModalDevice.ip || "-"}</strong>
              </div>
            </div>
            <div className="explain-box">
              <strong>
                {settings?.router_configured
                  ? `Mode Otomatis (${settings.router_type.toUpperCase()})`
                  : "Panduan Cepat Router IndiHome (ZTE / Huawei / FiberHome)"}
              </strong>
              {settings?.router_configured ? (
                <p style={{ margin: 0 }}>
                  Klik tombol Blokir di bawah untuk mengirim aturan blokir MAC langsung ke router{" "}
                  <code>{settings.router_host}</code>.
                </p>
              ) : (
                <ul>
                  <li>
                    <strong>ZTE F670/F609:</strong> Network → WLAN → Access Control List → Mode
                    Block → tempel MAC.
                  </li>
                  <li>
                    <strong>Huawei HG8245H:</strong> Security → WLAN MAC Filter → Blacklist → tempel
                    MAC.
                  </li>
                  <li>
                    <strong>FiberHome:</strong> Network → Wi-Fi → MAC Filtering → Deny → tempel MAC.
                  </li>
                </ul>
              )}
            </div>
            <div className="record-actions">
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(blockModalDevice.mac);
                    setNotice(`MAC ${blockModalDevice.mac} disalin ke clipboard.`);
                  } catch {
                    setError("Gagal menyalin MAC ke clipboard.");
                  }
                }}
              >
                Salin MAC
              </button>
              {overview?.network?.gateway && (
                <a
                  className="btn"
                  href={`http://${overview.network.gateway}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Buka Admin Router ({overview.network.gateway})
                </a>
              )}
              <button
                type="button"
                className="btn btn-danger"
                disabled={blockingDeviceId === blockModalDevice.id}
                onClick={() => void handleBlockDevice(blockModalDevice)}
              >
                {blockingDeviceId === blockModalDevice.id
                  ? "Memproses..."
                  : settings?.router_configured
                  ? "Blokir di Router Sekarang"
                  : "Tandai Diblokir (Alarm High)"}
              </button>
            </div>
          </div>
        </div>
      )}

      {planFinding && (
        <div
          className="backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) setPlanFinding(null);
          }}
        >
          <form
            className="dialog-box"
            role="dialog"
            aria-modal="true"
            aria-labelledby="plan-dialog-title"
            onSubmit={(e) => void handleCreatePlan(e)}
          >
            <div className="panel-head">
              <h2 id="plan-dialog-title">Rencana Perbaikan: {planFinding.title}</h2>
              <button type="button" className="btn" onClick={() => setPlanFinding(null)}>
                Batal
              </button>
            </div>
            <div className="field">
              <label htmlFor="plan-textarea">Langkah perubahan yang akan dilakukan pada server</label>
              <textarea
                id="plan-textarea"
                value={planText}
                onChange={(e) => setPlanText(e.target.value)}
                minLength={10}
                required
              />
            </div>
            <div className="record-actions">
              <button type="submit" className="btn btn-primary">
                Simpan Rencana
              </button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}
