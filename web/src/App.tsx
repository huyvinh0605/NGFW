import { editableConfig, configEditPayload } from "./editableConfig";
import { FormEvent, ReactNode, createContext, useContext, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, APIError, subscribeUnauthorized, errorMessage, persistToken, storedToken, terminateRuntimeSession } from "./api";
import { accessLabel, accountsAbsent, canAccess, resolveAccess, validUser, type AccessAction, type AccessState } from "./authAccess";
import {
  pushConsoleNavigation,
  readConsoleNavigation,
  replaceConsoleNavigation,
  subscribeConsoleNavigation,
} from "./navigation";
import {
  normalizeAuditPage,
  normalizeBlocks,
  normalizeConfigExport,
  normalizeHealth,
  normalizeMLStatus,
  normalizeReputation,
  normalizeSessionDetail,
  normalizeSessionPage,
  normalizeStats,
} from "./runtimeData";
import { ApplicationPicker, ServicePicker, ZonePicker, serializeServices, serviceEntries } from "./policyFields";
import { normalizeInspectionCapabilities, normalizeInspectionHealth } from "./inspectionData";
import { EventsPanel } from "./eventViewer";
import { NetworkServicesPage } from "./networkServices/Page";
import { VlanPanel } from "./network/VlanPanel";
import { eventKey, formatEndpoint, needsAttention } from "./eventData";
import { useEventFeed, type EventMonitor } from "./useEventFeed";
import { ApplicationBadge, InspectionBadge, InspectionHealthPanel, SessionInspectionDetails } from "./inspectionComponents";
import { authenticatedSocketProtocols, closeSocketAfterOpen, INITIAL_WEBSOCKET_DIAL_DELAY_MS, reconnectDelay } from "./wsLifecycle";
import type {
  AuditEntry,
  ConfigExport,
  Health,
  InspectionCapabilities,
  InspectionHealth,
  MLStatus,
  NGFWConfig,
  Page,
  ReputationEntry,
  SecurityEvent,
  SecurityPolicy,
  SecurityProfile,
  Session,
  SessionDetail,
  Stats,
  TemporaryBlock,
  User,
} from "./types";

type IconName =
  | "overview"
  | "sessions"
  | "threats"
  | "policy"
  | "network"
  | "configuration"
  | "system"
  | "refresh"
  | "search"
  | "plus"
  | "close"
  | "chevron"
  | "shield"
  | "lock"
  | "logout"
  | "check"
  | "warning"
  | "trash"
  | "edit"
  | "menu";

const iconPaths: Record<IconName, ReactNode> = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></>,
  sessions: <><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="7" cy="6" r="1" fill="currentColor" stroke="none"/><circle cx="17" cy="12" r="1" fill="currentColor" stroke="none"/><circle cx="10" cy="18" r="1" fill="currentColor" stroke="none"/></>,
  threats: <><path d="M12 3 2.8 19a1.3 1.3 0 0 0 1.1 2h16.2a1.3 1.3 0 0 0 1.1-2L12 3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></>,
  policy: <><path d="M6 3h12a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z"/><path d="m8 9 2 2 4-4M8 16h8"/></>,
  network: <><rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4M5 16v-2h14v2"/></>,
  configuration: <><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-2.83 2.83-.06-.06a1.7 1.7 0 0 0-1.88-.34 1.7 1.7 0 0 0-1.03 1.56V21h-4v-.08A1.7 1.7 0 0 0 9 19.37a1.7 1.7 0 0 0-1.88.34l-.06.06-2.83-2.83.06-.06A1.7 1.7 0 0 0 4.63 15 1.7 1.7 0 0 0 3.08 14H3v-4h.08A1.7 1.7 0 0 0 4.63 9a1.7 1.7 0 0 0-.34-1.88l-.06-.06 2.83-2.83.06.06A1.7 1.7 0 0 0 9 4.63 1.7 1.7 0 0 0 10 3.08V3h4v.08A1.7 1.7 0 0 0 15 4.63a1.7 1.7 0 0 0 1.88-.34l.06-.06 2.83 2.83-.06.06A1.7 1.7 0 0 0 19.37 9 1.7 1.7 0 0 0 20.92 10H21v4h-.08A1.7 1.7 0 0 0 19.4 15Z"/></>,
  system: <><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M8 21h8M12 18v3M7 9h2M7 13h5"/></>,
  refresh: <><path d="M20 6v5h-5"/><path d="M19 11a7.5 7.5 0 1 0 .4 4"/></>,
  search: <><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></>,
  plus: <path d="M12 5v14M5 12h14"/>,
  close: <path d="m6 6 12 12M18 6 6 18"/>,
  chevron: <path d="m9 18 6-6-6-6"/>,
  shield: <><path d="M12 2 4 5v6c0 5.2 3.3 9.1 8 11 4.7-1.9 8-5.8 8-11V5l-8-3Z"/><path d="m8.5 12 2.2 2.2 4.8-5"/></>,
  lock: <><rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></>,
  logout: <><path d="M10 17l5-5-5-5M15 12H3"/><path d="M14 3h5a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-5"/></>,
  check: <path d="m5 12 4 4L19 6"/>,
  warning: <><path d="M12 3 2.8 19a1.3 1.3 0 0 0 1.1 2h16.2a1.3 1.3 0 0 0 1.1-2L12 3Z"/><path d="M12 9v4M12 17h.01"/></>,
  trash: <><path d="M4 7h16M9 7V4h6v3M7 7l1 14h8l1-14M10 11v6M14 11v6"/></>,
  edit: <><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L8 18l-4 1 1-4Z"/></>,
  menu: <path d="M4 7h16M4 12h16M4 17h16"/>,
};

function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">{iconPaths[name]}</svg>;
}

const navItems: Array<{ page: Page; label: string; icon: IconName }> = [
  { page: "overview", label: "Tổng quan", icon: "overview" },
  { page: "sessions", label: "Sessions", icon: "sessions" },
  { page: "threats", label: "Sự kiện & kiểm soát", icon: "threats" },
  { page: "policy", label: "Chính sách", icon: "policy" },
  { page: "network", label: "Mạng", icon: "network" },
  { page: "network-services", label: "Dịch vụ mạng M5", icon: "network" },
  { page: "configuration", label: "Cấu hình", icon: "configuration" },
  { page: "system", label: "Hệ thống", icon: "system" },
];

const pageMeta: Record<Page, { title: string; subtitle: string }> = {
  overview: { title: "Tổng quan runtime", subtitle: "Trạng thái M1/M2 và session theo thời gian thực" },
  sessions: { title: "Sessions", subtitle: "Theo dõi tuple, zone và quyết định L3/L4" },
  threats: { title: "Sự kiện & kiểm soát", subtitle: "Cảnh báo bảo mật, request M4 và chẩn đoán runtime" },
  policy: { title: "Chính sách bảo mật", subtitle: "Thứ tự first-match và profile áp dụng cho traffic" },
  network: { title: "Hạ tầng mạng", subtitle: "Interface, zone, route và NAT trong candidate hiện tại" },
  "network-services": { title: "Dịch vụ mạng M5", subtitle: "Routing, WAN, HAProxy và HA trong Candidate hiện tại" },
  configuration: { title: "Cấu hình JSON nâng cao", subtitle: "Biên tập toàn bộ Candidate trong cùng workflow cấu hình" },
  system: { title: "Trạng thái hệ thống", subtitle: "Sức khỏe thành phần và giới hạn vận hành" },
};

const pageShortLabel: Record<Page, string> = {
  overview: "Tổng quan",
  sessions: "Sessions",
  threats: "Sự kiện & kiểm soát",
  policy: "Chính sách",
  network: "Mạng",
  "network-services": "Dịch vụ mạng M5",
  configuration: "Cấu hình JSON",
  system: "Hệ thống",
};

function cx(...names: Array<string | false | null | undefined>) { return names.filter(Boolean).join(" "); }
function formatNumber(value: number | undefined) { return new Intl.NumberFormat("vi-VN").format(value ?? 0); }
function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" }).format(date);
}
function relativeTime(value?: string) {
  if (!value) return "chưa có";
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) return "chưa có";
  const seconds = Math.round((timestamp - Date.now()) / 1000);
  if (Math.abs(seconds) < 60) return "vừa xong";
  const formatter = new Intl.RelativeTimeFormat("vi", { numeric: "auto" });
  if (Math.abs(seconds) < 3600) return formatter.format(Math.round(seconds / 60), "minute");
  if (Math.abs(seconds) < 86400) return formatter.format(Math.round(seconds / 3600), "hour");
  return formatter.format(Math.round(seconds / 86400), "day");
}
function formatBytes(value: number | undefined) {
  const bytes = value ?? 0;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}
function riskClass(score: number) { return score >= 80 ? "critical" : score >= 60 ? "high" : score >= 30 ? "medium" : "low"; }
function severityClass(severity: unknown) {
  const normalized = typeof severity === "string" ? severity.trim().toLowerCase() : "";
  return ["info", "low", "medium", "high", "critical"].includes(normalized) ? normalized : "info";
}
function objectChanged(a: unknown, b: unknown) { return JSON.stringify(a) !== JSON.stringify(b); }
function defaultInspectionConfig(): NonNullable<NGFWConfig["inspection"]> {
  return { enabled: true, include_management: false, limits: { eve_line_bytes: 1048576, normalized_event_bytes: 8192, observation_queue_items: 4096, observation_queue_bytes: 8388608, security_events: 5000, security_event_bytes: 16777216, correlation_pending: 2048, correlation_wait_ms: 2000, recent_sessions: 5000, recent_session_ttl_seconds: 60, app_detection_timeout_ms: 5000 } };
}

const AccessContext = createContext<AccessState | undefined>(undefined);
function useActionPermission(action: AccessAction) {
  const access = useContext(AccessContext);
  return access ? canAccess(access, action) : true;
}

function Button({ children, icon, variant = "secondary", busy, permission, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { icon?: IconName; variant?: "primary" | "secondary" | "ghost" | "danger"; busy?: boolean; permission?: AccessAction }) {
  const access = useContext(AccessContext);
  const denied = permission && access ? !canAccess(access, permission) : undefined;
  return <button {...props} className={cx("button", `button-${variant}`, props.className)} disabled={denied === true ? true : busy || props.disabled}>{busy ? <span className="spinner"/> : icon ? <Icon name={icon} size={16}/> : null}<span>{children}</span></button>;
}

function Badge({ children, tone = "neutral" }: { children: ReactNode; tone?: string }) {
  return <span className={cx("badge", `badge-${tone}`)}>{children}</span>;
}

function EmptyState({ icon, title, description }: { icon: IconName; title: string; description: string }) {
  return <div className="empty-state"><div className="empty-icon"><Icon name={icon} size={22}/></div><strong>{title}</strong><p>{description}</p></div>;
}

type LiveData = {
  health: Health | null;
  stats: Stats | null;
  sessions: Session[];
  events: SecurityEvent[];
  blocks: TemporaryBlock[];
  reputation: ReputationEntry[];
  audit: AuditEntry[];
  ml: MLStatus | null;
  inspection: InspectionHealth | null;
  inspectionCapabilities: InspectionCapabilities | null;
};

type SourceStatus = { updated?: string; error?: string };

const emptyLive: LiveData = { health: null, stats: null, sessions: [], events: [], blocks: [], reputation: [], audit: [], ml: null, inspection: null, inspectionCapabilities: null };

export default function App() {
  const initialNavigation = useRef(readConsoleNavigation(window.location.hash, window.history.state)).current;
  const [page, setPage] = useState<Page>(initialNavigation.page);
  const [pageOrigin, setPageOrigin] = useState<Page | undefined>(initialNavigation.from);
  const [threatTab, setThreatTab] = useState<ThreatTab>("events");
  const [followedSession, setFollowedSession] = useState<string | undefined>(initialNavigation.session);
  const [menuOpen, setMenuOpen] = useState(false);
  const [live, setLive] = useState<LiveData>(emptyLive);
  const [sessionConnectionType, setSessionConnectionType] = useState<"FORWARD" | "IN" | "OUT" | "ALL">("FORWARD");
  const sessionConnectionTypeRef = useRef(sessionConnectionType);
  sessionConnectionTypeRef.current = sessionConnectionType;
  const [config, setConfig] = useState<ConfigExport | null>(null);
  const [initialLoading, setInitialLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [connectionError, setConnectionError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<string>();
  const [token, setToken] = useState(storedToken);
  const eventMonitor = useEventFeed(token);
  const credentialEpoch = useRef(0);
  const [credentialVersion, setCredentialVersion] = useState(0);
  const configurationDraft = useRef<ConfigurationDraft | null>(null);
  useEffect(() => {
    const protectDraft = (event: BeforeUnloadEvent) => {
      if (!configurationDraft.current?.dirty) return;
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", protectDraft);
    return () => window.removeEventListener("beforeunload", protectDraft);
  }, []);

  const credentialToken = useRef(token);
  const credentialAbort = useRef(new AbortController());
  const [sourceStatus, setSourceStatus] = useState<Record<string, SourceStatus>>({});
  const [user, setUser] = useState<User | null>(null);
  const [access, setAccess] = useState<AccessState>({ status: token ? "checking" : "anonymous" });
  const accessRef = useRef(access);
  const updateAccess = useCallback((value: AccessState) => { accessRef.current = value; setAccess(value); }, []);
  const [accessOpen, setAccessOpen] = useState(false);
  const [toast, setToast] = useState<{ tone: "success" | "error" | "info"; message: string } | null>(null);
  const liveLoading = useRef<symbol | null>(null);
  const configLoading = useRef<symbol | null>(null);
  const liveError = useRef("");
  const configError = useRef("");
  const commitInFlight = useRef<number | null>(null);

  const refreshConnectionError = useCallback(() => {
    setConnectionError(liveError.current || configError.current);
  }, []);

  const notify = useCallback((tone: "success" | "error" | "info", message: string) => setToast({ tone, message }), []);
  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 4200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const changeCredential = useCallback((value: string, nextUser: User | null = null) => {
    configurationDraft.current = null;
    credentialEpoch.current++;
    setCredentialVersion(credentialEpoch.current);
    credentialToken.current = value;
    credentialAbort.current.abort();
    credentialAbort.current = new AbortController();
    liveLoading.current = null;
    configLoading.current = null;
    persistToken(value);
    setToken(value);
    setUser(nextUser);
    updateAccess({ status: value ? "checking" : "anonymous" });
    setLive(emptyLive);
    setConfig(null);
    setSourceStatus({});
    setLastUpdated(undefined);
    setFollowedSession(undefined);
    setRefreshing(false);
    setInitialLoading(false);
    liveError.current = "";
    configError.current = "";
    setConnectionError("");
    setToast(null);
  }, []);

  useEffect(() => {
    const owner = credentialEpoch.current;
    const controller = new AbortController();
    void resolveAccess(token, controller.signal).then(result => {
      if (controller.signal.aborted || owner !== credentialEpoch.current) return;
      if (result.status === "rejected") changeCredential("");
      // Anonymous capability discovery must not erase an explicit rejection.
      if (!token && accessRef.current.status === "rejected") {
        updateAccess({ ...accessRef.current, accounts: result.accounts });
      } else updateAccess(result);
      setUser(result.status === "account" ? result.user! : null);
    });
    return () => controller.abort();
  }, [token, credentialVersion, changeCredential, updateAccess]);

  useEffect(() => subscribeUnauthorized((requestToken) => {
    if (requestToken !== credentialToken.current || !["account", "api-token"].includes(accessRef.current.status)) return;
    changeCredential("");
    updateAccess({ status: "rejected", message: "Phiên xác thực đã hết hiệu lực; hãy đăng nhập lại" });
  }), [changeCredential, updateAccess]);

  useEffect(() => {
    const sync = (event: StorageEvent) => {
      if (event.key === null || event.key === "ngfw.console.token") changeCredential(storedToken());
    };
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, [changeCredential]);

  const loadLive = useCallback(async (quiet = false) => {
    if (token !== credentialToken.current || liveLoading.current) return;
    const owner = credentialEpoch.current, request = Symbol();
    const current = () => owner === credentialEpoch.current && liveLoading.current === request;
    const signal = credentialAbort.current.signal;
    liveLoading.current = request;
    if (!quiet) setRefreshing(true);
    try {
      const labels = ["health", "sessions", "blocks", "stats", "ML", "reputation", "audit", "inspection health", "inspection capabilities"];
      const paths = ["/api/v1/health", `/api/v1/sessions${sessionConnectionType === "ALL" ? "" : `?connection_type=${sessionConnectionType}`}`, "/api/v1/blocks", "/api/v1/stats/system", "/api/v1/ml/status", "/api/v1/reputation", "/api/v1/audit?limit=250", "/api/v1/inspection/health", "/api/v1/inspection/capabilities"];
      const normalizers: Array<(value: unknown) => unknown> = [normalizeHealth, normalizeSessionPage, normalizeBlocks, normalizeStats, normalizeMLStatus, normalizeReputation, normalizeAuditPage, normalizeInspectionHealth, normalizeInspectionCapabilities];
      const results = await Promise.allSettled(paths.map(async (path, index) => {
        const normalized = normalizers[index](await api<unknown>(path, { signal }, token));
        if (normalized === null) throw new Error("API trả về dữ liệu không hợp lệ");
        return normalized;
      }));
      if (!current()) return;
      const matchingFilter = sessionConnectionTypeRef.current === sessionConnectionType;
      const read = <T,>(index: number, previous: T): T => results[index].status === "fulfilled" ? (results[index] as PromiseFulfilledResult<T>).value : previous;
      setLive(previous => owner !== credentialEpoch.current ? previous : ({
        ...previous, health: read(0, previous.health), sessions: matchingFilter ? read(1, previous.sessions) : previous.sessions,
        blocks: read(2, previous.blocks), stats: read(3, previous.stats), ml: read(4, previous.ml), reputation: read(5, previous.reputation),
        audit: read(6, previous.audit), inspection: read(7, previous.inspection), inspectionCapabilities: read(8, previous.inspectionCapabilities),
      }));
      const updated = new Date().toISOString();
      setSourceStatus(previous => {
        if (owner !== credentialEpoch.current) return previous;
        const next = { ...previous };
        results.forEach((result, index) => {
          if (index === 1 && !matchingFilter) return;
          next[labels[index]] = result.status === "fulfilled" ? { updated } : { ...previous[labels[index]], error: errorMessage(result.reason) };
        });
        return next;
      });
      const failures = results.flatMap((result, index) => result.status === "rejected" && (index !== 1 || matchingFilter) ? [`${labels[index]}: ${errorMessage(result.reason)}`] : []);
      liveError.current = failures.length ? `Một số nguồn dữ liệu tạm thời không khả dụng (${failures.join("; ")})` : "";
      if (results.every(result => result.status === "fulfilled")) setLastUpdated(updated);
      refreshConnectionError();
    } finally {
      if (current()) {
        liveLoading.current = null;
        setInitialLoading(false);
        setRefreshing(false);
      }
    }
  }, [refreshConnectionError, sessionConnectionType, token, credentialVersion]);

  const loadConfig = useCallback(async () => {
    if (token !== credentialToken.current || configLoading.current) return false;
    const owner = credentialEpoch.current, request = Symbol();
    const current = () => owner === credentialEpoch.current && configLoading.current === request;
    configLoading.current = request;
    try {
      const normalized = normalizeConfigExport(await api<unknown>("/api/v1/config", { signal: credentialAbort.current.signal }, token));
      if (!current()) return false;
      if (!normalized) throw new Error("API trả về cấu hình không hợp lệ");
      setConfig(normalized);
      setSourceStatus(previous => ({ ...previous, config: { updated: new Date().toISOString() } }));
      configError.current = "";
      refreshConnectionError();
      return true;
    } catch (error) {
      if (!current()) return false;
      configError.current = errorMessage(error);
      setSourceStatus(previous => ({ ...previous, config: { ...previous.config, error: errorMessage(error) } }));
      refreshConnectionError();
      return false;
    } finally {
      if (current()) configLoading.current = null;
    }
  }, [refreshConnectionError, token, credentialVersion]);

  useEffect(() => {
    const initialTimer = window.setTimeout(() => {
      void loadLive();
      void loadConfig();
    }, 0);
    const timer = window.setInterval(() => void loadLive(true), 5000);
    return () => {
      window.clearTimeout(initialTimer);
      window.clearInterval(timer);
    };
  }, [loadConfig, loadLive]);

  useEffect(() => {
    if (!window.location.hash) replaceConsoleNavigation(window, initialNavigation);
    return subscribeConsoleNavigation(window, (entry) => {
      setPage(entry.page);
      setPageOrigin(entry.from);
      setFollowedSession(entry.session);
      setMenuOpen(false);
    });
  }, [initialNavigation]);

  useEffect(() => {
    if (!token) return;
    const owner = credentialEpoch.current;
    let stopped = false;
    const sockets = new Set<WebSocket>();
    const timers = new Set<number>();
    const startTimers = new Set<number>();
    const current = new Map<string, WebSocket>();
    const attempts = new Map<string, number>();
    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    const connect = <T,>(path: string, receive: (data: T, messageType: string) => void) => {
      const open = () => {
        if (stopped) return;
        const active = current.get(path);
        if (active && (active.readyState === WebSocket.CONNECTING || active.readyState === WebSocket.OPEN)) return;
        const socket = new WebSocket(`${scheme}://${window.location.host}${path}`, authenticatedSocketProtocols(token));
        sockets.add(socket);
        current.set(path, socket);
        socket.onopen = () => {
          if (current.get(path) !== socket) {
            closeSocketAfterOpen(socket, "superseded connection");
            return;
          }
          attempts.set(path, 0);
          if (stopped) closeSocketAfterOpen(socket);
        };
        socket.onmessage = (message) => {
          if (stopped || owner !== credentialEpoch.current || current.get(path) !== socket) return;
          try {
            const envelope = JSON.parse(String(message.data)) as { success?: unknown; type?: unknown; data?: T };
            if (envelope && envelope.success === true) receive(envelope.data as T, typeof envelope.type === "string" ? envelope.type : "event");
          } catch { /* polling remains the fallback for malformed frames */ }
        };
        socket.onerror = () => { /* onclose schedules a bounded reconnect */ };
        socket.onclose = () => {
          sockets.delete(socket);
          if (current.get(path) !== socket) return;
          current.delete(path);
          if (!stopped) {
            const attempt = attempts.get(path) ?? 0;
            attempts.set(path, attempt + 1);
            const timer = window.setTimeout(() => { timers.delete(timer); open(); }, reconnectDelay(attempt));
            timers.add(timer);
          }
        };
      };
      // React StrictMode mounts, cleans up, and mounts effects again in dev.
      // Leave enough time for that probe to finish before dialing, otherwise
      // the first socket is opened only to be closed during its handshake and
      // Vite reports a misleading EPIPE on the browser-facing socket.
      const timer = window.setTimeout(() => { startTimers.delete(timer); open(); }, INITIAL_WEBSOCKET_DIAL_DELAY_MS);
      startTimers.add(timer);
    };
    connect<unknown>("/ws/stats", (stats) => {
      try {
        const normalized = normalizeStats(stats);
        setLive((current) => owner === credentialEpoch.current && !stopped ? ({ ...current, stats: normalized }) : current);
      } catch { /* polling remains the fallback for malformed frames */ }
    });
    return () => {
      stopped = true;
      startTimers.forEach((timer) => window.clearTimeout(timer));
      timers.forEach((timer) => window.clearTimeout(timer));
      sockets.forEach((socket) => closeSocketAfterOpen(socket));
      current.clear();
    };
  }, [loadLive, token]);

  const requireAccess = useCallback((action: AccessAction = "operator") => {
    if (canAccess(accessRef.current, action)) return true;
    setAccessOpen(true);
    notify("info", accessRef.current.status === "account" ? "Vai trò hiện tại không được phép thực hiện thao tác này" : "Cần xác minh quyền truy cập trước khi thay đổi");
    return false;
  }, [notify]);

  const requireConfigAccess = useCallback((action: AccessAction = "operator") => {
    if (!config || configError.current) {
      notify("error", "Chưa có cấu hình mới nhất từ API. Hãy tải lại cấu hình trước khi thay đổi.");
      return false;
    }
    return requireAccess(action);
  }, [config, notify, requireAccess]);

  const savePolicies = useCallback(async (policies: SecurityPolicy[]) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireConfigAccess()) return false;
    try {
      await api<SecurityPolicy[]>("/api/v1/policies", { method: "PUT", body: JSON.stringify(configEditPayload(config!.candidate, { ...config!.candidate, policies }).policies) }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Đã cập nhật policy vào Candidate; hãy Validate trước Commit");
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      // Refresh after a rejected request so the editor/table reflect the
      // authoritative Candidate rather than retaining a local optimistic row.
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [config, loadConfig, notify, requireConfigAccess, token]);

  const saveCandidate = useCallback(async (candidate: NGFWConfig, reportError?: (error: unknown) => void, exactJSON = false) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireConfigAccess("admin")) return false;
    try {
      const latest = normalizeConfigExport(await api<unknown>("/api/v1/config", {}, token));
      if (owner !== credentialEpoch.current) return false;
      if (!latest || !config || objectChanged(editableConfig(latest.candidate), editableConfig(config.candidate)) || latest.version.version !== config.version.version) {
        await loadConfig();
        throw new Error("Candidate hoặc Running đã thay đổi ở phiên khác; đã chặn Save để tránh ghi đè. Backend chưa có Candidate revision guard nguyên tử; chỉ một người ghi tại một thời điểm.");
      }
      await api<NGFWConfig>("/api/v1/config/candidate", { method: "PUT", body: JSON.stringify(exactJSON ? candidate : configEditPayload(config!.candidate, candidate)) }, token);
      if (owner !== credentialEpoch.current) return false;
      if (!await loadConfig()) throw new Error("Candidate đã lưu nhưng chưa đọc lại được cấu hình. Bấm Làm mới để xác nhận trước khi tiếp tục.");
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Candidate đã được lưu; hãy Validate trước Commit");
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      reportError?.(error);
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [config, loadConfig, notify, requireConfigAccess, token]);

  const validateCandidate = useCallback(async (reportError?: (error: unknown) => void) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireConfigAccess()) return false;
    try {
      await api<{ valid: boolean }>("/api/v1/policies/validate", { method: "POST" }, token);
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Candidate hợp lệ. Nếu Candidate khác Running, nút Commit sẽ được bật.");
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      reportError?.(error);
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [config, loadConfig, notify, requireConfigAccess, token]);

  const commitCandidate = useCallback(async (comment: string) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (commitInFlight.current === owner || !requireConfigAccess("admin") || !config) return false;
    commitInFlight.current = owner;
    try {
      const committed = await api<{ version: number }>("/api/v1/policies/commit", {
        method: "POST",
        body: JSON.stringify({ expected_version: config.version.version, author: user?.username ?? "console", comment: comment || "UI commit" }),
      }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      if (!Number.isSafeInteger(committed?.version)) throw new Error("API chưa cung cấp version đã áp dụng; hãy kiểm tra Running/audit");
      notify("success", `Đã kích hoạt cấu hình phiên bản ${committed.version}`);
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", error instanceof APIError && ["TIMEOUT", "NETWORK_ERROR", "INVALID_RESPONSE"].includes(error.code) ? "Chưa xác định kết quả thao tác. Đang đọc lại Running; kiểm tra Audit trước khi thử lại. " + errorMessage(error) : errorMessage(error));
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      return false;
    } finally {
      if (commitInFlight.current === owner) commitInFlight.current = null;
    }
  }, [config, loadConfig, notify, requireConfigAccess, token, user]);

  const rollback = useCallback(async () => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (commitInFlight.current === owner || !requireConfigAccess("admin") || !window.confirm("Rollback sẽ khôi phục cấu hình previous known-good và áp dụng xuống kernel. Đây không phải Hủy nháp. Tiếp tục?")) return false;
    commitInFlight.current = owner;
    try {
      await api("/api/v1/policies/rollback", { method: "POST" }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Đã rollback về cấu hình trước");
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", error instanceof APIError && ["TIMEOUT", "NETWORK_ERROR", "INVALID_RESPONSE"].includes(error.code) ? "Chưa xác định kết quả thao tác. Đang đọc lại Running; kiểm tra Audit trước khi thử lại. " + errorMessage(error) : errorMessage(error));
      if (owner !== credentialEpoch.current) return false;
      await loadConfig();
      if (owner !== credentialEpoch.current) return false;
      return false;
    } finally {
      if (commitInFlight.current === owner) commitInFlight.current = null;
    }
  }, [config, loadConfig, notify, requireConfigAccess, token]);

  const terminateSession = useCallback(async (id: string) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    const session = live.sessions.find(item => item.id === id);
    const tuple = session ? `${formatEndpoint(session.client_ip, session.client_port)} → ${formatEndpoint(session.server_ip, session.server_port)} (${session.protocol})` : "Tuple chưa có trong trang hiện tại";
    if (!requireAccess() || !window.confirm(`Thu hồi đúng phiên ${id}\n${tuple}\nXóa conntrack của phiên này; không gửi TCP RST. Tiếp tục?`)) return false;
    try {
      await terminateRuntimeSession(id, token);
      if (owner !== credentialEpoch.current) return false;
      await loadLive(true);
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Đã thu hồi session và xóa conntrack; không gửi TCP RST");
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [live.sessions, loadLive, notify, requireAccess, token]);

  const addBlock = useCallback(async (input: { indicator: string; reason: string; minutes: number; source_event?: string }) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireAccess()) return false;
    try {
      await api<TemporaryBlock>("/api/v1/blocks", {
        method: "POST",
        body: JSON.stringify({ indicator: input.indicator, reason: input.reason, source_event: input.source_event, expires_at: new Date(Date.now() + input.minutes * 60_000).toISOString() }),
      }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadLive(true);
      if (owner !== credentialEpoch.current) return false;
      notify("success", `Đã chặn tạm thời ${input.indicator}`);
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [live.sessions, loadLive, notify, requireAccess, token]);

  const deleteBlock = useCallback(async (id: string) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireAccess()) return false;
    try {
      await api(`/api/v1/blocks/${encodeURIComponent(id)}`, { method: "DELETE" }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadLive(true);
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Đã gỡ temporary block");
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [live.sessions, loadLive, notify, requireAccess, token]);

  const addReputation = useCallback(async (entry: ReputationEntry) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireAccess()) return false;
    try {
      await api("/api/v1/reputation", { method: "POST", body: JSON.stringify(entry) }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadLive(true);
      if (owner !== credentialEpoch.current) return false;
      notify("success", `Đã cập nhật reputation cho ${entry.indicator}`);
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [live.sessions, loadLive, notify, requireAccess, token]);

  const deleteReputation = useCallback(async (indicator: string) => {
    const owner = credentialEpoch.current;
    if (token !== credentialToken.current) return false;
    if (!requireAccess()) return false;
    try {
      await api(`/api/v1/reputation?indicator=${encodeURIComponent(indicator)}`, { method: "DELETE" }, token);
      if (owner !== credentialEpoch.current) return false;
      await loadLive(true);
      if (owner !== credentialEpoch.current) return false;
      notify("success", "Đã xóa reputation indicator");
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [live.sessions, loadLive, notify, requireAccess, token]);

  const authenticate = useCallback(async (username: string, password: string) => {
    const owner = credentialEpoch.current;
    try {
      const result = await api<{ token: string; user: User }>("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }, "");
      if (owner !== credentialEpoch.current) return false;
      if (!result.token || !validUser(result.user) || !result.user.enabled) throw new Error("Phản hồi đăng nhập không hợp lệ");
      changeCredential(result.token, result.user);
      setAccessOpen(false);
      notify("success", `Đã đăng nhập với vai trò ${result.user.role}`);
      return true;
    } catch (error) {
      if (owner !== credentialEpoch.current) return false;
      notify("error", errorMessage(error));
      return false;
    }
  }, [changeCredential, notify]);

  const useAPIToken = useCallback((value: string) => {
    const clean = value.trim();
    changeCredential(clean);
    setAccessOpen(false);
    notify("info", "Đang xác minh token với appliance");
  }, [changeCredential, notify]);

  const signOut = useCallback(async () => {
    const previous = credentialToken.current;
    const wasAccount = accessRef.current.status === "account";
    changeCredential("");
    const owner = credentialEpoch.current;
    notify("info", wasAccount ? "Đã xóa phiên trên trình duyệt; đang đăng xuất khỏi máy chủ" : "Đã xóa token khỏi trình duyệt. Token API trên máy chủ không bị thu hồi.");
    if (previous) {
      try {
        await api("/api/v1/auth/logout", { method: "POST" }, previous);
        if (wasAccount && owner === credentialEpoch.current) notify("info", "Đã đăng xuất khỏi trình duyệt và máy chủ");
      } catch {
        if (owner === credentialEpoch.current) notify("error", "Đã xóa phiên tại trình duyệt; chưa xác nhận được đăng xuất trên máy chủ");
      }
    }
  }, [changeCredential, notify]);

  const hasCandidateChanges = !!config && objectChanged(config.running, config.candidate);
  const criticalEvents = eventMonitor.events.filter((event) => event.feed !== "runtime" && (event.severity === "CRITICAL" || event.severity === "HIGH")).length;

  function navigate(next: Page, origin?: Page) {
    if (next === "threats") setThreatTab("events");
    if (next === page) {
      setMenuOpen(false);
      return;
    }
    const entry = pushConsoleNavigation(window, next, next === "configuration" ? (origin ?? page) : undefined);
    setPage(next);
    setPageOrigin(entry.from);
    setFollowedSession(undefined);
    setMenuOpen(false);
  }

  function followSession(id?: string) {
    pushConsoleNavigation(window, "threats", undefined, id);
    setFollowedSession(id);
    setPage("threats");
    setPageOrigin(undefined);
    setMenuOpen(false);
  }

  function navigateBack(origin: Page) {
    if (pageOrigin === origin) {
      window.history.back();
      return;
    }
    navigate(origin);
  }

  return <AccessContext.Provider value={access}><div className="app-shell">
    <aside className={cx("sidebar", menuOpen && "open")}>
      <div className="brand">
        <div className="brand-mark"><Icon name="shield" size={23}/></div>
        <div><strong>SENTINEL</strong><span>NGFW CONSOLE</span></div>
      </div>
      <nav aria-label="Điều hướng chính">
        <p className="nav-label">VẬN HÀNH</p>
        {navItems.slice(0, 3).map((item) => <button key={item.page} className={cx("nav-item", page === item.page && "active")} onClick={() => navigate(item.page)}><Icon name={item.icon}/><span>{item.label}</span>{item.page === "threats" && criticalEvents > 0 && <b>{criticalEvents}</b>}</button>)}
        <p className="nav-label">QUẢN TRỊ</p>
        {navItems.slice(3).map((item) => <button key={item.page} className={cx("nav-item", page === item.page && "active")} onClick={() => navigate(item.page)}><Icon name={item.icon}/><span>{item.label}</span>{item.page === "configuration" && hasCandidateChanges && <i/>}</button>)}
      </nav>
      <div className="sidebar-footer">
        <button className="access-card" onClick={() => setAccessOpen(true)}>
          <span className={cx("avatar", (access.status === "account" || access.status === "api-token") && "unlocked")}>{user?.username?.slice(0, 2).toUpperCase() ?? <Icon name="lock" size={16}/>}</span>
          <span><strong>{user?.username ?? (token ? "API token" : "Chỉ đọc")}</strong><small>{accessLabel(access)}</small></span>
          <Icon name="chevron" size={15}/>
        </button>
      </div>
    </aside>
    {menuOpen && <button className="sidebar-scrim" aria-label="Đóng menu" onClick={() => setMenuOpen(false)}/>}

    <div className="workspace">
      <header className="topbar">
        <div className="title-wrap">
          <button className="mobile-menu" aria-label="Mở menu" onClick={() => setMenuOpen(true)}><Icon name="menu"/></button>
          <div><h1>{pageMeta[page].title}</h1><p>{pageMeta[page].subtitle}</p></div>
        </div>
        <div className="top-actions">
          {hasCandidateChanges && <button className="pending-config" onClick={() => navigate("configuration")}><span/> Candidate chưa commit</button>}
          <span className={cx("health-pill", live.health?.status ?? "unknown")}><i/>{live.health?.status === "healthy" ? "Runtime healthy" : live.health?.status === "degraded" ? "Runtime suy giảm" : "Đang kết nối"}</span>
          <Button variant="ghost" icon="refresh" busy={refreshing} onClick={() => { void loadLive(); void loadConfig(); void eventMonitor.refresh(); }}>Làm mới</Button>
        </div>
      </header>

      {connectionError && <div className="connection-banner"><Icon name="warning"/><div><strong>Không cập nhật được dữ liệu</strong><span>{connectionError}. Dữ liệu cũ vẫn được giữ trên màn hình.</span></div><Button variant="ghost" onClick={() => { void loadLive(); void loadConfig(); void eventMonitor.refresh(); }}>Thử lại</Button></div>}

      <main className="content" key={credentialEpoch.current}>
        {initialLoading && !live.health ? <div className="page-loading"><span className="spinner large"/><p>Đang kết nối tới appliance…</p></div> : <>
          {page === "overview" && <OverviewPage live={{ ...live, events: eventMonitor.events }} config={config} lastUpdated={lastUpdated} statsStatus={sourceStatus.stats} onNavigate={navigate} onBlocks={() => { navigate("threats"); setThreatTab("blocks"); }}/>}
          {page === "sessions" && <SessionsPage sessions={live.sessions} sourceStatus={sourceStatus.sessions} connectionType={sessionConnectionType} onConnectionType={setSessionConnectionType} onTerminate={terminateSession} onNeedAccess={() => setAccessOpen(true)} onFollow={followSession}/>}
          {page === "threats" && <ThreatsPage key={`${token}:${credentialVersion}`} initialTab={threatTab} monitor={eventMonitor} blocks={live.blocks} reputation={live.reputation} audit={live.audit} onAddBlock={addBlock} onDeleteBlock={deleteBlock} onAddReputation={addReputation} onDeleteReputation={deleteReputation} followedSession={followedSession} onStopFollowing={() => followSession()} health={live.health} inspection={live.inspection}/>}
		  {page === "policy" && <PolicyPage
			config={config}
			capabilities={live.inspectionCapabilities}
			onSave={savePolicies}
			onSaveProfiles={async (profiles) => config ? saveCandidate({ ...config.candidate, inspection: { ...(config.candidate.inspection ?? defaultInspectionConfig()), enabled: true }, security_profiles: profiles }) : false}
            onValidate={validateCandidate}
            onCommit={commitCandidate}
            onRollback={rollback}
            onOpenAdvanced={() => navigate("configuration", "policy")}
          />}
          {page === "network" && <NetworkPage config={config} canEdit={canAccess(access, "admin")} onSave={saveCandidate} onValidate={validateCandidate} onCommit={commitCandidate} onRollback={rollback} onNavigate={navigate}/>}
          {page === "network-services" && <NetworkServicesPage config={config} token={token} onSave={saveCandidate} onValidate={validateCandidate} onCommit={commitCandidate} onRollback={rollback} onOpenAdvanced={() => navigate("configuration", "network-services")} renderActions={(props) => <ConfigStatusBar {...props}/>}/>}
          {page === "configuration" && <ConfigurationPage key={credentialVersion} draftRef={configurationDraft}
            config={config}
            originPage={pageOrigin}
            onBack={(origin) => navigateBack(origin)}
            onSave={(candidate) => saveCandidate(candidate, undefined, true)}
            onValidate={validateCandidate}
            onCommit={commitCandidate}
            onRollback={rollback}
          />}
          {page === "system" && <SystemPage access={access} live={live} config={config} token={token} user={user} onAccess={() => setAccessOpen(true)} onSignOut={signOut}/>} 
        </>}
      </main>
    </div>

    {accessOpen && <AccessModal access={access} token={token} user={user} onClose={() => setAccessOpen(false)} onLogin={authenticate} onToken={useAPIToken} onSignOut={signOut}/>} 
    {toast && <div role="status" className={cx("toast", `toast-${toast.tone}`)}><Icon name={toast.tone === "success" ? "check" : toast.tone === "error" ? "warning" : "lock"}/><span>{toast.message}</span><button aria-label="Đóng" onClick={() => setToast(null)}><Icon name="close" size={14}/></button></div>}
  </div></AccessContext.Provider>;
}

function OverviewPage({ live, config, lastUpdated, statsStatus, onNavigate, onBlocks }: { live: LiveData; config: ConfigExport | null; lastUpdated?: string; statsStatus?: SourceStatus; onNavigate: (page: Page) => void; onBlocks: () => void }) {
  const allowed = live.sessions.filter((session) => session.decision === "ALLOW").length;
  const unavailableDecisions = live.sessions.filter((session) => session.decision_status !== "EVALUATED").length;
  const healthyComponents = live.health ? Object.values(live.health.components).filter((item) => item.status === "ok" || item.status === "healthy").length : 0;
  const componentCount = live.health ? Object.keys(live.health.components).length : 0;
  const recentEvents = live.events.filter(needsAttention).slice(0, 5);

  return <div className="page-stack">
    <section className="hero-panel">
      <div className="hero-copy">
        <div className="hero-kicker"><span className={cx("pulse", live.health?.status === "healthy" && "active")}/>{live.health?.status === "healthy" ? "M1/M2 runtime active" : "M1/M2 runtime needs attention"}</div>
        <h2>{live.health?.status === "healthy" ? "Firewall và session runtime đang hoạt động" : "Một số thành phần runtime đang suy giảm"}</h2>
        <p>Traffic được Linux dataplane xử lý, liên kết với conntrack session và đối chiếu policy L3/L4 phiên bản <strong>v{config?.version.version ?? 0}</strong>.</p>
        <div className="pipeline" aria-label="Luồng xử lý M2">
          {[
            ["Traffic", "network"], ["Conntrack", "sessions"], ["Session", "overview"], ["L3/L4 Policy", "policy"], ["Linux", "shield"],
          ].map(([label, icon], index, all) => <div className="pipeline-step" key={label}><span><Icon name={icon as IconName} size={15}/></span><small>{label}</small>{index < all.length - 1 && <i/>}</div>)}
        </div>
      </div>
      <div className="hero-score">
        <div className={cx("protection-ring", live.health?.status === "healthy" ? "good" : "warn")}><strong>{live.health?.status === "healthy" ? "OK" : live.health?.status === "degraded" ? "!" : "—"}</strong><span>Runtime health</span></div>
        <p>Cập nhật {relativeTime(lastUpdated)}</p>
      </div>
    </section>

    <section className="metric-grid">
      <MetricCard label="Sessions đang theo dõi" value={live.stats ? formatNumber(live.stats.active_sessions) : "—"} detail={statsStatus?.error ? `Dữ liệu cũ · ${statsStatus.updated ? formatDate(statsStatus.updated) : "chưa đọc thành công"}` : `${allowed} ALLOW trong ${live.sessions.length} phiên của trang đã tải; gồm cả phiên đang kết thúc`} icon="sessions" tone="blue" onClick={() => onNavigate("sessions")}/>
      <MetricCard label="Decision chưa sẵn sàng" value={formatNumber(unavailableDecisions)} detail={`Trong ${live.sessions.length} phiên của trang đã tải; không phải toàn bộ hệ thống`} icon="warning" tone={unavailableDecisions ? "amber" : "green"} onClick={() => onNavigate("sessions")}/>
      <MetricCard label="Sự kiện đã tải" value={formatNumber(live.events.length)} detail={`${live.events.filter((event) => event.feed === "security").length} cảnh báo M3 · cửa sổ trong browser`} icon="threats" tone="amber" onClick={() => onNavigate("threats")}/>
      <MetricCard label="Temporary blocks" value={formatNumber(live.blocks.length)} detail="Indicator đang có hiệu lực" icon="shield" tone="purple" onClick={onBlocks}/>
    </section>

    <div className="overview-grid">
      <section className="panel span-2">
        <div className="panel-heading"><div><h2>Cảnh báo & trạng thái bảo vệ</h2><p>Các bản ghi gần đây trong cửa sổ đã tải; xem Sự kiện để kiểm tra từng nguồn</p></div><button className="text-button" onClick={() => onNavigate("threats")}>Xem tất cả <Icon name="chevron" size={14}/></button></div>
        {recentEvents.length ? <div className="event-list">{recentEvents.map((event) => <div className="event-row" key={eventKey(event)}><span className={cx("severity-mark", severityClass(event.severity))}/><div><strong>{event.category || event.signature_id || "Runtime event"}</strong><p>{event.event_class} · {event.detector} · session {event.session_id || "unavailable"}</p></div><Badge tone="blue">{event.event_class}</Badge><time>{relativeTime(event.timestamp)}</time></div>)}</div> : <EmptyState icon="check" title="Chưa có cảnh báo phù hợp trong dữ liệu đã tải" description="Mở Sự kiện để xem trạng thái nguồn hoặc log runtime chẩn đoán."/>}
      </section>

      <section className="panel">
        <div className="panel-heading"><div><h2>Thành phần</h2><p>{healthyComponents}/{componentCount} thành phần báo healthy; không phải số process</p></div></div>
        <div className="component-list">{live.health && Object.entries(live.health.components).map(([name, item]) => <div className="component-row" key={name}><span className={cx("component-dot", item.status)}/><div><strong>{item.name || name}</strong><small>{item.message || "Hoạt động bình thường"}</small></div><span>{item.status}</span></div>)}</div>
      </section>

	  <InspectionHealthPanel health={live.inspection}/>

	  <section className="panel span-2">
		<div className="panel-heading"><div><h2>Nhận diện ứng dụng M3</h2><p>Từ Suricata app_proto; UNKNOWN được giữ nguyên và không suy diễn từ port.</p></div><Badge tone={live.inspection?.enabled ? "blue" : "neutral"}>{live.inspection?.enabled ? "ENABLED" : "DISABLED"}</Badge></div>
		{Object.keys(live.stats?.applications ?? {}).length ? <div className="setting-list">{Object.entries(live.stats?.applications ?? {}).map(([name, count]) => <div key={name}><span>{name}</span><strong>{formatNumber(count)}</strong></div>)}</div> : <p className="muted">Chưa có aggregate App-ID. Xem từng session để biết evidence, source và confidence.</p>}
	  </section>

      <section className="panel posture-card">
        <div className="panel-heading"><div><h2>Policy posture</h2><p>Running đang áp dụng; Candidate được ghi riêng</p></div></div>
        <div className="posture-line"><span>Default inter-zone</span><Badge tone={config?.running.default_deny ? "high" : "medium"}>{config?.running.default_deny ? "DENY" : "ALLOW"}</Badge></div>
        <div className="posture-line"><span>Policies bật</span><strong>{config?.running.policies.filter((policy) => policy.enabled).length ?? 0}</strong></div>
        <div className="posture-line"><span>Security profiles</span><strong>{config?.running.security_profiles.length ?? 0}</strong></div>
        <div className="posture-line"><span>Candidate</span><Badge tone={config && objectChanged(config.running, config.candidate) ? "medium" : "low"}>{config && objectChanged(config.running, config.candidate) ? "Chờ commit" : "Đồng bộ"}</Badge></div>
      </section>
    </div>
  </div>;
}

function MetricCard({ label, value, detail, icon, tone, onClick }: { label: string; value: string; detail: string; icon: IconName; tone: string; onClick: () => void }) {
  return <button className="metric-card" onClick={onClick}><span className={cx("metric-icon", tone)}><Icon name={icon}/></span><div><span>{label}</span><strong>{value}</strong><small>{detail}</small></div><Icon name="chevron" size={15}/></button>;
}

export function SessionsPage({ sessions, sourceStatus, connectionType = "FORWARD", onConnectionType, onTerminate, onNeedAccess, onFollow }: { sessions: Session[]; sourceStatus?: SourceStatus; connectionType?: "FORWARD" | "IN" | "OUT" | "ALL"; onConnectionType?: (kind: "FORWARD" | "IN" | "OUT" | "ALL") => void; onTerminate: (id: string) => Promise<boolean>; onNeedAccess: () => void; onFollow?: (id: string) => void }) {
  const canOperate = useActionPermission("operator");
  const [query, setQuery] = useState("");
  const [decision, setDecision] = useState("ALL");
  const [selected, setSelected] = useState<SessionDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [terminating, setTerminating] = useState("");

  const filtered = useMemo(() => sessions.filter((session) => {
    const haystack = `${session.client_ip} ${session.server_ip} ${session.application} ${session.policy_id} ${session.id}`.toLowerCase();
    return (connectionType === "ALL" || session.connection_type === connectionType) && haystack.includes(query.toLowerCase()) && (decision === "ALL" || session.decision === decision);
  }), [connectionType, decision, query, sessions]);

  const detailRequest = useRef<{ generation: number; controller?: AbortController }>({ generation: 0 });
  function closeDetail() {
    detailRequest.current.controller?.abort();
    detailRequest.current = { generation: detailRequest.current.generation + 1 };
    setSelected(null);
    setDetailLoading(false);
  }
  useEffect(() => () => {
    detailRequest.current.controller?.abort();
    detailRequest.current = { generation: detailRequest.current.generation + 1 };
  }, []);
  async function openDetail(id: string) {
    detailRequest.current.controller?.abort();
    const request = { generation: detailRequest.current.generation + 1, controller: new AbortController() };
    detailRequest.current = request;
    const current = () => detailRequest.current === request;
    setSelected(null);
    setDetailLoading(true);
    try {
      const detail = normalizeSessionDetail(await api<unknown>(`/api/v1/sessions/${encodeURIComponent(id)}`, { signal: request.controller.signal }));
      if (!current()) return;
      if (!detail) throw new Error("API trả về chi tiết session không hợp lệ");
      setSelected(detail);
    }
    catch { if (current()) setSelected(null); }
    finally { if (current()) setDetailLoading(false); }
  }

  async function terminate(id: string) {
    setTerminating(id);
    const done = await onTerminate(id);
    setTerminating("");
    if (done) setSelected(null);
  }

  return <div className="page-stack">
    {sourceStatus?.error && <p role="status">sessions: Dữ liệu cũ · {sourceStatus.updated ? formatDate(sourceStatus.updated) : "chưa đọc thành công"}</p>}
    <section className="toolbar panel compact">
      <div className="search-box"><Icon name="search" size={16}/><input aria-label="Tìm session" placeholder="Tìm IP, ứng dụng, policy hoặc session ID…" value={query} onChange={(event) => setQuery(event.target.value)}/>{query && <button aria-label="Xóa tìm kiếm" onClick={() => setQuery("")}><Icon name="close" size={13}/></button>}</div>
      <div className="filter-group"><select aria-label="Lọc decision" value={decision} onChange={(event) => setDecision(event.target.value)}><option value="ALL">Mọi decision</option><option>ALLOW</option><option>DROP</option><option>REJECT</option><option>RATE_LIMIT</option><option>RESET_SESSION</option><option>TEMP_BLOCK</option></select><select aria-label="Lọc loại kết nối" value={connectionType} onChange={(event) => onConnectionType?.(event.target.value as "FORWARD" | "IN" | "OUT" | "ALL")}><option value="FORWARD">FORWARD</option><option value="IN">IN</option><option value="OUT">OUT</option><option value="ALL">Tất cả loại kết nối</option></select></div>
      <span className="result-count">{filtered.length}/{sessions.length} sessions</span>
    </section>

    <p className="muted">IN/OUT là kết nối local vào/ra firewall; policy FORWARD không áp dụng. Decision/path thiếu dữ liệu không đồng nghĩa lỗi hoặc đã ALLOW. Bảng chỉ hiển thị trang được API trả về.</p>
    <section className="panel table-panel">
      <div className="table-scroll"><table><thead><tr><th>Client</th><th>Server</th><th>App / Protocol</th><th>Zones</th><th>Risk</th><th>Decision</th><th>Path</th><th/></tr></thead><tbody>
		{filtered.map((session) => <tr className="clickable-row" key={session.id} onClick={() => void openDetail(session.id)}><td><strong className="mono">{session.client_ip}</strong><small>:{session.client_port}</small></td><td><strong className="mono">{session.server_ip}</strong><small>:{session.server_port}</small></td><td><strong>{session.inspection ? <ApplicationBadge inspection={session.inspection}/> : session.application_available ? session.application : "Unavailable"}</strong><small>{session.protocol?.toUpperCase()} · {session.tcp_state || "active"} {session.inspection && <>· <InspectionBadge inspection={session.inspection}/></>}</small></td><td><span className="zone-route"><Badge>{session.source_zone || "unknown"}</Badge><span>→</span><Badge>{session.destination_zone || "unknown"}</Badge></span></td><td><span className={cx("risk-value", session.risk_available && riskClass(session.risk_score))}>{session.risk_available ? session.risk_score : "Unavailable"}</span></td><td><Badge tone={session.decision === "ALLOW" ? "low" : session.decision ? "critical" : "medium"}>{session.decision || (session.decision_status === "INVALIDATED" ? "INVALIDATED" : "UNAVAILABLE")}</Badge></td><td><span className={cx("path-label", session.path_classification === "FAST" ? "fast" : session.path_classification === "INSPECT" ? "inspect" : "unavailable")} title={session.fast_path_reason}><i/>{session.path_classification === "UNAVAILABLE" ? "Unavailable" : session.path_classification === "FAST" ? "Fast" : "Inspect"}</span></td><td><div className="session-actions"><button className="text-button" title="Xem chi tiết session" onClick={(event) => { event.stopPropagation(); void openDetail(session.id); }}>Chi tiết</button>{onFollow && <button className="text-button" title={`Theo dõi ${session.id}`} onClick={(event) => { event.stopPropagation(); onFollow(session.id); }}>Theo dõi</button>}<button className="icon-button danger-hover" title="Kết thúc session" disabled={!canOperate || terminating === session.id} onClick={(event) => { event.stopPropagation(); void terminate(session.id); }}>{terminating === session.id ? <span className="spinner"/> : <Icon name="close" size={15}/>}</button></div></td></tr>)}
        {!filtered.length && <tr><td colSpan={8}><EmptyState icon="sessions" title={sessions.length ? "Không tìm thấy session" : `Chưa có kết nối ${connectionType}`} description={sessions.length ? "Thử thay đổi bộ lọc hoặc từ khóa tìm kiếm." : connectionType === "FORWARD" ? "Kết nối đi qua NGFW sẽ xuất hiện ở đây. Chọn IN hoặc OUT để xem kết nối vào/ra firewall." : "Kết nối thuộc loại đã chọn sẽ xuất hiện khi có lưu lượng."}/></td></tr>}
      </tbody></table></div>
    </section>
    {(selected || detailLoading) && <SessionDrawer detail={selected} loading={detailLoading} onClose={closeDetail} onTerminate={terminate} onNeedAccess={onNeedAccess} onFollow={onFollow}/>}
  </div>;
}

function SessionDrawer({ detail, loading, onClose, onTerminate, onFollow }: { detail: SessionDetail | null; loading: boolean; onClose: () => void; onTerminate: (id: string) => Promise<void>; onNeedAccess: () => void; onFollow?: (id: string) => void }) {
  const session = detail?.session;
  const context = detail?.security_context;
  return <div className="drawer-layer"><button className="drawer-scrim" aria-label="Đóng chi tiết" onClick={onClose}/><aside className="drawer" aria-label="Chi tiết session"><div className="drawer-header"><div><span className="eyebrow">SESSION DETAIL</span><h2>{session ? `${formatEndpoint(session.client_ip, session.client_port)} → ${formatEndpoint(session.server_ip, session.server_port)}` : "Đang tải…"}</h2></div><button className="icon-button" aria-label="Đóng" onClick={onClose}><Icon name="close"/></button></div>
    {loading || !session || !context ? <div className="drawer-loading"><span className="spinner large"/></div> : <div className="drawer-body">
      <div className="risk-summary"><div className={cx("risk-orb", session.risk_available && riskClass(session.risk_score))}><strong>{session.risk_available ? session.risk_score : "—"}</strong><span>RISK</span></div><div><Badge tone={session.decision === "ALLOW" ? "low" : session.decision ? "critical" : "medium"}>{session.decision || (session.decision_status === "INVALIDATED" ? "INVALIDATED" : "UNAVAILABLE")}</Badge><h3>{session.risk_available ? context.risk.level || "Unknown risk" : "Risk engine chưa thuộc M3"}</h3><p>{context.policy.reason || session.decision_reason || session.policy_id || "Decision chưa khả dụng"}</p></div></div>
      <DetailSection title="Kết nối"><DetailPair label="Client" value={formatEndpoint(session.client_ip, session.client_port)}/><DetailPair label="Server" value={formatEndpoint(session.server_ip, session.server_port)}/><DetailPair label="Loại kết nối" value={session.connection_type || "Unavailable"}/><DetailPair label="Zone" value={`${session.source_zone} → ${session.destination_zone}`}/><DetailPair label="Protocol" value={`${session.protocol?.toUpperCase()} · ${session.tcp_state || "—"}`}/><DetailPair label="Bắt đầu" value={formatDate(session.start_time)}/><DetailPair label="Lần cuối" value={relativeTime(session.last_seen)}/></DetailSection>
      <DetailSection title="Định danh & NAT"><DetailPair label="Session ID" value={session.id}/>{([
        ["Original · trước NAT", session.original_tuple], ["Reply · chiều trả về", session.reply_tuple], ["Translated · sau NAT", session.translated_tuple],
      ] as const).map(([label, tuple]) => <DetailPair key={label} label={label} value={tuple ? `${formatEndpoint(tuple.src_ip, tuple.src_port)} → ${formatEndpoint(tuple.dst_ip, tuple.dst_port)} · ${tuple.protocol}` : "Nguồn chưa cung cấp"}/>)}</DetailSection>
      {session.application_confidence_available && <DetailSection title="Ứng dụng"><DetailPair label="Confidence do nguồn báo cáo" value={`${Number((session.application_confidence * 100).toFixed(2))}%`}/></DetailSection>}
      <DetailSection title="Lưu lượng">
        <div className="traffic-pair">
          <div>
            <span>↑ Original</span>
            <strong>{(session.counter_availability?.bytes_up ?? session.counters_available) ? formatBytes(session.bytes_up) : "—"}</strong>
            <small>{(session.counter_availability?.packets_up ?? session.counters_available) ? formatNumber(session.packets_up) + " packets" : "Chưa có mẫu"}{session.counters_original_observed_at ? " · " + relativeTime(session.counters_original_observed_at) : ""}</small>
          </div>
          <div>
            <span>↓ Reply</span>
            <strong>{(session.counter_availability?.bytes_down ?? session.counters_available) ? formatBytes(session.bytes_down) : "—"}</strong>
            <small>{(session.counter_availability?.packets_down ?? session.counters_available) ? formatNumber(session.packets_down) + " packets" : "Chưa có mẫu"}{session.counters_reply_observed_at ? " · " + relativeTime(session.counters_reply_observed_at) : ""}</small>
          </div>
        </div>
      </DetailSection>
	  <DetailSection title="Security context"><DetailPair label="Policy theo Running" value={context.policy.matched_policy_id || session.policy_id || "default"}/><DetailPair label="Scope" value={context.policy.scope || "SESSION"}/><DetailPair label="ML" value={context.ml.available ? `${context.ml.predicted_class || "BENIGN"} · ${Math.round(context.ml.confidence * 100)}%` : "Unavailable"}/><DetailPair label="TLS" value={String(context.tls.available ? context.tls.tls_version || "Observed" : "Unavailable")}/><DetailPair label="Signals" value={String(context.signals?.length ?? 0)}/></DetailSection>
	  <DetailSection title="M3 inspection"><SessionInspectionDetails inspection={context.inspection ?? session.inspection}/></DetailSection>
      {!!context.risk.contributions?.length && <DetailSection title="Risk contributions"><div className="contribution-list">{context.risk.contributions.map((item, index) => <div key={`${item.source}-${index}`}><span>{item.source}</span><div><i style={{ width: `${Math.min(100, item.value * 2.5)}%` }}/></div><strong>+{item.value}</strong><small>{item.reason}</small></div>)}</div></DetailSection>}
    </div>}
    {session && <div className="drawer-footer">{onFollow && <Button variant="secondary" onClick={() => onFollow(session.id)}>Theo dõi</Button>}<Button permission="operator" variant="danger" icon="close" onClick={() => void onTerminate(session.id)}>Kết thúc session</Button></div>}
  </aside></div>;
}

function DetailSection({ title, children }: { title: string; children: ReactNode }) { return <section className="detail-section"><h3>{title}</h3>{children}</section>; }
function DetailPair({ label, value }: { label: string; value: string }) { return <div className="detail-pair"><span>{label}</span><strong>{value}</strong></div>; }

type ThreatTab = "events" | "blocks" | "reputation" | "audit";
function ThreatsPage({ initialTab = "events", monitor, blocks, reputation, audit, onAddBlock, onDeleteBlock, onAddReputation, onDeleteReputation, followedSession, onStopFollowing, health, inspection }: {
  initialTab?: ThreatTab;
  monitor: EventMonitor;
  blocks: TemporaryBlock[];
  reputation: ReputationEntry[];
  audit: AuditEntry[];
  followedSession?: string;
  onStopFollowing: () => void;
  health: Health | null;
  inspection: InspectionHealth | null;
  onAddBlock: (input: { indicator: string; reason: string; minutes: number; source_event?: string }) => Promise<boolean>;
  onDeleteBlock: (id: string) => Promise<boolean>;
  onAddReputation: (entry: ReputationEntry) => Promise<boolean>;
  onDeleteReputation: (indicator: string) => Promise<boolean>;
}) {
  const [tab, setTab] = useState<ThreatTab>(initialTab);
  useEffect(() => setTab(initialTab), [initialTab]);
  const [blockForm, setBlockForm] = useState({ indicator: "", reason: "Manual block", minutes: 15 });
  const [repForm, setRepForm] = useState({ indicator: "", indicator_type: "IP", reputation_score: 80, category: "malicious" });
  const [saving, setSaving] = useState(false);
  const canOperate = useActionPermission("operator");
  async function submitBlock(event: FormEvent) {
    event.preventDefault();
    if (!blockForm.indicator.trim()) return;
    setSaving(true);
    const ok = await onAddBlock({ ...blockForm, indicator: blockForm.indicator.trim() });
    setSaving(false);
    if (ok) setBlockForm({ indicator: "", reason: "Manual block", minutes: 15 });
  }
  async function submitReputation(event: FormEvent) {
    event.preventDefault();
    if (!repForm.indicator.trim()) return;
    const now = Math.floor(Date.now() / 1000);
    setSaving(true);
    const ok = await onAddReputation({ ...repForm, indicator: repForm.indicator.trim(), source: "console", first_seen: now, last_updated: now, expires_at: 0, enabled: true });
    setSaving(false);
    if (ok) setRepForm({ indicator: "", indicator_type: "IP", reputation_score: 80, category: "malicious" });
  }

  return <div className="page-stack">
    <section className="subnav panel compact events-subnav"><button className={cx(tab === "events" && "active")} onClick={() => setTab("events")}>Events <Badge>{monitor.events.filter(needsAttention).length} cần chú ý</Badge></button><button className={cx(tab === "blocks" && "active")} onClick={() => setTab("blocks")}>Temporary blocks <Badge>{blocks.length}</Badge></button><button className={cx(tab === "reputation" && "active")} onClick={() => setTab("reputation")}>Reputation <Badge>{reputation.length}</Badge></button><button className={cx(tab === "audit" && "active")} onClick={() => setTab("audit")}>Audit log <Badge>{audit.length}</Badge></button></section>

    {tab === "events" && <EventsPanel key={followedSession || "all"} canBlock={canOperate} monitor={monitor} sessionID={followedSession} onStopFollowing={onStopFollowing} health={health} inspection={inspection} onBlock={event => onAddBlock({ indicator: event.source_ip!, reason: `${event.detector}: ${event.category}`, minutes: 60, source_event: event.event_id })}/>}

    {tab === "blocks" && <div className="split-grid">
      <section className="panel form-panel"><div className="panel-heading"><div><h2>Thêm temporary block</h2><p>Chặn source indicator có thời hạn trong enforcement layer</p></div></div><form onSubmit={submitBlock}><label>IP hoặc indicator<input required placeholder="203.0.113.42" value={blockForm.indicator} onChange={(event) => setBlockForm({ ...blockForm, indicator: event.target.value })}/></label><label>Lý do<input required value={blockForm.reason} onChange={(event) => setBlockForm({ ...blockForm, reason: event.target.value })}/></label><label>Thời hạn<select value={blockForm.minutes} onChange={(event) => setBlockForm({ ...blockForm, minutes: Number(event.target.value) })}><option value={5}>5 phút</option><option value={15}>15 phút</option><option value={60}>1 giờ</option><option value={1440}>24 giờ</option></select></label><Button permission="operator" type="submit" variant="primary" icon="shield" busy={saving}>Áp dụng block</Button></form></section>
      <section className="panel"><div className="panel-heading"><div><h2>Đang chặn</h2><p>{blocks.length} indicator còn hiệu lực</p></div></div>{blocks.length ? <div className="block-list">{blocks.map((block) => <div className="block-row" key={block.id}><span className="block-icon"><Icon name="shield"/></span><div><strong className="mono">{block.indicator}</strong><p>{block.reason}</p><small>Hết hạn {formatDate(block.expires_at)} · {relativeTime(block.created_at)}</small></div><Button permission="operator" variant="ghost" icon="trash" onClick={() => void onDeleteBlock(block.id)}>Gỡ</Button></div>)}</div> : <EmptyState icon="shield" title="Không có temporary block" description="Tạo block thủ công hoặc từ một security event."/>}</section>
    </div>}

    {tab === "reputation" && <div className="split-grid">
      <section className="panel form-panel"><div className="panel-heading"><div><h2>Reputation registry</h2><p>Chỉ lưu dữ liệu quản trị; M2 chưa dùng registry này để chấm risk hoặc enforce</p></div></div><form onSubmit={submitReputation}><label>Indicator<input required placeholder="bad.example hoặc 203.0.113.42" value={repForm.indicator} onChange={(event) => setRepForm({ ...repForm, indicator: event.target.value })}/></label><div className="form-row"><label>Loại<select value={repForm.indicator_type} onChange={(event) => setRepForm({ ...repForm, indicator_type: event.target.value })}><option>IP</option><option>DOMAIN</option><option>URL</option><option>HASH</option></select></label><label>Điểm tham chiếu<input type="number" min="0" max="100" value={repForm.reputation_score} onChange={(event) => setRepForm({ ...repForm, reputation_score: Number(event.target.value) })}/></label></div><label>Category<input value={repForm.category} onChange={(event) => setRepForm({ ...repForm, category: event.target.value })}/></label><Button permission="operator" type="submit" variant="primary" icon="plus" busy={saving}>Lưu indicator</Button></form></section>
      <section className="panel"><div className="panel-heading"><div><h2>Local reputation</h2><p>{reputation.length} indicator đã đăng ký</p></div></div>{reputation.length ? <div className="block-list">{reputation.map((entry) => <div className="block-row" key={entry.indicator}><span className={cx("score-box", riskClass(entry.reputation_score))}>{entry.reputation_score}</span><div><strong className="mono">{entry.indicator}</strong><p>{entry.indicator_type} · {entry.category || "uncategorized"}</p><small>{entry.source || "local"} · {entry.enabled ? "enabled" : "disabled"}</small></div><Button permission="operator" variant="ghost" icon="trash" onClick={() => void onDeleteReputation(entry.indicator)}>Xóa</Button></div>)}</div> : <EmptyState icon="threats" title="Chưa có reputation indicator" description="Thêm IP, domain hoặc URL để detector sử dụng."/>}</section>
    </div>}

    {tab === "audit" && <section className="panel table-panel"><div className="panel-heading padded"><div><h2>Management audit log</h2><p>Các thao tác làm thay đổi trạng thái; không lưu credentials hoặc payload</p></div><Badge tone="blue">{audit.length} gần nhất</Badge></div><div className="table-scroll"><table><thead><tr><th>Thời gian</th><th>Actor</th><th>Action</th><th>Resource</th><th>Result</th><th>Thông tin</th></tr></thead><tbody>{audit.map((entry) => <tr key={entry.id}><td><strong>{relativeTime(entry.timestamp)}</strong><small>{formatDate(entry.timestamp)}</small></td><td><strong>{entry.actor}</strong><small>{entry.role || "unknown role"}</small></td><td><Badge tone="blue">{entry.action}</Badge></td><td><strong>{entry.resource}</strong><small className="mono">{entry.resource_id || "—"}</small></td><td><Badge tone={entry.result === "SUCCESS" ? "low" : "critical"}>{entry.result}</Badge></td><td>{entry.message || "—"}</td></tr>)}{!audit.length && <tr><td colSpan={6}><EmptyState icon="policy" title="Chưa có audit entry" description="Các thao tác commit, block, terminate và cập nhật candidate sẽ xuất hiện tại đây."/></td></tr>}</tbody></table></div></section>}

  </div>;
}

export function PolicyPage({ config, capabilities, onSave, onSaveProfiles, onValidate, onCommit, onRollback, onOpenAdvanced }: { config: ConfigExport | null; capabilities?: InspectionCapabilities | null; onSave: (policies: SecurityPolicy[]) => Promise<boolean>; onSaveProfiles?: (profiles: SecurityProfile[]) => Promise<boolean>; onValidate: () => Promise<boolean>; onCommit: (comment: string) => Promise<boolean>; onRollback: () => Promise<boolean>; onOpenAdvanced: () => void }) {
  const canAdmin = useActionPermission("admin");
  const canOperate = useActionPermission("operator");
  const [editing, setEditing] = useState<SecurityPolicy | null>(null);
  const [editingProfile, setEditingProfile] = useState<SecurityProfile | null>(null);
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState("");
  const saveInFlight = useRef(false);
  const policies = useMemo(() => [...(config?.candidate.policies ?? [])].sort((a, b) => a.priority - b.priority), [config]);
  const dirty = !!config && objectChanged(config.running, config.candidate);
  const defaultPolicy: SecurityPolicy = { id: "", name: "", priority: (policies[policies.length - 1]?.priority ?? 0) + 10, source_zones: [], destination_zones: [], services: [], applications: [], action: "ALLOW", scope: "SESSION", log_start: true, log_end: true, enabled: true };
  const defaultProfile: SecurityProfile = { id: "", name: "", ids_ips_enabled: true, dpi_enabled: false, dns_security_enabled: false, url_filtering_enabled: false, threat_intel_enabled: false, behavior_enabled: false, ml_detection_enabled: false, tls_mode: "METADATA_ONLY", minimum_block_risk: 80, logging_level: "INFO", inspection_required: false, inspection_failure_action: "ALLOW", inspection: { mode: "IDS", fail_mode: "OPEN", ruleset_id: capabilities?.rulesets[0] ?? "m3-builtin-v1" } };

  async function savePolicy(policy: SecurityPolicy) {
    if (saveInFlight.current) return;
    saveInFlight.current = true;
    const current = config?.candidate.policies ?? [];
    const next = current.some((item) => item.id === policy.id)
      ? current.map((item) => item.id === policy.id ? policy : item)
      : [...current, policy];
    setBusy("save");
    try {
      const ok = await onSave(next);
      if (ok) setEditing(null);
    } finally {
      setBusy("");
      saveInFlight.current = false;
    }
  }
  async function deletePolicy(policy: SecurityPolicy) {
    if (saveInFlight.current) return;
    if (!window.confirm(`Xóa policy “${policy.name}” khỏi candidate?`)) return;
    saveInFlight.current = true;
    setBusy(policy.id);
    try { await onSave((config?.candidate.policies ?? []).filter((item) => item.id !== policy.id)); }
    finally { setBusy(""); saveInFlight.current = false; }
  }
  async function togglePolicy(policy: SecurityPolicy) {
    if (saveInFlight.current) return;
    saveInFlight.current = true;
    setBusy(policy.id);
    try { await onSave((config?.candidate.policies ?? []).map((item) => item.id === policy.id ? { ...item, enabled: !item.enabled } : item)); }
    finally { setBusy(""); saveInFlight.current = false; }
  }
  async function saveProfile(profile: SecurityProfile) {
    if (!onSaveProfiles || saveInFlight.current) return;
    saveInFlight.current = true;
    setBusy("profile-save");
    try {
      const current = config?.candidate.security_profiles ?? [];
      const next = current.some((item) => item.id === profile.id)
        ? current.map((item) => item.id === profile.id ? profile : item)
        : [...current, profile];
      if (await onSaveProfiles(next)) setEditingProfile(null);
    } finally { setBusy(""); saveInFlight.current = false; }
  }

  return <div className="page-stack">
    <ConfigStatusBar config={config} dirty={dirty} comment={comment} onComment={setComment} busy={busy} onValidate={async () => { setBusy("validate"); await onValidate(); setBusy(""); }} onCommit={async () => { setBusy("commit"); const ok = await onCommit(comment); setBusy(""); if (ok) setComment(""); }} onRollback={async () => { setBusy("rollback"); await onRollback(); setBusy(""); }}/>
    <section className="panel table-panel">
      <div className="panel-heading padded"><div><h2>Security policy rules</h2><p>Ưu tiên số nhỏ được đánh giá trước; default {config?.running.default_deny ? "deny" : "allow"}</p></div><div className="panel-heading-actions"><Button variant="ghost" icon="configuration" title="Mở trình soạn thảo nâng cao cho cùng Candidate hiện tại" onClick={onOpenAdvanced}>Mở JSON nâng cao</Button><Button permission="operator" variant="primary" icon="plus" onClick={() => setEditing(defaultPolicy)}>Thêm policy</Button></div></div>
      <div className="table-scroll"><table><thead><tr><th>Thứ tự</th><th>Policy</th><th>Source → Destination</th><th>Service / App</th><th>Milestone</th><th>Action</th><th>Scope</th><th>Trạng thái</th><th/></tr></thead><tbody>{policies.map((policy) => { const scope = (policy.scope || "SESSION").toUpperCase(); const profile = config?.candidate.security_profiles.find((item) => item.id === policy.security_profile_id); const m2Compatible = scope === "SESSION" && !policy.applications?.length && !policy.security_profile_id && policy.minimum_risk == null && policy.maximum_risk == null && ["ALLOW", "DROP", "REJECT"].includes(policy.action.toUpperCase()); const m3Compatible = scope === "SESSION" && policy.minimum_risk == null && policy.maximum_risk == null && (!policy.security_profile_id || Boolean(profile?.inspection)); return <tr key={policy.id} className={!policy.enabled ? "disabled-row" : ""}><td><span className="priority-box">{policy.priority}</span></td><td><strong>{policy.name}</strong><small className="mono">{policy.id}</small></td><td><span className="zone-route"><span>{policy.source_zones?.join(", ") || "any"}</span><span>→</span><span>{policy.destination_zones?.join(", ") || "any"}</span></span></td><td><strong>{policy.services?.join(", ") || "any"}</strong><small className="field-hint">Ví dụ: tcp:80, tcp:443, udp:53</small><small className="field-hint">{policy.applications?.length ? `Apps: ${policy.applications.join(", ")} · async restrict` : "Không giới hạn application"}</small></td><td><Badge tone={m2Compatible || m3Compatible ? "low" : "critical"}>{m2Compatible ? "M2" : m3Compatible ? `M3 ${profile?.inspection?.mode ?? "L3/L4"}` : "Invalid"}</Badge></td><td><Badge tone={policy.action === "ALLOW" ? "low" : "critical"}>{policy.action}</Badge></td><td>{scope}</td><td><button className={cx("toggle", policy.enabled && "on")} aria-label={policy.enabled ? "Tắt policy" : "Bật policy"} disabled={!canOperate || busy === policy.id} onClick={() => void togglePolicy(policy)}><i/></button></td><td><div className="row-actions"><button className="icon-button" title="Sửa" disabled={!canOperate} onClick={() => setEditing(policy)}><Icon name="edit" size={15}/></button><button className="icon-button danger-hover" title="Xóa" disabled={!canOperate} onClick={() => void deletePolicy(policy)}><Icon name="trash" size={15}/></button></div></td></tr>; })}{!policies.length && <tr><td colSpan={9}><EmptyState icon="policy" title="Chưa có policy" description="Thêm rule đầu tiên; traffic liên zone vẫn theo default action."/></td></tr>}</tbody></table></div>
    </section>
    <section className="panel"><div className="panel-heading"><div><h2>M3 inspection profiles</h2><p>IDS sao chép traffic qua NFLOG; IPS dùng NFQUEUE fail-open. DPI, ML, WAF và TLS decryption chưa thuộc M3.</p></div>{onSaveProfiles && <Button permission="admin" variant="ghost" icon="plus" onClick={() => setEditingProfile(defaultProfile)}>Thêm profile M3</Button>}</div><div className="setting-list">{config?.candidate.security_profiles.filter((profile) => profile.inspection).map((profile) => <div key={profile.id}><span><strong>{profile.name}</strong><small>{profile.id} · {profile.inspection?.ruleset_id}</small></span><span><Badge tone={profile.inspection?.mode === "IPS" ? "critical" : "blue"}>{profile.inspection?.mode}</Badge> <button className="icon-button" title="Sửa profile" disabled={!canAdmin} onClick={() => setEditingProfile(profile)}><Icon name="edit" size={14}/></button></span></div>)}{!config?.candidate.security_profiles.some((profile) => profile.inspection) && <p className="muted">Chưa có M3 inspection profile trong Candidate.</p>}</div></section>
    {editing && <PolicyEditor value={editing} zones={config?.candidate.zones.map((zone) => zone.id) ?? []} profiles={config?.candidate.security_profiles ?? []} capabilities={capabilities} busy={busy === "save"} onClose={() => setEditing(null)} onSave={savePolicy}/>} 
    {editingProfile && <InspectionProfileEditor value={editingProfile} capabilities={capabilities} busy={busy === "profile-save"} onClose={() => setEditingProfile(null)} onSave={saveProfile}/>} 
  </div>;
}

export function ConfigStatusBar({ config, dirty, comment, onComment, busy, disabled = false, onValidate, onCommit, onRollback }: { config: ConfigExport | null; dirty: boolean; comment: string; onComment: (value: string) => void; busy: string; disabled?: boolean; onValidate: () => Promise<void>; onCommit: () => Promise<void>; onRollback: () => Promise<void> }) {
  if (!config) return <section className="config-bar"><div className="config-state"><div><strong>Chưa đọc được cấu hình</strong><small>Các thao tác cấu hình chỉ khả dụng sau khi tải được Running và Candidate từ API.</small></div></div><div className="commit-controls"><Button disabled>Validate</Button><Button disabled>Rollback</Button><Button disabled>Commit</Button></div></section>;
  // Fail closed when talking to an older API that does not expose the
  // candidate validation state. A structural `candidate_valid` flag alone
  // cannot prove that the current effective policy set passed duplicate,
  // reachability and M2 compatibility checks.
  const validationReady = !!config?.candidate_valid && config.candidate_validation_state === "VALID";
  const commitDisabled = disabled || !dirty || !validationReady || busy === "commit";
  const commitTitle = !dirty
    ? "Candidate đã đồng bộ với Running; không có thay đổi để commit"
    : !validationReady
      ? config?.candidate_valid && config.candidate_validation_state !== "INVALID"
        ? "Candidate chưa được Validate sau thay đổi; hãy chạy Validate"
        : "Candidate chưa hợp lệ; hãy sửa lỗi và Validate"
      : "Kích hoạt Candidate thành Running và áp dụng dataplane";
  const validationLabel = !config?.candidate_valid
    ? "Validation: không hợp lệ"
    : config.candidate_validation_state === "VALID"
      ? "Validation: hợp lệ"
      : `Validation: ${config.candidate_validation_state?.toLowerCase() || "chưa chạy"}`;
  return <section className={cx("config-bar", dirty && "dirty")}><div className="config-state"><span className="config-version" aria-label={`Running version ${config?.version.version ?? 0}`}>Running<br/>v{config?.version.version ?? 0}</span><div><strong>{dirty ? "Candidate changed — chưa Commit" : "Candidate synced với Running · không có thay đổi để commit"}</strong><small>{validationLabel}{config?.version.author ? ` · Running commit bởi ${config.version.author}` : ""}</small></div></div><div className="commit-controls"><input aria-label="Ghi chú commit" placeholder="Ghi chú cho commit…" value={comment} onChange={(event) => onComment(event.target.value)}/><Button permission="operator" icon="check" busy={busy === "validate"} disabled={disabled} title="Chỉ kiểm tra Candidate; không áp dụng dataplane" onClick={() => void onValidate()}>Validate</Button><Button permission="admin" variant="ghost" busy={busy === "rollback"} disabled={disabled} title="Khôi phục previous known-good theo backend và áp dụng lại dataplane" onClick={() => void onRollback()}>Rollback</Button><Button permission="admin" variant="primary" icon="shield" busy={busy === "commit"} disabled={commitDisabled} title={commitTitle} onClick={() => void onCommit()}>Commit</Button></div></section>;
}

export function PolicyEditor({ value, zones, profiles, capabilities, busy, onClose, onSave }: { value: SecurityPolicy; zones: string[]; profiles: Array<string | SecurityProfile>; capabilities?: InspectionCapabilities | null; busy: boolean; onClose: () => void; onSave: (policy: SecurityPolicy) => Promise<void> }) {
  const [draft, setDraft] = useState<SecurityPolicy>(() => ({ ...value, source_zones: [...(value.source_zones ?? [])], destination_zones: [...(value.destination_zones ?? [])], services: [...(value.services ?? [])], applications: [...(value.applications ?? [])] }));
  const [services, setServices] = useState(() => serviceEntries(value.services ?? []));
  const nextServiceKey = useRef((value.services ?? []).length);
  const [sourceMultiple, setSourceMultiple] = useState((value.source_zones ?? []).length > 1);
  const [destinationMultiple, setDestinationMultiple] = useState((value.destination_zones ?? []).length > 1);
  const [zoneError, setZoneError] = useState("");
  const [priorityText, setPriorityText] = useState(() => String(value.priority ?? ""));
  const [priorityError, setPriorityError] = useState("");
  const [serviceError, setServiceError] = useState("");
  const [applicationError, setApplicationError] = useState("");
  const profileOptions = profiles.map((profile) => typeof profile === "string" ? { id: profile, mode: "" } : { id: profile.id, mode: profile.inspection?.mode ?? "" });
  const selectedProfile = profileOptions.find((profile) => profile.id === draft.security_profile_id);
  const supportedApplications = capabilities?.supported ? capabilities.applications : [];
  const canRestrictApplications = draft.action === "ALLOW" && selectedProfile?.mode === "IPS";
  const isNew = !value.id;
  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const trimmedPriority = priorityText.trim();
    if (!trimmedPriority) {
      setPriorityError("Priority bắt buộc phải có giá trị.");
      return;
    }
    const priority = Number(trimmedPriority);
    if (!Number.isInteger(priority) || priority < 0) {
      setPriorityError("Priority phải là số nguyên từ 0 trở lên.");
      return;
    }
    setPriorityError("");
    if ((!sourceMultiple && (draft.source_zones?.length ?? 0) > 1) || (!destinationMultiple && (draft.destination_zones?.length ?? 0) > 1)) {
      setZoneError("Chọn một vùng để thay thế các vùng đang giữ, hoặc bật Chọn nhiều vùng.");
      return;
    }
    setZoneError("");
    let serializedServices: string[];
    try {
      serializedServices = serializeServices(services);
    } catch (error) {
      setServiceError(error instanceof Error ? error.message : "Service không hợp lệ.");
      return;
    }
    setServiceError("");
	const applications = draft.applications ?? [];
	const addedApplications = applications.filter((app) => !(value.applications ?? []).includes(app));
	if (addedApplications.some((app) => !supportedApplications.includes(app))) {
	  setApplicationError("Chỉ chọn ứng dụng được backend báo hỗ trợ. Hãy tải lại capability trước khi thêm ứng dụng.");
	  return;
	}
	if (applications.length && !canRestrictApplications) {
	  setApplicationError("Giới hạn ứng dụng cần Action ALLOW và profile IPS. Các lựa chọn đang có được giữ nguyên.");
	  return;
	}
	setApplicationError("");
	const applicationsChanged = JSON.stringify(applications) !== JSON.stringify(value.applications ?? []);
	void onSave({ ...draft, id: draft.id.trim(), name: draft.name.trim(), priority, services: serializedServices, applications, application_match_mode: applicationsChanged ? applications.length ? "RESTRICT_L3_ALLOW" : undefined : value.application_match_mode });
  }
  return <div className="modal-layer"><button className="modal-scrim" aria-label="Đóng" onClick={onClose}/><form className="modal policy-modal" onSubmit={submit}><div className="modal-header"><div><span className="eyebrow">CANDIDATE POLICY</span><h2>{isNew ? "Thêm policy" : `Sửa ${value.name}`}</h2></div><button type="button" className="icon-button" onClick={onClose}><Icon name="close"/></button></div><div className="modal-body">
    <div className="form-row"><label>ID<input required disabled={!isNew} pattern={"[a-zA-Z0-9][a-zA-Z0-9_.\\-]{0,63}"} value={draft.id} onChange={(event) => setDraft({ ...draft, id: event.target.value })} placeholder="allow-lan-web"/></label><label>Tên hiển thị<input required value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="LAN web access"/></label><label>Priority<input aria-label="Policy priority" type="number" min="0" aria-required="true" aria-invalid={Boolean(priorityError)} value={priorityText} onChange={(event) => { setPriorityText(event.target.value); if (priorityError) setPriorityError(""); }}/>{priorityError && <small className="field-error" role="alert">{priorityError}</small>}</label></div>
    <div className="form-row two"><ZonePicker title="Source zones" field="source" zones={zones} selected={draft.source_zones ?? []} multiple={sourceMultiple} onMultiple={(multiple) => { setSourceMultiple(multiple); setZoneError(""); }} onChange={(selected) => { setDraft({ ...draft, source_zones: selected }); setZoneError(""); }}/><ZonePicker title="Destination zones" field="destination" zones={zones} selected={draft.destination_zones ?? []} multiple={destinationMultiple} onMultiple={(multiple) => { setDestinationMultiple(multiple); setZoneError(""); }} onChange={(selected) => { setDraft({ ...draft, destination_zones: selected }); setZoneError(""); }}/></div>
    {zoneError && <small className="field-error" role="alert">{zoneError}</small>}
    <div className="form-row two policy-criteria"><ServicePicker entries={services} nextKey={() => nextServiceKey.current++} error={serviceError} onChange={(entries) => { setServices(entries); setServiceError(""); }}/><ApplicationPicker applications={draft.applications ?? []} supported={supportedApplications} available={Boolean(capabilities?.supported)} canRestrict={canRestrictApplications} error={applicationError} onChange={(applications) => { setDraft({ ...draft, applications }); setApplicationError(""); }}/></div>
    <div className="form-row"><label>Action<select value={draft.action} onChange={(event) => setDraft({ ...draft, action: event.target.value })}><option>ALLOW</option><option>DROP</option><option>REJECT</option></select></label><div className="policy-scope"><span>Scope</span><output aria-label="Policy scope">{draft.scope || "SESSION"}</output><small>Phạm vi cố định cho policy M2/M3/M4.</small></div><label>Security profile <small>Chọn IDS để quan sát; IPS để inline drop/app restriction.</small><select value={draft.security_profile_id || ""} onChange={(event) => setDraft({ ...draft, security_profile_id: event.target.value || undefined })}><option value="">Không áp dụng</option>{profileOptions.map((profile) => <option key={profile.id} value={profile.id}>{profile.id}{profile.mode ? ` (${profile.mode})` : ""}</option>)}</select></label></div>
    <div className="form-row"><label>Minimum risk <small>M3+; để trống trong M2</small><input type="number" min="0" max="100" value={draft.minimum_risk ?? ""} onChange={(event) => setDraft({ ...draft, minimum_risk: event.target.value === "" ? undefined : Number(event.target.value) })}/></label><label>Maximum risk <small>M3+; để trống trong M2</small><input type="number" min="0" max="100" value={draft.maximum_risk ?? ""} onChange={(event) => setDraft({ ...draft, maximum_risk: event.target.value === "" ? undefined : Number(event.target.value) })}/></label><div className="switch-stack"><label className="switch-line"><input type="checkbox" checked={draft.enabled} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })}/><span>Policy được bật</span></label><label className="switch-line"><input type="checkbox" checked={draft.log_start} onChange={(event) => setDraft({ ...draft, log_start: event.target.checked })}/><span>Log khi bắt đầu</span></label><label className="switch-line"><input type="checkbox" checked={draft.log_end} onChange={(event) => setDraft({ ...draft, log_end: event.target.checked })}/><span>Log khi kết thúc</span></label></div></div>
  </div><div className="modal-footer"><Button type="button" variant="ghost" onClick={onClose}>Hủy</Button><Button permission="operator" type="submit" variant="primary" icon="check" busy={busy}>Lưu vào Candidate</Button></div></form></div>;
}

export function InspectionProfileEditor({ value, capabilities, busy, onClose, onSave }: { value: SecurityProfile; capabilities?: InspectionCapabilities | null; busy: boolean; onClose: () => void; onSave: (profile: SecurityProfile) => Promise<void> }) {
  const [draft, setDraft] = useState<SecurityProfile>(() => ({ ...value, inspection: value.inspection ? { ...value.inspection } : { mode: "IDS", fail_mode: "OPEN", ruleset_id: capabilities?.rulesets[0] ?? "m3-builtin-v1" } }));
  const isNew = !value.id;
  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !draft.inspection) return;
    // This form edits the visible M3 settings. Hidden M4/legacy/future fields
    // must survive a name or ruleset edit without being reset to form defaults.
    void onSave({ ...draft, id: draft.id.trim(), name: draft.name.trim(), inspection: { ...draft.inspection } });
  }
  return <div className="modal-layer"><button className="modal-scrim" aria-label="Đóng" onClick={onClose}/><form className="modal" onSubmit={submit}><div className="modal-header"><div><span className="eyebrow">M3 INSPECTION PROFILE</span><h2>{isNew ? "Thêm profile" : `Sửa ${value.name}`}</h2></div><button type="button" className="icon-button" onClick={onClose}><Icon name="close"/></button></div><div className="modal-body"><div className="form-row"><label>ID<input required disabled={!isNew} value={draft.id} onChange={(event) => setDraft({ ...draft, id: event.target.value })}/></label><label>Tên<input required value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })}/></label><label>Mode<select value={draft.inspection?.mode ?? "IDS"} onChange={(event) => setDraft({ ...draft, inspection: { ...draft.inspection!, mode: event.target.value } })}>{(capabilities?.modes ?? ["IDS", "IPS"]).map((mode) => <option key={mode}>{mode}</option>)}</select></label></div><div className="form-row two"><label>Fail mode<input readOnly value="OPEN"/><small>M3 chỉ hỗ trợ fail-open; sensor lỗi không được biến thành CLEAN.</small></label><label>Ruleset<select value={draft.inspection?.ruleset_id ?? ""} onChange={(event) => setDraft({ ...draft, inspection: { ...draft.inspection!, ruleset_id: event.target.value } })}>{(capabilities?.rulesets ?? ["m3-builtin-v1"]).map((ruleset) => <option key={ruleset}>{ruleset}</option>)}</select></label></div><p className="muted">IDS dùng NFLOG và chỉ báo alert. IPS dùng NFQUEUE packet verdict. TLS decryption, WAF, ML và risk engine chưa được bật bởi profile này.</p></div><div className="modal-footer"><Button type="button" variant="ghost" onClick={onClose}>Hủy</Button><Button permission="admin" type="submit" variant="primary" busy={busy}>Lưu vào Candidate</Button></div></form></div>;
}

export function NetworkPage({ config, canEdit, onSave, onValidate, onCommit, onRollback, onNavigate }: {
  config: ConfigExport | null;
  canEdit: boolean;
  onSave: (candidate: NGFWConfig, reportError?: (error: unknown) => void) => Promise<boolean>;
  onValidate: () => Promise<boolean>;
  onCommit: (comment: string) => Promise<boolean>;
  onRollback: () => Promise<boolean>;
  onNavigate: (page: Page) => void;
}) {
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState("");
  const [editing, setEditing] = useState(false);
  const actionInFlight = useRef(false);
  const candidate = config?.candidate;
  async function action(kind: "validate" | "commit" | "rollback") {
    if (!canEdit || !config || editing || actionInFlight.current) return;
    actionInFlight.current = true;
    setBusy(kind);
    try {
      const ok = kind === "validate" ? await onValidate() : kind === "commit" ? await onCommit(comment) : await onRollback();
      if (ok && kind === "commit") setComment("");
    } finally { actionInFlight.current = false; setBusy(""); }
  }
  return <div className="page-stack">
    <ConfigStatusBar config={config} dirty={Boolean(config && objectChanged(config.running, config.candidate))} comment={comment} onComment={setComment} busy={busy} disabled={!canEdit || editing || Boolean(busy)} onValidate={() => action("validate")} onCommit={() => action("commit")} onRollback={() => action("rollback")}/>
    <section className="network-summary">{candidate?.zones.map((zone) => <article className="zone-card" key={zone.id}><div className={cx("zone-orb", zone.id)}><Icon name={zone.id === "wan" ? "network" : zone.id === "mgmt" ? "lock" : "shield"}/></div><div><span>{zone.id.toUpperCase()}</span><strong>{zone.name}</strong><small>{zone.description || "Không có mô tả"}</small></div><b>{candidate.interfaces.filter((item) => item.zone_id === zone.id).length} NIC</b></article>)}</section>
    {candidate && <VlanPanel candidate={candidate} disabled={!canEdit || Boolean(busy)} onSave={onSave} onEditing={setEditing}/>}
    <section className="panel"><div className="panel-heading"><div><h2>Interfaces</h2><p>Cấu hình trong Candidate; chấm trạng thái thể hiện admin UP, không phải link vật lý đo trực tiếp</p></div><Badge tone={config && objectChanged(config.running.interfaces, config.candidate.interfaces) ? "medium" : "low"}>{config && objectChanged(config.running.interfaces, config.candidate.interfaces) ? "Candidate changed" : "Synced"}</Badge></div><div className="interface-grid">{candidate?.interfaces.filter(item => item.mode !== "VLAN_SUBINTERFACE").map((item) => <article className="interface-card" key={item.id}><div className="interface-head"><span className={cx("link-dot", item.admin_state && "up")}/><div><strong>{item.name}</strong><small>{item.system_name} · {item.mode}</small></div><Badge>{item.zone_id?.toUpperCase() || "TRUNK"}</Badge></div><div className="interface-address">{item.ipv4_addresses?.map((address) => <code key={address}>{address}</code>)}{!item.ipv4_addresses?.length && <span>{item.mode === "VLAN_PARENT" ? "IP và zone được gán trên các VLAN con" : "Chưa gán IPv4"}</span>}</div><div className="interface-stats"><span>MTU <strong>{item.mtu || 1500}</strong></span><span>Admin <strong>{item.admin_state ? "UP" : "DOWN"}</strong></span></div></article>)}</div></section>
    <div className="split-grid equal">
      <section className="panel table-panel"><div className="panel-heading padded"><div><h2>Static routes</h2><p>{candidate?.routes.length ?? 0} route trong candidate</p></div></div><div className="table-scroll"><table><thead><tr><th>Destination</th><th>Gateway</th><th>Interface</th><th>Metric</th><th/></tr></thead><tbody>{candidate?.routes.map((route) => <tr key={route.id}><td><strong className="mono">{route.destination_cidr}</strong><small>{route.description || route.id}</small></td><td className="mono">{route.gateway || "direct"}</td><td><Badge>{route.interface_id}</Badge></td><td>{route.metric}</td><td><span className={cx("state-dot", route.enabled && "on")}/></td></tr>)}{!candidate?.routes.length && <tr><td colSpan={5}><EmptyState icon="network" title="Không có static route" description="Cấu hình route trong JSON candidate."/></td></tr>}</tbody></table></div></section>
      <section className="panel table-panel"><div className="panel-heading padded"><div><h2>NAT rules</h2><p>{candidate?.nat_rules.length ?? 0} rule theo priority</p></div></div><div className="table-scroll"><table><thead><tr><th>Rule</th><th>Zones</th><th>Translation</th><th>Priority</th><th/></tr></thead><tbody>{[...(candidate?.nat_rules ?? [])].sort((a, b) => a.priority - b.priority).map((rule) => <tr key={rule.id}><td><strong>{rule.name}</strong><small>{rule.type}</small></td><td><span className="zone-route"><span>{rule.source_zone || "any"}</span><span>→</span><span>{rule.destination_zone || "any"}</span></span></td><td><code>{rule.translated_address ? `${rule.translated_address}${rule.translated_port ? `:${rule.translated_port}` : ""}` : rule.type}</code></td><td>{rule.priority}</td><td><span className={cx("state-dot", rule.enabled && "on")}/></td></tr>)}{!candidate?.nat_rules.length && <tr><td colSpan={5}><EmptyState icon="network" title="Không có NAT rule" description="Candidate chưa định nghĩa SNAT, DNAT hoặc masquerade."/></td></tr>}</tbody></table></div></section>
    </div>
    <p className="page-hint"><Icon name="configuration" size={15}/> VLAN được quản lý bằng form ở trên. Chỉnh sửa nâng cao interface, zone, route và NAT trong <button onClick={() => onNavigate("configuration")}>Cấu hình JSON</button>.</p>
  </div>;
}

type ConfigurationDraft = { editor: string; dirty: boolean; baseCandidate?: string; baseVersion?: number };

export function ConfigurationPage({ config, originPage, onBack, onSave, onValidate, onCommit, onRollback, draftRef }: { draftRef?: { current: ConfigurationDraft | null }; config: ConfigExport | null; originPage?: Page; onBack: (origin: Page) => void; onSave: (candidate: NGFWConfig) => Promise<boolean>; onValidate: () => Promise<boolean>; onCommit: (comment: string) => Promise<boolean>; onRollback: () => Promise<boolean> }) {
  const [editor, setEditor] = useState(() => draftRef?.current?.editor ?? "");
  const [editorDirty, setEditorDirty] = useState(() => draftRef?.current?.dirty ?? false);
  const [parseError, setParseError] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState("");
  const saveInFlight = useRef(false);
  const baseCandidate = useRef(draftRef?.current?.baseCandidate);
  const baseVersion = useRef(draftRef?.current?.baseVersion);
  const currentCandidate = config ? JSON.stringify(editableConfig(config.candidate)) : undefined;
  const staleDraft = editorDirty && baseCandidate.current !== undefined && (baseCandidate.current !== currentCandidate || baseVersion.current !== config?.version.version);
  useEffect(() => {
    if (draftRef) draftRef.current = { editor, dirty: editorDirty, baseCandidate: baseCandidate.current, baseVersion: baseVersion.current };
  }, [draftRef, editor, editorDirty, currentCandidate]);


  useEffect(() => {
    if (config && !editorDirty) { setEditor(JSON.stringify(editableConfig(config.candidate), null, 2)); baseCandidate.current = JSON.stringify(editableConfig(config.candidate)); baseVersion.current = config.version.version; }
  }, [config, editorDirty]);
  const dirty = !!config && objectChanged(config.running, config.candidate);
  const changedSections = config ? [
    ["Dịch vụ mạng M5", config.running.network_services, config.candidate.network_services],
    ["Interfaces", config.running.interfaces, config.candidate.interfaces], ["Zones", config.running.zones, config.candidate.zones], ["Routes", config.running.routes, config.candidate.routes], ["NAT", config.running.nat_rules, config.candidate.nat_rules], ["Policies", config.running.policies, config.candidate.policies], ["Profiles", config.running.security_profiles, config.candidate.security_profiles],
  ].filter(([, running, candidate]) => objectChanged(running, candidate)).map(([name]) => String(name)) : [];

  async function saveEditor() {
    if (saveInFlight.current) return;
    if (staleDraft) { setParseError("Bản nền đã thay đổi ở phiên khác. Giữ/copy nháp và đọc lại Candidate trước khi lưu; không ghi đè bản cũ."); return; }
    try {
      const parsed = JSON.parse(editor) as NGFWConfig;
      setParseError("");
      saveInFlight.current = true;
      setBusy("save");
      const ok = await onSave(parsed);
      if (ok) setEditorDirty(false);
    } catch (error) {
      setParseError(error instanceof Error ? error.message : "JSON không hợp lệ");
    } finally {
      setBusy("");
      saveInFlight.current = false;
    }
  }
  function formatEditor() {
    try {
      const formatted = JSON.stringify(JSON.parse(editor), null, 2);
      setEditor(formatted);
      setEditorDirty(formatted !== (config ? JSON.stringify(editableConfig(config.candidate), null, 2) : ""));
      setParseError("");
    }
    catch (error) { setParseError(error instanceof Error ? error.message : "JSON không hợp lệ"); }
  }
  function loadRunningIntoEditor() {
    if (!config) return;
    if (editorDirty || dirty) {
      const warning = dirty
        ? "Candidate hiện có thay đổi chưa commit. Nạp Running sẽ ghi đè các thay đổi này trong trình soạn thảo (Candidate backend chỉ thay đổi nếu sau đó bạn bấm Lưu vào Candidate). Tiếp tục?"
        : "Trình soạn thảo có thay đổi chưa lưu. Nạp Running sẽ ghi đè nội dung đang chỉnh. Tiếp tục?";
      if (!window.confirm(warning)) return;
    }
    const runningText = JSON.stringify(editableConfig(config.running), null, 2);
    const candidateText = JSON.stringify(editableConfig(config.candidate), null, 2);
    baseCandidate.current = JSON.stringify(editableConfig(config.candidate)); baseVersion.current = config.version.version;
    setEditor(runningText);
    setEditorDirty(runningText !== candidateText);
    setParseError("");
  }

  return <div className="page-stack">
    {originPage && <div className="configuration-context"><button type="button" className="back-link" onClick={() => onBack(originPage)}>← Quay lại {pageShortLabel[originPage]}</button><nav className="breadcrumb" aria-label="Breadcrumb"><span>{pageShortLabel[originPage]}</span><Icon name="chevron" size={12}/><strong>Cấu hình JSON</strong></nav></div>}
    <section className="advanced-editor-note"><Icon name="configuration" size={17}/><div><strong>Advanced Configuration Editor</strong><span>Trang Chính sách và trình soạn thảo này dùng chung một Candidate backend và cùng quy trình Commit.</span></div></section>
    <ConfigStatusBar config={config} dirty={dirty} comment={comment} onComment={setComment} busy={busy} onValidate={async () => { setBusy("validate"); await onValidate(); setBusy(""); }} onCommit={async () => { setBusy("commit"); const ok = await onCommit(comment); setBusy(""); if (ok) setComment(""); }} onRollback={async () => { setBusy("rollback"); await onRollback(); setBusy(""); }}/>
    {staleDraft && <p role="alert" className="inline-error">Bản nền đã đổi ở phiên khác; nháp được giữ nguyên và Save bị khóa. Sao chép nháp, đọc lại Candidate rồi đối chiếu trước khi lưu.</p>}
    <div className="config-layout">
      <section className="panel editor-panel"><div className="panel-heading"><div><h2>Candidate JSON</h2><p>Trình soạn thảo → Lưu vào Candidate → Validate → Commit</p></div><div className="editor-actions"><Badge tone={editorDirty ? "medium" : "low"}>{editorDirty ? "Editor chưa lưu" : "Editor đồng bộ Candidate"}</Badge><Button variant="ghost" disabled={!config} title="Chỉ thay nội dung trình soạn thảo, không áp dụng cấu hình." onClick={loadRunningIntoEditor}>Nạp Running vào trình soạn thảo</Button><Button variant="ghost" title="Định dạng JSON trong trình soạn thảo" onClick={formatEditor}>Format</Button><Button permission="admin" variant="primary" icon="check" busy={busy === "save"} disabled={!editorDirty || staleDraft} title="Chỉ cập nhật Candidate backend; chưa Commit hoặc áp dụng dataplane" onClick={() => void saveEditor()}>Lưu vào Candidate</Button></div></div>{parseError && <div className="inline-error"><Icon name="warning" size={15}/>{parseError}</div>}<textarea className="code-editor" spellCheck={false} value={editor} onChange={(event) => { const value = event.target.value; setEditor(value); setEditorDirty(value !== (config ? JSON.stringify(editableConfig(config.candidate), null, 2) : "")); setParseError(""); }} aria-label="Candidate configuration JSON"/></section>
      <aside className="config-aside">
        <section className="panel"><div className="panel-heading"><div><h2>Thay đổi</h2><p>So với running v{config?.version.version ?? 0}</p></div></div>{changedSections.length ? <div className="change-list">{changedSections.map((name) => <div key={name}><span className="change-dot"/><strong>{name}</strong><Badge tone="medium">Changed</Badge></div>)}</div> : <EmptyState icon="check" title="Không có thay đổi" description="Candidate đang giống running configuration."/>}</section>
        <section className="panel limits"><div className="panel-heading"><div><h2>Resource limits</h2><p>Giá trị candidate; HTTP/ML/inspection là reserved M3+</p></div></div><DetailPair label="Active sessions" value={formatNumber(config?.candidate.max_sessions)}/><DetailPair label="Event queue" value={formatNumber(config?.candidate.max_events_queue)}/><DetailPair label="HTTP body (M3+)" value={formatBytes(config?.candidate.max_http_body_inspection)}/><DetailPair label="HTTP headers (M3+)" value={formatBytes(config?.candidate.max_http_header_size)}/><DetailPair label="ML timeout (M3+)" value={`${config?.candidate.ml_timeout_millis ?? 0} ms`}/><DetailPair label="Inspection deadline (M3+)" value={`${config?.candidate.request_inspection_timeout_millis ?? 0} ms`}/></section>
        <section className="panel version-card"><span className="eyebrow">LAST KNOWN GOOD</span><strong>Version {config?.version.version ?? 0}</strong><p>{config?.version.comment || "Chưa có commit được lưu"}</p><small>{formatDate(config?.version.timestamp)}</small>{config?.version.checksum && <code title={config.version.checksum}>{config.version.checksum.slice(0, 14)}…</code>}</section>
      </aside>
    </div>
  </div>;
}

function SystemPage({ access, live, config, token, user, onAccess, onSignOut }: { access: AccessState; live: LiveData; config: ConfigExport | null; token: string; user: User | null; onAccess: () => void; onSignOut: () => Promise<void> }) {
  const components = Object.entries(live.health?.components ?? {});
  return <div className="page-stack">
    <section className="system-grid">{components.map(([name, item]) => <article className="system-card" key={name}><div className={cx("system-status-icon", item.status)}><Icon name={item.status === "down" ? "warning" : "check"}/></div><div><span>{name}</span><strong>{item.name || name}</strong><p>{item.message || "Component hoạt động bình thường"}</p><small>Cập nhật {relativeTime(item.updated_at)}</small></div><Badge tone={item.status === "down" ? "critical" : item.status === "degraded" ? "medium" : "low"}>{item.status}</Badge></article>)}</section>
    <div className="split-grid equal">
      <section className="panel"><div className="panel-heading"><div><h2>Runtime protection</h2><p>Khả năng bảo vệ quan sát được từ API</p></div></div><div className="setting-list"><div><span>Management API</span><Badge tone={live.health ? "low" : "critical"}>{live.health ? "ONLINE" : "OFFLINE"}</Badge></div><div><span>ML inference</span><Badge tone={live.ml?.configured ? "low" : "medium"}>{live.ml?.configured ? "CONFIGURED" : "EXTERNAL / OFF"}</Badge></div><div><span>Event queue loss</span><strong>{formatNumber(live.stats?.event_queue_dropped)}</strong></div><div><span>Default inter-zone</span><Badge tone={config?.running.default_deny ? "low" : "critical"}>{config?.running.default_deny ? "DENY" : "ALLOW"}</Badge></div><div><span>Config version</span><strong>v{config?.version.version ?? 0}</strong></div></div></section>
      <section className="panel access-panel"><div className="panel-heading"><div><h2>Quyền truy cập</h2><p>Thông tin xác thực chỉ được lưu trong browser local storage</p></div><span className={cx("large-avatar", (access.status === "account" || access.status === "api-token") && "unlocked")}>{user?.username?.slice(0, 2).toUpperCase() ?? <Icon name="lock"/>}</span></div><div className="access-summary"><DetailPair label="Danh tính" value={user?.username ?? (token ? "API token" : "Anonymous")}/><DetailPair label="Vai trò" value={accessLabel(access)}/><DetailPair label="Thao tác ghi" value={canAccess(access, "admin") ? "Quyền quản trị" : canAccess(access, "operator") ? "Quyền vận hành; không Commit" : "Đã khóa"}/></div><div className="button-row"><Button variant="primary" icon="lock" onClick={onAccess}>{token ? "Đổi thông tin xác thực" : "Mở quyền thay đổi"}</Button>{token && <Button variant="ghost" icon="logout" onClick={() => void onSignOut()}>Đăng xuất</Button>}</div></section>
    </div>
    {live.stats?.m2 && <M2RuntimeStatus stats={live.stats.m2}/>}
    <section className="panel"><div className="panel-heading"><div><h2>Giới hạn vận hành</h2><p>Các ngưỡng bảo vệ tài nguyên từ candidate configuration</p></div></div><div className="limit-grid"><Limit label="Sessions" value={formatNumber(config?.candidate.max_sessions)} hint="Tối đa đồng thời"/><Limit label="Event queue" value={formatNumber(config?.candidate.max_events_queue)} hint="Security signals"/><Limit label="HTTP body" value={formatBytes(config?.candidate.max_http_body_inspection)} hint="Dữ liệu kiểm tra"/><Limit label="Header" value={formatBytes(config?.candidate.max_http_header_size)} hint="Mỗi request"/><Limit label="URL" value={formatBytes(config?.candidate.max_url_length)} hint="Chiều dài tối đa"/><Limit label="Deadline" value={`${config?.candidate.request_inspection_timeout_millis ?? 0} ms`} hint="Request inspection"/></div></section>
    {canAccess(access, "admin") ? <UserManagement token={token} currentUser={user} onAccess={onAccess}/> : <section className="panel"><h2>Tài khoản quản trị</h2><p>Cần quyền ADMIN đã xác minh để quản lý tài khoản.</p></section>}
  </div>;
}

function M2RuntimeStatus({ stats }: { stats: NonNullable<Stats["m2"]> }) {
  const { conntrack, ingest, resync, store } = stats;
  const measured = (value?: number) => value === undefined ? "Chưa có mẫu" : formatNumber(value);
  const resyncLabel = resync.status === "complete" ? "Hoàn tất" : resync.status === "incomplete" ? "Chưa đầy đủ" : resync.status === "running" ? "Đang đọc conntrack" : "Đang khởi tạo";
  return <section className="panel">
    <div className="panel-heading"><div><h2>Đồng bộ phiên M2</h2></div></div>
    <div className="setting-list">
      <DetailPair label="Bảng conntrack" value={conntrack.count === undefined || conntrack.max === undefined ? "Chưa có mẫu" : formatNumber(conntrack.count) + " / " + formatNumber(conntrack.max) + (conntrack.status === "stale" ? " · mẫu cũ" : "")}/>
      <DetailPair label="Kernel drop / early drop" value={measured(conntrack.drop) + " / " + measured(conntrack.early_drop)}/>
      <DetailPair label="Kernel insert failed" value={measured(conntrack.insert_failed)}/>
      <DetailPair label="Báo mất dữ liệu netlink" value={formatNumber(ingest.netlink_loss)}/>
      <DetailPair label="Event bị từ chối ở engine" value={formatNumber(ingest.queue_rejected)}/>
      <DetailPair label="Bản ghi UI bị ghi đè" value={formatNumber(ingest.ring_overwritten)}/>
      <DetailPair label="Đối soát" value={resyncLabel + (resync.last_complete ? " · " + relativeTime(resync.last_complete) : "")}/>
      <DetailPair label="Phiên chờ xác minh" value={formatNumber(resync.pending)}/>
      <DetailPair label="RuntimeStore active / capacity" value={formatNumber(store.active) + " / " + formatNumber(store.capacity)}/>
      <DetailPair label="Lượt thêm phiên bị từ chối" value={formatNumber(store.rejected)}/>
    </div>
  </section>;
}

function Limit({ label, value, hint }: { label: string; value: string; hint: string }) { return <div className="limit-item"><span>{label}</span><strong>{value}</strong><small>{hint}</small></div>; }

function UserManagement({ token, currentUser, onAccess }: { token: string; currentUser: User | null; onAccess: () => void }) {
  const [users, setUsers] = useState<User[]>([]);
  const [available, setAvailable] = useState<boolean | null>(null);
  const [message, setMessage] = useState("");
  const [formOpen, setFormOpen] = useState(false);
  const [saving, setSaving] = useState("");

  const loadUsers = useCallback(async () => {
    if (!token) { setUsers([]); setAvailable(null); return; }
    try {
      setUsers(await api<User[]>("/api/v1/users", {}, token));
      setAvailable(true);
      setMessage("");
    } catch (error) {
      setAvailable(accountsAbsent(error) ? false : null);
      setUsers([]);
      setMessage(errorMessage(error));
    }
  }, [token]);

  useEffect(() => { void loadUsers(); }, [loadUsers]);

  async function updateUser(user: User, change: Partial<User>) {
    setSaving(user.id);
    try {
      await api<User>(`/api/v1/users/${encodeURIComponent(user.id)}`, { method: "PUT", body: JSON.stringify({ username: change.username ?? user.username, role: change.role ?? user.role, enabled: change.enabled ?? user.enabled }) }, token);
      setMessage(currentUser?.id === user.id ? "Tài khoản hiện tại đã đổi; hãy đăng nhập lại nếu token bị thu hồi." : "Đã cập nhật tài khoản.");
      await loadUsers();
    } catch (error) { setMessage(errorMessage(error)); }
    finally { setSaving(""); }
  }

  async function deleteUser(user: User) {
    if (!window.confirm(`Xóa tài khoản “${user.username}”?`)) return;
    setSaving(user.id);
    try {
      await api(`/api/v1/users/${encodeURIComponent(user.id)}`, { method: "DELETE" }, token);
      setMessage("Đã xóa tài khoản.");
      await loadUsers();
    } catch (error) { setMessage(errorMessage(error)); }
    finally { setSaving(""); }
  }

  return <section className="panel table-panel user-panel"><div className="panel-heading padded"><div><h2>Tài khoản quản trị</h2><p>RBAC ADMIN, OPERATOR và VIEWER; mật khẩu được băm bằng Argon2id</p></div>{token && available && <Button variant="primary" icon="plus" onClick={() => setFormOpen(true)}>Thêm tài khoản</Button>}</div>
    {!token ? <div className="inline-access"><Icon name="lock"/><div><strong>Cần quyền ADMIN để quản lý tài khoản</strong><p>Đăng nhập hoặc nhập API token trước.</p></div><Button variant="secondary" onClick={onAccess}>Mở quyền</Button></div> : available === false ? <div className="inline-access"><Icon name="warning"/><div><strong>Account authentication chưa khả dụng</strong><p>{message}</p></div></div> : <><div className="table-scroll"><table><thead><tr><th>Tài khoản</th><th>Vai trò</th><th>Trạng thái</th><th>Session hiện tại</th><th/></tr></thead><tbody>{users.map((item) => <tr key={item.id}><td><strong>{item.username}</strong><small className="mono">{item.id}</small></td><td><select value={item.role} disabled={saving === item.id} onChange={(event) => void updateUser(item, { role: event.target.value })}><option>ADMIN</option><option>OPERATOR</option><option>VIEWER</option></select></td><td><button className={cx("toggle", item.enabled && "on")} disabled={saving === item.id} onClick={() => void updateUser(item, { enabled: !item.enabled })}><i/></button></td><td>{currentUser?.id === item.id ? <Badge tone="blue">Đang đăng nhập</Badge> : <span className="muted">—</span>}</td><td><button className="icon-button danger-hover" disabled={saving === item.id || currentUser?.id === item.id} title="Xóa tài khoản" onClick={() => void deleteUser(item)}>{saving === item.id ? <span className="spinner"/> : <Icon name="trash" size={15}/>}</button></td></tr>)}</tbody></table></div>{message && <div className="user-message">{message}</div>}</>}
    {formOpen && <UserEditor busy={saving === "new"} onClose={() => setFormOpen(false)} onSave={async (input) => { setSaving("new"); try { await api<User>("/api/v1/users", { method: "POST", body: JSON.stringify(input) }, token); setMessage("Đã tạo tài khoản mới."); setFormOpen(false); await loadUsers(); } catch (error) { setMessage(errorMessage(error)); } finally { setSaving(""); } }}/>} 
  </section>;
}

function UserEditor({ busy, onClose, onSave }: { busy: boolean; onClose: () => void; onSave: (value: { username: string; password: string; role: string; enabled: boolean }) => Promise<void> }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("VIEWER");
  return <div className="modal-layer"><button className="modal-scrim" aria-label="Đóng" onClick={onClose}/><form className="modal access-modal" onSubmit={(event) => { event.preventDefault(); void onSave({ username: username.trim(), password, role, enabled: true }); }}><div className="modal-header"><div><span className="eyebrow">RBAC USER</span><h2>Thêm tài khoản</h2></div><button type="button" className="icon-button" onClick={onClose}><Icon name="close"/></button></div><div className="modal-body auth-form"><label>Tên đăng nhập<input required autoComplete="off" value={username} onChange={(event) => setUsername(event.target.value)}/></label><label>Mật khẩu<input required minLength={12} type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)}/><small>Tối thiểu 12 ký tự được khuyến nghị.</small></label><label>Vai trò<select value={role} onChange={(event) => setRole(event.target.value)}><option value="VIEWER">VIEWER · chỉ xem</option><option value="OPERATOR">OPERATOR · vận hành</option><option value="ADMIN">ADMIN · toàn quyền</option></select></label></div><div className="modal-footer"><Button type="button" variant="ghost" onClick={onClose}>Hủy</Button><Button type="submit" variant="primary" icon="plus" busy={busy}>Tạo tài khoản</Button></div></form></div>;
}

function AccessModal({ access, token, user, onClose, onLogin, onToken, onSignOut }: { access: AccessState; token: string; user: User | null; onClose: () => void; onLogin: (username: string, password: string) => Promise<boolean>; onToken: (token: string) => void; onSignOut: () => Promise<void> }) {
  const [mode, setMode] = useState<"account" | "token">("token");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [apiToken, setAPIToken] = useState(token);
  const [busy, setBusy] = useState(false);
  async function login(event: FormEvent) { event.preventDefault(); setBusy(true); await onLogin(username, password); setBusy(false); }
  function saveToken(event: FormEvent) { event.preventDefault(); if (apiToken.trim()) onToken(apiToken); }
  return <div className="modal-layer"><button className="modal-scrim" aria-label="Đóng" onClick={onClose}/><div className="modal access-modal"><div className="modal-header"><div><span className="eyebrow">MANAGEMENT ACCESS</span><h2>{token ? "Thông tin xác thực" : "Mở quyền thay đổi"}</h2></div><button className="icon-button" onClick={onClose}><Icon name="close"/></button></div><div className="access-intro"><span className={cx("access-shield", (access.status === "account" || access.status === "api-token") && "active")}><Icon name={access.status === "account" || access.status === "api-token" ? "check" : "lock"} size={25}/></span><div><strong>{accessLabel(access)}</strong><p>Sessions và sự kiện cần xác thực. Quyền thay đổi phụ thuộc vai trò và từng thao tác.</p></div></div><div className="auth-tabs"><button className={cx(mode === "token" && "active")} onClick={() => setMode("token")}>API token</button><button disabled={access.accounts === "absent"} title={access.accounts === "absent" ? "Appliance chỉ cấu hình API token" : undefined} className={cx(mode === "account" && "active")} onClick={() => setMode("account")}>Tài khoản</button></div>{mode === "token" ? <form className="modal-body auth-form" onSubmit={saveToken}><label>Bearer token<input type="password" autoComplete="off" required value={apiToken} onChange={(event) => setAPIToken(event.target.value)} placeholder="Token do quản trị viên cung cấp"/></label><p className="form-note">Token sẽ được xác minh với appliance trước khi mở quyền thay đổi.</p><Button type="submit" variant="primary" icon="lock">Lưu token</Button></form> : <form className="modal-body auth-form" onSubmit={login}><label>Tên đăng nhập<input autoComplete="username" required value={username} onChange={(event) => setUsername(event.target.value)}/></label><label>Mật khẩu<input type="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)}/></label><p className="form-note">Dùng tài khoản được quản trị viên cấp. Nếu không đăng nhập được, kiểm tra thông báo từ appliance.</p><Button type="submit" variant="primary" icon="lock" busy={busy}>Đăng nhập</Button></form>}{token && <div className="modal-footer"><Button variant="ghost" icon="logout" onClick={() => void onSignOut()}>Xóa token và đăng xuất</Button></div>}</div></div>;
}
