import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./App.css";

type Page = "dashboard" | "lab" | "tools" | "monitor" | "logs" | "settings";
type LogGroup = "lab" | "tools" | "monitor";
type Protocol = "TCP" | "UDP" | "DNS" | "HTTP" | "PING" | "PORT" | "ICMP" | "OTHER" | "SYSTEM";
type Direction = "SEND" | "RECEIVE" | "INFO" | "ERROR";

type PacketLog = {
  id: string;
  group: LogGroup;
  time: string;
  protocol: Protocol;
  direction: Direction;
  source: string;
  destination: string;
  size: number;
  packets?: number;
  status: "OK" | "ERROR";
  raw: string;
  ascii?: string;
  hex?: string;
};

type MonitorInterfaceInfo = {
  rawName: string;
  displayName: string;
  kind: "Loopback" | "Npcap" | "Wi-Fi" | "Ethernet" | "Virtual" | "Other";
  label: string;
  guid?: string;
  friendlyName?: string;
  description?: string;
  status?: string;
  macAddress?: string;
  ipv4: string[];
};

type Settings = {
  tcpServerBindIp: string;
  tcpServerPort: number;
  tcpClientTargetIp: string;
  tcpClientTargetPort: number;
  udpListenerBindIp: string;
  udpListenerPort: number;
  udpSenderTargetIp: string;
  udpSenderTargetPort: number;
  externalTcpServerPort: number;
  externalUdpListenerPort: number;
  maxLogs: number;
};

const DEFAULT_SETTINGS: Settings = {
  tcpServerBindIp: "127.0.0.1",
  tcpServerPort: 5000,
  tcpClientTargetIp: "127.0.0.1",
  tcpClientTargetPort: 5000,
  udpListenerBindIp: "127.0.0.1",
  udpListenerPort: 6000,
  udpSenderTargetIp: "127.0.0.1",
  udpSenderTargetPort: 6000,
  externalTcpServerPort: 7000,
  externalUdpListenerPort: 7001,
  maxLogs: 2000,
};

const STORAGE_KEY = "netlab-studio-settings-v3";

function nowTime() {
  const d = new Date();
  return d.toLocaleTimeString("tr-TR", { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
}

function normalizeHexInput(value: string): string {
  const cleaned = value.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
  return cleaned.match(/.{1,2}/g)?.join(" ") ?? "";
}

function isValidHex(value: string): boolean {
  const parts = value.trim().split(/\s+/).filter(Boolean);
  return parts.length > 0 && parts.every((p) => /^[0-9A-F]{2}$/.test(p));
}

function textToHex(value: string): string {
  return Array.from(new TextEncoder().encode(value))
    .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
    .join(" ");
}

function hexToText(value: string): string {
  if (!isValidHex(value)) return "";
  const bytes = value.trim().split(/\s+/).map((p) => parseInt(p, 16));
  return new TextDecoder().decode(new Uint8Array(bytes));
}

function parseByteSize(raw: string): number {
  const m = raw.match(/(\d+)\s*byte/i);
  return m ? Number(m[1]) : 0;
}

function parseAscii(raw: string): string | undefined {
  const m = raw.match(/\[ASCII\]\s*(.*)/);
  return m?.[1]?.trim();
}

function parseHex(raw: string): string | undefined {
  const m = raw.match(/\[HEX\]\s*(.*)/);
  return m?.[1]?.trim();
}

function makeLog(input: Partial<PacketLog> & Pick<PacketLog, "group" | "raw">): PacketLog {
  const raw = input.raw;
  let protocol: Protocol = input.protocol ?? "SYSTEM";
  let direction: Direction = input.direction ?? "INFO";
  let status: "OK" | "ERROR" = input.status ?? (raw.includes("✗") || raw.toLowerCase().includes("error") ? "ERROR" : "OK");

  let packets = input.packets;
  const packetMatch = raw.match(/(\d+)\s*paket/);
  if (packetMatch) packets = parseInt(packetMatch[1]);

  if (raw.includes("[TCP ↑]")) { protocol = "TCP"; direction = "SEND"; }
  else if (raw.includes("[TCP ↓]")) { protocol = "TCP"; direction = "RECEIVE"; }
  else if (raw.includes("[SUNUCU ↓]")) { protocol = "TCP"; direction = "RECEIVE"; }
  else if (raw.includes("[UDP ↑]")) { protocol = "UDP"; direction = "SEND"; }
  else if (raw.includes("[UDP ↓]")) { protocol = "UDP"; direction = "RECEIVE"; }
  else if (raw.includes("[PING")) { protocol = "PING"; }
  else if (raw.includes("[DNS")) { protocol = "DNS"; }
  else if (raw.includes("[HTTP")) { protocol = "HTTP"; }
  else if (raw.includes("[TARAMA") || raw.includes("[PORT")) { protocol = "PORT"; }

  return {
    id: crypto.randomUUID(),
    time: nowTime(),
    group: input.group,
    protocol,
    direction,
    source: input.source ?? (direction === "SEND" ? "NetLab" : "External/Engine"),
    destination: input.destination ?? (direction === "SEND" ? "Target" : "NetLab"),
    size: input.size ?? parseByteSize(raw),
    // Packets sadece gerçek veri loglarında (SEND/RECEIVE) anlamlı
    packets: (direction === "SEND" || direction === "RECEIVE") ? (packets ?? 1) : undefined,
    status,
    raw,
    ascii: input.ascii ?? parseAscii(raw),
    hex: input.hex ?? parseHex(raw),
  };
}

function loadSettings(): Settings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

function saveSettings(settings: Settings) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
}

function downloadText(filename: string, content: string, mime = "text/plain") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function logsToTxt(logs: PacketLog[]) {
  return logs
    .map((l) =>
      `[${l.time}] ${l.group.toUpperCase()} ${l.protocol} ${l.direction} ${l.source} -> ${l.destination} ${l.size}B${l.packets !== undefined ? ` ${l.packets}pkt` : ""} ${l.status}\n${l.raw}`
    )
    .join("\n\n");
}

function logsToCsv(logs: PacketLog[]) {
  const header = "time,group,protocol,direction,source,destination,size,packets,status,ascii,hex,raw";
  const esc = (s: unknown) => `"${String(s ?? "").replace(/"/g, '""')}"`;
  return [
    header,
    ...logs.map((l) =>
      [l.time, l.group, l.protocol, l.direction, l.source, l.destination,
       l.size, l.packets ?? "", l.status, l.ascii, l.hex, l.raw].map(esc).join(",")
    ),
  ].join("\n");
}

function firstUsefulLine(raw: string): string {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0 && !line.includes("Başlatıldı")) ?? raw.trim();
}

function logSummary(log: PacketLog): string {
  if (log.protocol === "DNS") {
    const query = log.raw.match(/\[DNS\]\s*([^\n]+için sorgu)/i)?.[1]?.trim();
    const answer = log.raw.match(/\[DNS\]\s*Cevap:\s*([^\n]+)/i)?.[1]?.trim();
    const count = log.raw.match(/\[DNS\]\s*Cevap sayısı:\s*([^\n]+)/i)?.[1]?.trim();
    return [query, answer && `Cevap: ${answer}`, count && `Cevap sayısı: ${count}`]
      .filter(Boolean)
      .join(" • ") || firstUsefulLine(log.raw);
  }

  if (log.protocol === "HTTP") {
    const status = log.raw.match(/\[HTTP ✓\]\s*([^\n]+)/i)?.[1]?.trim();
    const error = log.raw.match(/\[HTTP ✗\]\s*([^\n]+)/i)?.[1]?.trim();
    return status ? `HTTP ${status}` : error ? `HTTP Hata: ${error}` : firstUsefulLine(log.raw);
  }

  if (log.protocol === "PORT") {
    const scan = log.raw.match(/\[TARAMA\]\s*([^\n]+)/i)?.[1]?.trim();
    const openCount = log.raw.match(/\[TARAMA\]\s*([^\n]+açık)/i)?.[1]?.trim();
    const firstPort = log.raw.match(/\[PORT ✓\]\s*([^\n]+)/i)?.[1]?.trim();
    return [scan, openCount, firstPort && `İlk açık: ${firstPort}`]
      .filter(Boolean)
      .join(" • ") || firstUsefulLine(log.raw);
  }

  if (log.raw.includes("[PCAP]")) {
    const service = pcapServiceGuess(log.source) ?? pcapServiceGuess(log.destination);
    return `${log.protocol} ${service ? `• ${service} ` : ""}• ${log.source} → ${log.destination} • Len=${log.size} B`;
  }

  return log.ascii || firstUsefulLine(log.raw);
}

function endpointIp(endpoint: string): string {
  if (!endpoint) return "";
  if (endpoint.includes(":")) return endpoint.split(":")[0];
  return endpoint;
}

function pcapServiceGuess(endpoint: string): string | undefined {
  const port = endpoint.match(/:(\d+)$/)?.[1];
  const map: Record<string, string> = {
    "443": "HTTPS/TLS",
    "80": "HTTP",
    "53": "DNS",
    "22": "SSH",
    "123": "NTP",
    "5000": "NetLab TCP",
    "6000": "NetLab UDP",
    "7000": "External TCP Test",
    "7001": "External UDP Test",
  };
  return port ? map[port] : undefined;
}

function parsePcapEvent(raw: string, localIps: string[] = []): Partial<PacketLog> {
  const get = (label: string) => raw.match(new RegExp(`\\[${label}\\]\\s*([^\\n]+)`, "i"))?.[1]?.trim();
  const protoRaw = (get("PROTO") ?? "OTHER").toUpperCase();
  const proto: Protocol =
    protoRaw === "TCP" || protoRaw === "UDP" || protoRaw === "ICMP"
      ? (protoRaw as Protocol)
      : protoRaw === "SYSTEM"
      ? "SYSTEM"
      : "OTHER";
  const src = get("SRC") ?? "Unknown";
  const dst = get("DST") ?? "Unknown";
  const sizeText = get("SIZE") ?? "0";
  const size = Number(sizeText.match(/\d+/)?.[0] ?? 0);
  const hex = get("HEX") ?? undefined;
  const srcIp = endpointIp(src);
  const dstIp = endpointIp(dst);
  const isLocalSrc = localIps.includes(srcIp) || srcIp === "127.0.0.1";
  const isLocalDst = localIps.includes(dstIp) || dstIp === "127.0.0.1";
  const direction: Direction =
    proto === "SYSTEM"
      ? "INFO"
      : isLocalSrc && !isLocalDst
      ? "SEND"
      : isLocalDst && !isLocalSrc
      ? "RECEIVE"
      : "RECEIVE";
  const service = pcapServiceGuess(src) ?? pcapServiceGuess(dst);
  const summary = service ? `${proto} ${service} packet` : `${proto} packet`;
  return {
    protocol: proto,
    direction,
    source: src,
    destination: dst,
    size,
    hex,
    ascii: summary,
    status: raw.includes("✗") ? "ERROR" : "OK",
  };
}

const pages: { id: Page; title: string; subtitle: string }[] = [
  { id: "dashboard", title: "Dashboard", subtitle: "Genel durum ve canlı özet" },
  { id: "lab", title: "Lab Mode", subtitle: "TCP / UDP localhost laboratuvarı" },
  { id: "tools", title: "Tools", subtitle: "Ping, DNS, HTTP ve local port checker" },
  { id: "monitor", title: "Monitor Mode", subtitle: "Npcap eklendiğinde canlı trafik izleme" },
  { id: "logs", title: "Logs / Export", subtitle: "Ayrı log havuzları ve export" },
  { id: "settings", title: "Settings", subtitle: "Kalıcı varsayılan ayarlar" },
];

export default function App() {
  const [page, setPage] = useState<Page>("dashboard");
  const [settings, setSettings] = useState<Settings>(() => loadSettings());

  const [logs, setLogs] = useState<Record<LogGroup, PacketLog[]>>({ lab: [], tools: [], monitor: [] });
  const [paused, setPaused] = useState<Record<LogGroup, boolean>>({ lab: false, tools: false, monitor: false });
  const [selectedLog, setSelectedLog] = useState<PacketLog | undefined>();

  const [tcpServerRunning, setTcpServerRunning] = useState(false);
  const [tcpClientConnected, setTcpClientConnected] = useState(false);
  const [udpListenerRunning, setUdpListenerRunning] = useState(false);
  const [captureRunning, setCaptureRunning] = useState(false);
  const [monitorInterfaces, setMonitorInterfaces] = useState<MonitorInterfaceInfo[]>([]);
  const [monitorInterface, setMonitorInterface] = useState("");
  const [monitorFilter, setMonitorFilter] = useState("tcp or udp or icmp");
  const monitorLocalIpsRef = useRef<string[]>([]);

  const [messageMode, setMessageMode] = useState<"TEXT" | "HEX">("TEXT");
  const [protocol, setProtocol] = useState<"TCP" | "UDP">("TCP");
  const [message, setMessage] = useState("Merhaba NetLab!");

  function addLog(group: LogGroup, raw: string, patch?: Partial<PacketLog>) {
    if (paused[group]) return;
    const log = makeLog({ group, raw, ...patch });
    setLogs((prev) => {
      const next = [log, ...prev[group]].slice(0, settings.maxLogs);
      return { ...prev, [group]: next };
    });
    setSelectedLog(log);
  }

  useEffect(() => {
    const unsubscribers: Array<Promise<() => void>> = [];

    unsubscribers.push(listen<string>("tcp-mesaj", (e) => addLog("lab", e.payload, { source: "TCP Server", destination: "TCP Client" })));
    unsubscribers.push(listen<string>("sunucu-mesaj", (e) => addLog("lab", e.payload, { source: "TCP Client", destination: "TCP Server" })));
    unsubscribers.push(listen<string>("udp-mesaj", (e) => addLog("lab", e.payload, { source: "UDP Sender", destination: "UDP Listener" })));
    unsubscribers.push(listen<string>("pcap-paket", (e) => addLog("monitor", e.payload, parsePcapEvent(e.payload, monitorLocalIpsRef.current))));

    return () => {
      unsubscribers.forEach((p) => p.then((u) => u()));
    };
  }, [paused, settings.maxLogs]);

  useEffect(() => {
    const selected = monitorInterfaces.find((iface) => iface.rawName === monitorInterface);
    monitorLocalIpsRef.current = selected?.ipv4 ?? [];
  }, [monitorInterfaces, monitorInterface]);

  const preview = useMemo(() => {
    if (messageMode === "TEXT") {
      const bytes = new TextEncoder().encode(message);
      return { valid: true, ascii: message, hex: textToHex(message), size: bytes.length };
    }
    const normalized = normalizeHexInput(message);
    const valid = isValidHex(normalized);
    return {
      valid,
      ascii: valid ? hexToText(normalized) : "Eksik/geçersiz HEX byte",
      hex: normalized,
      size: valid ? normalized.split(/\s+/).length : 0,
    };
  }, [message, messageMode]);

  function updateSettings(patch: Partial<Settings>) {
    setSettings((s) => ({ ...s, ...patch }));
  }

  async function callString(group: LogGroup, label: string, fn: () => Promise<string>, patch?: Partial<PacketLog>) {
    try {
      addLog(group, `[${label}] Başlatıldı`, { protocol: "SYSTEM", direction: "INFO", source: "UI", destination: "Engine" });
      const result = await fn();
      addLog(group, result, patch);
      return result;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      addLog(group, `[${label} ✗] ${msg}`, { protocol: "SYSTEM", direction: "ERROR", status: "ERROR", source: "UI", destination: "Engine" });
      return msg;
    }
  }

  async function startTcpServer() {
    const r = await callString("lab", "TCP Server", () => invoke<string>("tcp_sunucu_baslat", { port: settings.tcpServerPort }), {
      protocol: "TCP", direction: "INFO", source: "TCP Server", destination: `${settings.tcpServerBindIp}:${settings.tcpServerPort}`,
    });
    if (!r.includes("✗")) setTcpServerRunning(true);
  }

  async function stopTcpServer() {
    const r = await callString("lab", "TCP Server Stop", () => invoke<string>("tcp_sunucu_durdur"), {
      protocol: "TCP", direction: "INFO", source: "UI", destination: "TCP Server",
    });
    if (!r.includes("✗")) setTcpServerRunning(false);
  }

  async function connectTcpClient() {
    const r = await callString("lab", "TCP Client", () => invoke<string>("tcp_baglan", { ip: settings.tcpClientTargetIp, port: settings.tcpClientTargetPort }), {
      protocol: "TCP", direction: "INFO", source: "TCP Client", destination: `${settings.tcpClientTargetIp}:${settings.tcpClientTargetPort}`,
    });
    if (!r.includes("✗")) setTcpClientConnected(true);
  }

  async function disconnectTcp() {
    const r = await callString("lab", "TCP Disconnect", () => invoke<string>("baglanti_kes"), {
      protocol: "TCP", direction: "INFO", source: "TCP Client", destination: "TCP Server",
    });
    if (!r.includes("✗")) setTcpClientConnected(false);
  }

  async function startUdpListener() {
    const r = await callString("lab", "UDP Listener", () => invoke<string>("udp_listener_baslat", { bindIp: settings.udpListenerBindIp, port: settings.udpListenerPort }), {
      protocol: "UDP", direction: "INFO", source: "UDP Listener", destination: `${settings.udpListenerBindIp}:${settings.udpListenerPort}`,
    });
    if (!r.includes("✗")) setUdpListenerRunning(true);
  }

  async function stopUdpListener() {
    const r = await callString("lab", "UDP Listener Stop", () => invoke<string>("udp_listener_durdur"), {
      protocol: "UDP", direction: "INFO", source: "UI", destination: "UDP Listener",
    });
    if (!r.includes("✗")) setUdpListenerRunning(false);
  }

  async function sendMessage() {
  if (!preview.valid) {
    addLog("lab", "[SEND ✗] Geçersiz HEX input", { protocol, direction: "ERROR", status: "ERROR" });
    return;
  }

  const payload = messageMode === "HEX" ? preview.ascii : message;
  const byteSize = new TextEncoder().encode(payload).length;

  if (protocol === "TCP") {
    await callString("lab", "TCP Send", () => invoke<string>("tcp_gonder_cmd", { mesaj: payload }), {
      protocol: "TCP",
      direction: "SEND",
      source: "127.0.0.1:client",
      destination: `${settings.tcpClientTargetIp}:${settings.tcpClientTargetPort}`,
      ascii: payload,
      hex: textToHex(payload),
      size: byteSize,
      packets: Math.max(1, Math.ceil(byteSize / 1460)), 
    });
  } else {
    await callString("lab", "UDP Send", () => invoke<string>("udp_gonder", { ip: settings.udpSenderTargetIp, port: settings.udpSenderTargetPort, mesaj: payload }), {
      protocol: "UDP",
      direction: "SEND",
      source: "127.0.0.1:sender",
      destination: `${settings.udpSenderTargetIp}:${settings.udpSenderTargetPort}`,
      ascii: payload,
      hex: textToHex(payload),
      size: byteSize,
      packets: 1,  
    });
  }
}

  async function loadPcapInterfaces() {
    try {
      addLog("monitor", "[PCAP] Arayüz listesi isteniyor", { protocol: "SYSTEM", direction: "INFO", source: "UI", destination: "Npcap" });
      try {
        const detailed = await invoke<MonitorInterfaceInfo[]>("pcap_arayuz_listele_detayli");
        setMonitorInterfaces(detailed);
        if (!monitorInterface && detailed.length > 0) setMonitorInterface(detailed[0].rawName);
        const summary = detailed
          .map((iface) => `${iface.label}\n  Raw: ${iface.rawName}\n  IPv4: ${iface.ipv4.join(", ") || "-"}\n  Status: ${iface.status || "-"}`)
          .join("\n\n");
        addLog("monitor", `[PCAP] ${detailed.length} arayüz bulundu\n${summary || "Npcap SDK yok veya arayüz bulunamadı"}`, {
          protocol: "SYSTEM", direction: "INFO", source: "Npcap", destination: "UI",
        });
      } catch {
        const list = await invoke<string[]>("pcap_arayuz_listele");
        const fallback = list.map((rawName: string, index: number): MonitorInterfaceInfo => {
          const isLoopback = rawName.includes("NPF_Loopback");
          const displayName = isLoopback ? "Loopback Adapter" : `Adapter ${index + 1}`;
          return {
            rawName,
            displayName,
            guid: isLoopback ? "LOOPBACK" : undefined,
            friendlyName: displayName,
            description: isLoopback ? "Npcap Loopback Adapter" : "Raw Npcap capture device",
            status: isLoopback ? "Up" : "Npcap",
            macAddress: "",
            kind: isLoopback ? "Loopback" : "Npcap",
            ipv4: isLoopback ? ["127.0.0.1"] : [],
            label: isLoopback ? "Loopback Adapter — 127.0.0.1" : `${displayName} — ${rawName}`,
          };
        });
        setMonitorInterfaces(fallback);
        if (!monitorInterface && fallback.length > 0) setMonitorInterface(fallback[0].rawName);
        addLog("monitor", `[PCAP] ${fallback.length} arayüz bulundu\n${list.join("\n") || "Npcap SDK yok veya arayüz bulunamadı"}`, {
          protocol: "SYSTEM", direction: "INFO", source: "Npcap", destination: "UI",
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      addLog("monitor", `[PCAP ✗] Arayüz listesi alınamadı: ${msg}`, {
        protocol: "SYSTEM", direction: "ERROR", status: "ERROR", source: "UI", destination: "Npcap",
      });
    }
  }

  async function startCapture() {
    if (!monitorInterface) {
      addLog("monitor", "[PCAP ✗] Önce bir interface seç", { protocol: "SYSTEM", direction: "ERROR", status: "ERROR", source: "UI", destination: "Npcap" });
      return;
    }
    const selected = monitorInterfaces.find((iface) => iface.rawName === monitorInterface);
    monitorLocalIpsRef.current = selected?.ipv4 ?? [];
    const r = await callString("monitor", "PCAP Start", () => invoke<string>("pcap_baslat", { arayuz: monitorInterface, filtre: monitorFilter }), {
      protocol: "SYSTEM", direction: "INFO", source: "UI", destination: selected?.label ?? monitorInterface,
    });
    if (!r.includes("✗")) setCaptureRunning(true);
  }

  async function stopCapture() {
    const r = await callString("monitor", "PCAP Stop", () => invoke<string>("pcap_durdur"), {
      protocol: "SYSTEM", direction: "INFO", source: "UI", destination: "Npcap",
    });
    if (!r.includes("✗")) setCaptureRunning(false);
  }

  async function verify(mode: "passive" | "external-client" | "external-listener", kind: "tcp" | "udp", port: number) {
    const command =
      mode === "passive" ? "open_passive_verify_cmd" :
      mode === "external-client" ? "open_external_client_test_cmd" :
      "open_external_listener_cmd";

    const title =
      mode === "passive" ? "Passive Verify" :
      mode === "external-client" ? "External Client/Sender" :
      "External Server/Listener";

    await callString("lab", title, () => invoke<string>(command, { kind, port }), {
      protocol: kind.toUpperCase() as "TCP" | "UDP",
      direction: "INFO",
      source: "UI",
      destination: "PowerShell",
    });
  }

  const allLogs = [...logs.lab, ...logs.tools, ...logs.monitor].sort((a, b) => b.time.localeCompare(a.time));
  const pageMeta = pages.find((p) => p.id === page)!;
  const counts = useMemo(() => ({
    lab: logs.lab.length,
    tools: logs.tools.length,
    monitor: logs.monitor.length,
    total: allLogs.length,
    bytes: allLogs.reduce((sum, l) => sum + l.size, 0),
    packets: allLogs
  .filter((l) => l.direction === "SEND" || l.direction === "RECEIVE")
  .reduce((sum, l) => sum + (l.packets ?? 1), 0),
  }), [logs]);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-logo">🌐</div>
          <div>
            <div className="brand-title">SocketFlow</div>
            <div className="brand-subtitle">Network Testing Studio</div>
          </div>
        </div>

        <nav className="nav">
          {pages.map((p) => (
            <button key={p.id} className={`nav-btn ${page === p.id ? "active" : ""}`} onClick={() => setPage(p.id)}>
              {p.title}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <span className={`pill ${tcpServerRunning ? "ok" : "off"}`}>TCP {tcpServerRunning ? "ON" : "OFF"}</span>
          <span className={`pill ${udpListenerRunning ? "ok" : "off"}`}>UDP {udpListenerRunning ? "ON" : "OFF"}</span>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1>{pageMeta.title}</h1>
            <p>{pageMeta.subtitle}</p>
          </div>
          <div className="top-actions">
            <span className="metric">Lab {counts.lab}</span>
            <span className="metric">Tools {counts.tools}</span>
            <span className="metric">Pkts {counts.packets}</span>
            <span className="metric">Bytes {counts.bytes}</span>
          </div>
        </header>

        <section className="content">
          {page === "dashboard" && (
            <Dashboard
              counts={counts}
              tcpServerRunning={tcpServerRunning}
              tcpClientConnected={tcpClientConnected}
              udpListenerRunning={udpListenerRunning}
              captureRunning={captureRunning}
              selectedLog={selectedLog}
              packetCount={counts.packets}
            />
          )}

          {page === "lab" && (
            <LabMode
              settings={settings}
              updateSettings={updateSettings}
              tcpServerRunning={tcpServerRunning}
              tcpClientConnected={tcpClientConnected}
              udpListenerRunning={udpListenerRunning}
              startTcpServer={startTcpServer}
              stopTcpServer={stopTcpServer}
              connectTcpClient={connectTcpClient}
              disconnectTcp={disconnectTcp}
              startUdpListener={startUdpListener}
              stopUdpListener={stopUdpListener}
              verify={verify}
              message={message}
              setMessage={setMessage}
              messageMode={messageMode}
              setMessageMode={setMessageMode}
              protocol={protocol}
              setProtocol={setProtocol}
              preview={preview}
              sendMessage={sendMessage}
              logs={logs.lab}
              paused={paused.lab}
              setPaused={(v: boolean) => setPaused((p) => ({ ...p, lab: v }))}
              clear={() => setLogs((l) => ({ ...l, lab: [] }))}
              setSelectedLog={setSelectedLog}
              selectedLog={selectedLog}
              packetCount={counts.packets}
            />
          )}

          {page === "tools" && (
            <ToolsPage
              addLog={(raw: string, patch?: Partial<PacketLog>) => addLog("tools", raw, patch)}
              call={(label: string, fn: () => Promise<string>, patch?: Partial<PacketLog>) => callString("tools", label, fn, patch)}
              logs={logs.tools}
              paused={paused.tools}
              setPaused={(v: boolean) => setPaused((p) => ({ ...p, tools: v }))}
              clear={() => setLogs((l) => ({ ...l, tools: [] }))}
              setSelectedLog={setSelectedLog}
              selectedLog={selectedLog}
              packetCount={counts.packets}
            />
          )}

          {page === "monitor" && (
            <MonitorPage
              logs={logs.monitor}
              paused={paused.monitor}
              setPaused={(v: boolean) => setPaused((p) => ({ ...p, monitor: v }))}
              clear={() => setLogs((l) => ({ ...l, monitor: [] }))}
              setSelectedLog={setSelectedLog}
              selectedLog={selectedLog}
              interfaces={monitorInterfaces}
              selectedInterface={monitorInterface}
              setSelectedInterface={setMonitorInterface}
              filter={monitorFilter}
              setFilter={setMonitorFilter}
              captureRunning={captureRunning}
              loadInterfaces={loadPcapInterfaces}
              startCapture={startCapture}
              stopCapture={stopCapture}
              packetCount={counts.packets}
            />
          )}

          {page === "logs" && (
            <LogsExport logs={logs} setLogs={setLogs} paused={paused} setPaused={setPaused} setSelectedLog={setSelectedLog} />
          )}

          {page === "settings" && (
            <SettingsPage settings={settings} setSettings={setSettings} />
          )}
        </section>
      </main>
    </div>
  );
}

function Dashboard({ counts, tcpServerRunning, tcpClientConnected, udpListenerRunning, captureRunning, selectedLog, packetCount }: any) {
  return (
    <div className="grid">
      <div className="stats-grid">
        <Stat title="Total Logs" value={counts.total} />
        <Stat title="Lab Logs" value={counts.lab} />
        <Stat title="Tools Logs" value={counts.tools} />
        <Stat title="Total Packets" value={counts.packets} />
        <Stat title="Total Bytes" value={counts.bytes} />
      </div>

      <div className="grid two">
        <div className="card">
          <div className="card-title">Runtime Status</div>
          <StatusRow label="TCP Server" active={tcpServerRunning} text={tcpServerRunning ? "RUNNING" : "STOPPED"} />
          <StatusRow label="TCP Client" active={tcpClientConnected} text={tcpClientConnected ? "CONNECTED" : "DISCONNECTED"} />
          <StatusRow label="UDP Listener" active={udpListenerRunning} text={udpListenerRunning ? "RUNNING" : "STOPPED"} />
          <StatusRow label="Monitor Mode" active={captureRunning} text={captureRunning ? "CAPTURING" : "STOPPED"} />
        </div>

        <PacketInspector log={selectedLog} packetCount={packetCount} />
      </div>
    </div>
  );
}

function LabMode(props: any) {
  const {
    settings, updateSettings,
    startTcpServer, stopTcpServer, connectTcpClient, disconnectTcp, startUdpListener, stopUdpListener,
    verify, message, setMessage, messageMode, setMessageMode, protocol, setProtocol, preview, sendMessage,
    logs, paused, setPaused, clear, setSelectedLog, selectedLog, packetCount,
  } = props;

  function onMessageChange(value: string) {
    setMessage(messageMode === "HEX" ? normalizeHexInput(value) : value);
  }

  return (
    <div className="workspace">
      <div className="workspace-main grid">
        <div className="lab-grid">
          <div className="card control-card">
            <div className="card-title">TCP Server</div>
            <div className="form-grid">
              <Field label="Bind IP" value={settings.tcpServerBindIp} onChange={(v) => updateSettings({ tcpServerBindIp: v })} />
              <Field label="Port" type="number" value={settings.tcpServerPort} onChange={(v) => updateSettings({ tcpServerPort: Number(v) })} />
            </div>
            <div className="btn-row">
              <button className="btn success" onClick={startTcpServer}>Start Server</button>
              <button className="btn danger" onClick={stopTcpServer}>Stop</button>
            </div>
            <div className="btn-row secondary">
              <button className="btn ghost" onClick={() => verify("passive", "tcp", settings.tcpServerPort)}>Passive Verify</button>
              <button className="btn ghost" onClick={() => verify("external-client", "tcp", settings.tcpServerPort)}>External TCP Client</button>
            </div>
          </div>

          <div className="card control-card">
            <div className="card-title">TCP Client</div>
            <div className="form-grid">
              <Field label="Target IP" value={settings.tcpClientTargetIp} onChange={(v) => updateSettings({ tcpClientTargetIp: v })} />
              <Field label="Target Port" type="number" value={settings.tcpClientTargetPort} onChange={(v) => updateSettings({ tcpClientTargetPort: Number(v) })} />
            </div>
            <div className="btn-row">
              <button className="btn" onClick={() => updateSettings({ tcpClientTargetIp: settings.tcpServerBindIp, tcpClientTargetPort: settings.tcpServerPort })}>Use Local Server</button>
              <button className="btn primary" onClick={connectTcpClient}>Connect</button>
              <button className="btn danger" onClick={disconnectTcp}>Disconnect</button>
            </div>
          </div>

          <div className="card control-card">
            <div className="card-title">UDP Listener</div>
            <div className="form-grid">
              <Field label="Bind IP" value={settings.udpListenerBindIp} onChange={(v) => updateSettings({ udpListenerBindIp: v })} />
              <Field label="Listen Port" type="number" value={settings.udpListenerPort} onChange={(v) => updateSettings({ udpListenerPort: Number(v) })} />
            </div>
            <div className="btn-row">
              <button className="btn success" onClick={startUdpListener}>Start Listener</button>
              <button className="btn danger" onClick={stopUdpListener}>Stop</button>
            </div>
            <div className="btn-row secondary">
              <button className="btn ghost" onClick={() => verify("passive", "udp", settings.udpListenerPort)}>Passive Verify</button>
              <button className="btn ghost" onClick={() => verify("external-client", "udp", settings.udpListenerPort)}>External UDP Sender</button>
            </div>
          </div>

          <div className="card control-card">
            <div className="card-title">UDP Sender</div>
            <div className="form-grid">
              <Field label="Target IP" value={settings.udpSenderTargetIp} onChange={(v) => updateSettings({ udpSenderTargetIp: v })} />
              <Field label="Target Port" type="number" value={settings.udpSenderTargetPort} onChange={(v) => updateSettings({ udpSenderTargetPort: Number(v) })} />
            </div>
            <div className="btn-row">
              <button className="btn" onClick={() => updateSettings({ udpSenderTargetIp: settings.udpListenerBindIp, udpSenderTargetPort: settings.udpListenerPort })}>Use Local UDP Listener</button>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-title">Message Composer</div>
          <div className="composer-grid">
            <select className="input" value={protocol} onChange={(e) => setProtocol(e.target.value as "TCP" | "UDP")}>
              <option value="TCP">TCP Connection</option>
              <option value="UDP">UDP Datagram</option>
            </select>
            <select className="input" value={messageMode} onChange={(e) => {
              const mode = e.target.value as "TEXT" | "HEX";
              setMessageMode(mode);
              setMessage(mode === "HEX" ? textToHex(message) : message);
            }}>
              <option value="TEXT">Text Mode</option>
              <option value="HEX">HEX Mode</option>
            </select>
            <button className="btn primary" onClick={sendMessage}>Send</button>
          </div>
          <textarea className="textarea mono" value={message} onChange={(e) => onMessageChange(e.target.value)} />
          <div className="preview-grid">
            <div>
              <div className="muted">ASCII Preview</div>
              <pre className="codebox">{preview.ascii || "-"}</pre>
            </div>
            <div>
              <div className="muted">HEX Preview / {preview.size} B</div>
              <pre className={`codebox ${preview.valid ? "" : "error"}`}>{preview.hex || "-"}</pre>
            </div>
          </div>
        </div>

        <LogTable title="Lab Logs" logs={logs} paused={paused} setPaused={setPaused} clear={clear} setSelectedLog={setSelectedLog} />
      </div>

      <aside className="inspector-pane">
        <PacketInspector log={selectedLog} packetCount={packetCount} />
      </aside>
    </div>
  );
}

function ToolsPage({ call, logs, paused, setPaused, clear, setSelectedLog, selectedLog, packetCount }: any) {
  const [pingTarget, setPingTarget] = useState("8.8.8.8");
  const [domain, setDomain] = useState("google.com");
  const [host, setHost] = useState("example.com");
  const [path, setPath] = useState("/");
  const [portIp, setPortIp] = useState("127.0.0.1");
  const [portStart, setPortStart] = useState(5000);
  const [portEnd, setPortEnd] = useState(5010);

  return (
    <div className="workspace">
      <div className="workspace-main grid">
        <div className="lab-grid">
          <div className="card control-card">
            <div className="card-title">Ping</div>
            <Field label="Target" value={pingTarget} onChange={setPingTarget} />
            <button
              className="btn primary"
              onClick={() => call("Ping", () => invoke<string>("ping_at", { hedef: pingTarget }), {
                protocol: "PING", direction: "INFO", source: "Ping Tool", destination: pingTarget,
              })}
            >
              Run Ping
            </button>
          </div>

          <div className="card control-card">
            <div className="card-title">DNS Analyzer</div>
            <Field label="Domain" value={domain} onChange={setDomain} />
            <button
              className="btn primary"
              onClick={() => call("DNS", () => invoke<string>("dns_sorgula", { domain }), {
                protocol: "DNS", direction: "INFO", source: "DNS Analyzer", destination: `${domain} via 8.8.8.8:53`,
              })}
            >
              Query DNS
            </button>
          </div>

          <div className="card control-card">
            <div className="card-title">HTTP GET</div>
            <Field label="Host" value={host} onChange={setHost} />
            <Field label="Path" value={path} onChange={setPath} />
            <button
              className="btn primary"
              onClick={() => call("HTTP", () => invoke<string>("http_get_cmd", { host, yol: path }), {
                protocol: "HTTP", direction: "INFO", source: "HTTP GET Client", destination: `${host}:80${path}`,
              })}
            >
              GET
            </button>
          </div>

          <div className="card control-card">
            <div className="card-title">Local Port Checker</div>
            <Field label="IP" value={portIp} onChange={setPortIp} />
            <div className="form-grid">
              <Field label="Start" type="number" value={portStart} onChange={(v) => setPortStart(Number(v))} />
              <Field label="End" type="number" value={portEnd} onChange={(v) => setPortEnd(Number(v))} />
            </div>
            <button
              className="btn primary"
              onClick={() => call("Port Check", () => invoke<string>("port_tara_cmd", { hedefIp: portIp, baslangic: portStart, bitis: portEnd }), {
                protocol: "PORT", direction: "INFO", source: "Local Port Checker", destination: `${portIp}:${portStart}-${portEnd}`,
              })}
            >
              Check
            </button>
          </div>
        </div>

        <LogTable title="Tools Logs" logs={logs} paused={paused} setPaused={setPaused} clear={clear} setSelectedLog={setSelectedLog} />
      </div>

      <aside className="inspector-pane">
        <PacketInspector log={selectedLog} packetCount={packetCount} />
      </aside>
    </div>
  );
}

function MonitorPage({
  logs, paused, setPaused, clear, setSelectedLog, selectedLog,
  interfaces, selectedInterface, setSelectedInterface,
  filter, setFilter, captureRunning, loadInterfaces, startCapture, stopCapture, packetCount,
}: any) {
  const selected = interfaces.find((iface: MonitorInterfaceInfo) => iface.rawName === selectedInterface);

  return (
    <div className="workspace">
      <div className="workspace-main grid">
        <div className="card">
          <div className="table-head">
            <div>
              <div className="card-title">Monitor Mode Controls</div>
              <div className="muted">
                Npcap bazı sistemlerde adaptörleri raw device adıyla döndürür. Stabil dağıtım için fiziksel adaptörler Adapter 1 / Adapter 2 şeklinde listelenir; Loopback özel olarak ayrılır.
              </div>
            </div>
            <span className={`pill ${captureRunning ? "ok" : "off"}`}>{captureRunning ? "CAPTURING" : "STOPPED"}</span>
          </div>

          <div className="monitor-control-grid">
            <Field label="BPF Filter" value={filter} onChange={setFilter} />
            <div className="btn-row monitor-actions">
              <button className="btn" onClick={loadInterfaces}>Refresh Interfaces</button>
              <button className="btn success" disabled={captureRunning || !selectedInterface} onClick={startCapture}>Start Capture</button>
              <button className="btn danger" disabled={!captureRunning} onClick={stopCapture}>Stop Capture</button>
            </div>
          </div>

          <div className="muted">
            Örnek filtreler: <span className="mono">tcp</span>, <span className="mono">udp</span>, <span className="mono">icmp</span>, <span className="mono">tcp port 443</span>, <span className="mono">udp port 53</span>
          </div>
          <div className="muted">
            İpucu: Localhost TCP/UDP trafiği için <b>Loopback Adapter</b> seç. İnternet trafiği için Adapter 1 / Adapter 2 seçeneklerini deneyip log akan adaptörü kullan.
          </div>
        </div>

        <div className="card">
          <div className="card-title">Capture Interfaces</div>
          <div className="interface-list">
            {interfaces.length === 0 && (
              <div className="empty-interface">
                Henüz arayüz listelenmedi. <button className="btn" onClick={loadInterfaces}>Refresh Interfaces</button>
              </div>
            )}
            {interfaces.map((iface: MonitorInterfaceInfo) => (
              <button
                key={iface.rawName}
                className={`interface-card ${selectedInterface === iface.rawName ? "selected" : ""}`}
                onClick={() => setSelectedInterface(iface.rawName)}
              >
                <div className="interface-topline">
                  <span className={`adapter-badge ${iface.kind.toLowerCase()}`}>{iface.kind}</span>
                  <span className="pill ok">Npcap</span>
                </div>
                <div className="interface-name">{iface.displayName}</div>
                <div className="interface-desc">{iface.kind === "Loopback" ? "Localhost / 127.0.0.1 trafiği" : "Raw Npcap capture device"}</div>
                <div className="interface-raw mono">{iface.rawName}</div>
              </button>
            ))}
          </div>
        </div>

        {selected && (
          <div className="card selected-interface-panel">
            <div className="card-title">Selected Interface</div>
            <div className="status-row"><span>Name</span><span>{selected.displayName}</span></div>
            <div className="status-row"><span>Type</span><span>{selected.kind}</span></div>
            <div className="status-row"><span>Raw Npcap</span><span className="mono">{selected.rawName}</span></div>
          </div>
        )}

        <LogTable title="Monitor Logs" logs={logs} paused={paused} setPaused={setPaused} clear={clear} setSelectedLog={setSelectedLog} />
      </div>

      <aside className="inspector-pane">
        <PacketInspector log={selectedLog} packetCount={packetCount} />
      </aside>
    </div>
  );
}

function LogsExport({ logs, setLogs, setSelectedLog }: any) {
  const groups: LogGroup[] = ["lab", "tools", "monitor"];
  const [open, setOpen] = useState<Record<string, boolean>>({ lab: true, tools: false, monitor: false, all: false });
  const allLogs = [...logs.lab, ...logs.tools, ...logs.monitor];

  function exportLogs(group: LogGroup | "all", fmt: "txt" | "csv" | "json") {
    const data = group === "all" ? allLogs : logs[group];
    const filename = `netlab-${group}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${fmt}`;
    if (fmt === "txt") downloadText(filename, logsToTxt(data));
    if (fmt === "csv") downloadText(filename, logsToCsv(data), "text/csv");
    if (fmt === "json") downloadText(filename, JSON.stringify(data, null, 2), "application/json");
  }

  return (
    <div className="grid">
      {(["all", ...groups] as Array<LogGroup | "all">).map((g) => {
        const data = g === "all" ? allLogs : logs[g];
        return (
          <div className="card" key={g}>
            <div className="collapse-head" onClick={() => setOpen((o) => ({ ...o, [g]: !o[g] }))}>
              <div className="card-title">{g.toUpperCase()} Logs ({data.length})</div>
              <span>{open[g] ? "−" : "+"}</span>
            </div>
            {open[g] && (
              <>
                <div className="btn-row">
                  <button className="btn" onClick={() => exportLogs(g, "txt")}>TXT</button>
                  <button className="btn" onClick={() => exportLogs(g, "csv")}>CSV</button>
                  <button className="btn" onClick={() => exportLogs(g, "json")}>JSON</button>
                  {g !== "all" && <button className="btn danger" onClick={() => setLogs((l: any) => ({ ...l, [g]: [] }))}>Clear</button>}
                </div>
                <PacketTable logs={data} setSelectedLog={setSelectedLog} />
              </>
            )}
          </div>
        );
      })}
    </div>
  );
}

function SettingsPage({ settings, setSettings }: { settings: Settings; setSettings: (s: Settings) => void }) {
  const [draft, setDraft] = useState(settings);

  function change<K extends keyof Settings>(key: K, value: Settings[K]) {
    setDraft((d) => ({ ...d, [key]: value }));
  }

  return (
    <div className="grid">
      <div className="card">
        <div className="card-title">Default Settings</div>
        <div className="settings-grid">
          {Object.entries(draft).map(([key, value]) => (
            <Field
              key={key}
              label={key}
              type={typeof value === "number" ? "number" : "text"}
              value={value as any}
              onChange={(v) => change(key as keyof Settings, (typeof value === "number" ? Number(v) : v) as any)}
            />
          ))}
        </div>
        <div className="btn-row">
          <button className="btn primary" onClick={() => { setSettings(draft); saveSettings(draft); }}>Save Settings</button>
          <button className="btn" onClick={() => setDraft(DEFAULT_SETTINGS)}>Reset Draft</button>
          <button className="btn danger" onClick={() => { localStorage.removeItem(STORAGE_KEY); setDraft(DEFAULT_SETTINGS); setSettings(DEFAULT_SETTINGS); }}>Factory Reset</button>
        </div>
      </div>
    </div>
  );
}

function LogTable({ title, logs, paused, setPaused, clear, setSelectedLog }: any) {
  return (
    <div className="card">
      <div className="table-head">
        <div className="card-title">{title}</div>
        <div className="btn-row">
          <button className="btn" onClick={() => setPaused(!paused)}>{paused ? "Resume" : "Pause"}</button>
          <button className="btn danger" onClick={clear}>Clear</button>
        </div>
      </div>
      <PacketTable logs={logs} setSelectedLog={setSelectedLog} />
    </div>
  );
}

function PacketTable({ logs, setSelectedLog }: { logs: PacketLog[]; setSelectedLog: (l: PacketLog) => void }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th>Time</th><th>Protocol</th><th>Direction</th><th>Source</th><th>Destination</th><th>Details</th><th>Size</th><th>Status</th>
          </tr>
        </thead>
        <tbody>
          {logs.map((l) => (
            <tr key={l.id} onClick={() => setSelectedLog(l)}>
              <td className="mono">{l.time}</td>
              <td>{l.protocol}</td>
              <td>{l.direction}</td>
              <td className="mono">{l.source}</td>
              <td className="mono">{l.destination}</td>
              <td className="detail-cell" title={l.raw}>{logSummary(l)}</td>
              <td>{l.size} B</td>
              <td><span className={`pill ${l.status === "OK" ? "ok" : "error"}`}>{l.status}</span></td>
            </tr>
          ))}
          {logs.length === 0 && <tr><td colSpan={8} className="empty">Henüz log yok.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

function PacketInspector({ log, packetCount }: { log?: PacketLog; packetCount?: number }) {
  if (!log) {
    return (
      <div className="card inspector">
        <div className="card-title" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <span>Packet Inspector</span>
          {packetCount !== undefined && <span className="metric" style={{ fontSize: "12px" }}>{packetCount} pkts</span>}
        </div>
        <p className="muted">Bir log satırı seç.</p>
      </div>
    );
  }
  return (
    <div className="card inspector">
      <div className="card-title" style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        <span>Packet Inspector</span>
        {packetCount !== undefined && <span className="metric" style={{ fontSize: "12px" }}>{packetCount} pkts</span>}
      </div>
      <StatusRow label="Time" text={log.time} />
      <StatusRow label="Group" text={log.group.toUpperCase()} />
      <StatusRow label="Protocol" text={log.protocol} />
      <StatusRow label="Direction" text={log.direction} />
      <StatusRow label="Source" text={log.source} />
      <StatusRow label="Destination" text={log.destination} />
      <StatusRow label="Size" text={`${log.size} B`} />
      {/* Packets satırı yalnızca SEND/RECEIVE loglarında gösterilir, SYSTEM/INFO'larda çıkmaz */}
      {log.packets !== undefined && (
        <StatusRow label="Packets" text={`${log.packets} paket`} />
      )}
      <div className="muted">ASCII</div>
      <pre className="codebox">{log.ascii || "-"}</pre>
      <div className="muted">HEX</div>
      <pre className="codebox">{log.hex || "-"}</pre>
      <div className="muted">Raw</div>
      <pre className="codebox raw">{log.raw}</pre>
    </div>
  );
}

function Field({ label, value, onChange, type = "text" }: { label: string; value: string | number; onChange: (v: string) => void; type?: string }) {
  return (
    <label className="field">
      <span>{label}</span>
      <input className="input" type={type} value={value} onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

function StatusRow({ label, active, text }: { label: string; active?: boolean; text: string }) {
  return (
    <div className="status-row">
      <span>{label}</span>
      <span className={active === undefined ? "mono" : `pill ${active ? "ok" : "off"}`}>{text}</span>
    </div>
  );
}

function Stat({ title, value }: { title: string; value: number | string }) {
  return (
    <div className="card stat">
      <div className="stat-value">{value}</div>
      <div className="stat-title">{title}</div>
    </div>
  );
}