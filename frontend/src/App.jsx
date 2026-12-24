
import { useEffect, useMemo, useState } from "react";
import "./App.css";

const API = "http://127.0.0.1:8000";
const AUTH_TOKEN_KEY = "netscope_access_token";

const EMPTY = {
  is_running: false,
  total_packets: 0,
  total_bytes: 0,
  protocols: {},
  recent_packets: [],
};

const NAV = [
  ["Dashboard", "▦"],
  ["Live Traffic", "⌁"],
  ["Packet Analyzer", "◫"],
  ["Protocols", "◉"],
  ["IP Analyzer", "⌖"],
  ["Anomaly Detection", "⚠"],
  ["Reports", "▤"],
  ["Settings", "⚙"],
];

const formatBytes = (bytes = 0) => {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(2)} KB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(2)} MB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
};

async function authRequest(endpoint, body) {
  const response = await fetch(`${API}/api/auth/${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

  const data = await response.json();
  if (!response.ok) throw new Error(data.detail || "Authentication failed");
  return data;
}

function downloadFile(name, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function exportCSV(rows) {
  if (!rows.length) return;
  const columns = Object.keys(rows[0]);
  const csv = [
    columns.join(","),
    ...rows.map(row =>
      columns.map(key =>
        `"${String(row[key] ?? "").replaceAll('"', '""')}"`
      ).join(",")
    ),
  ].join("\n");

  downloadFile("netscope-report.csv", csv, "text/csv");
}

function App() {
  const [token, setToken] = useState(
    () => localStorage.getItem(AUTH_TOKEN_KEY) || ""
  );
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authMode, setAuthMode] = useState("login");
  const [authForm, setAuthForm] = useState({
    username: "",
    email: "",
    identifier: "",
    password: "",
  });
  const [authError, setAuthError] = useState("");
  const [authLoading, setAuthLoading] = useState(false);

  const [activePage, setActivePage] = useState("Dashboard");
  const [apiStatus, setApiStatus] = useState("Checking");
  const [liveStats, setLiveStats] = useState(EMPTY);
  const [analysis, setAnalysis] = useState(null);
  const [selectedFile, setSelectedFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [liveLoading, setLiveLoading] = useState(false);
  const [error, setError] = useState("");
  const [liveError, setLiveError] = useState("");
  const [refreshSeconds, setRefreshSeconds] = useState(2);
  const [rowLimit, setRowLimit] = useState(50);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [protocolSource, setProtocolSource] = useState("pcap");

  async function apiFetch(endpoint, options = {}) {
    const response = await fetch(`${API}${endpoint}`, {
      ...options,
      headers: {
        ...options.headers,
        Authorization: `Bearer ${token}`,
      },
    });

    if (response.status === 401) {
      localStorage.removeItem(AUTH_TOKEN_KEY);
      setToken("");
      setUser(null);
      throw new Error("Session expired. Please log in again.");
    }

    return response;
  }

  useEffect(() => {
    let cancelled = false;

    async function verifySession() {
      if (!token) {
        setAuthChecked(true);
        return;
      }

      try {
        const response = await fetch(`${API}/api/auth/me`, {
          headers: { Authorization: `Bearer ${token}` },
        });

        if (!response.ok) throw new Error("Invalid session");

        const data = await response.json();
        if (!cancelled) setUser(data.user);
      } catch {
        localStorage.removeItem(AUTH_TOKEN_KEY);
        if (!cancelled) {
          setToken("");
          setUser(null);
        }
      } finally {
        if (!cancelled) setAuthChecked(true);
      }
    }

    verifySession();
    return () => { cancelled = true; };
  }, []);

  async function handleAuthSubmit(event) {
    event.preventDefault();
    setAuthError("");
    setAuthLoading(true);

    try {
      if (authMode === "register") {
        await authRequest("register", {
          username: authForm.username,
          email: authForm.email,
          password: authForm.password,
        });
      }

      const result = await authRequest("login", {
        identifier:
          authMode === "register"
            ? authForm.username
            : authForm.identifier,
        password: authForm.password,
      });

      localStorage.setItem(AUTH_TOKEN_KEY, result.access_token);
      setToken(result.access_token);
      setUser(result.user);
      setActivePage("Dashboard");
      setAuthForm({
        username: "",
        email: "",
        identifier: "",
        password: "",
      });
    } catch (err) {
      setAuthError(err.message);
    } finally {
      setAuthLoading(false);
    }
  }

  async function handleLogout() {
    try {
      await fetch(`${API}/api/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
    } catch (err) {
      console.error("Logout error:", err);
    }

    localStorage.removeItem(AUTH_TOKEN_KEY);
    setToken("");
    setUser(null);
    setLiveStats(EMPTY);
    setAnalysis(null);
  }

  async function fetchHealth() {
    try {
      const response = await fetch(`${API}/api/health`);
      if (!response.ok) throw new Error();
      setApiStatus("Online");
    } catch {
      setApiStatus("Offline");
    }
  }

  async function fetchLiveStats() {
    if (!token) return;

    try {
      const response = await apiFetch("/api/live/stats");
      if (!response.ok) throw new Error("Unable to fetch live statistics");
      setLiveStats(await response.json());
      setLiveError("");
    } catch (err) {
      setLiveError(err.message);
    }
  }

  useEffect(() => {
    fetchHealth();
    const timer = setInterval(fetchHealth, 10000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!token || !user) return;
    fetchLiveStats();
  }, [token, user]);

  useEffect(() => {
    if (!token || !user || !autoRefresh) return;
    const timer = setInterval(fetchLiveStats, refreshSeconds * 1000);
    return () => clearInterval(timer);
  }, [token, user, autoRefresh, refreshSeconds]);

  async function handleAnalyze() {
    if (!selectedFile) {
      setError("Please select a PCAP or PCAPNG file.");
      return;
    }

    setLoading(true);
    setError("");
    setAnalysis(null);

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await apiFetch("/api/analyze/pcap", {
        method: "POST",
        body: formData,
      });

      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Analysis failed");

      setAnalysis(data.analysis);
      setActivePage("Packet Analyzer");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleStartLive() {
    setLiveLoading(true);
    setLiveError("");

    try {
      const response = await apiFetch("/api/live/start", {
        method: "POST",
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to start capture");
      await fetchLiveStats();
    } catch (err) {
      setLiveError(err.message);
    } finally {
      setLiveLoading(false);
    }
  }

  async function handleStopLive() {
    setLiveLoading(true);
    setLiveError("");

    try {
      const response = await apiFetch("/api/live/stop", {
        method: "POST",
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to stop capture");
      await fetchLiveStats();
    } catch (err) {
      setLiveError(err.message);
    } finally {
      setLiveLoading(false);
    }
  }

  const pcapProtocols = analysis?.protocols || {};
  const liveProtocols = liveStats.protocols || {};

  const displayedProtocols =
    protocolSource === "live" ? liveProtocols : pcapProtocols;

  const packets = analysis?.packets || [];
  const livePackets = liveStats.recent_packets || [];

  const selectedPackets =
    protocolSource === "live" ? livePackets : packets;

  const ipStats = useMemo(() => {
    const source = {};
    const destination = {};

    [...packets, ...livePackets].forEach(packet => {
      if (packet.source_ip) {
        source[packet.source_ip] = (source[packet.source_ip] || 0) + 1;
      }
      if (packet.destination_ip) {
        destination[packet.destination_ip] =
          (destination[packet.destination_ip] || 0) + 1;
      }
    });

    return { source, destination };
  }, [packets, livePackets]);

  const anomalies = useMemo(() => {
    const findings = [];
    const destinations = {};
    const ports = {};

    selectedPackets.forEach(packet => {
      if (packet.destination_ip) {
        destinations[packet.destination_ip] =
          (destinations[packet.destination_ip] || 0) + 1;
      }

      const port = packet.destination_port;
      if (port !== null && port !== undefined) {
        ports[port] = (ports[port] || 0) + 1;
      }
    });

    Object.entries(destinations).forEach(([ip, count]) => {
      if (count >= 20) {
        findings.push({
          type: "Repeated destination",
          target: ip,
          count,
          severity: "Review",
        });
      }
    });

    Object.entries(ports).forEach(([port, count]) => {
      if (count >= 15 && ![53, 80, 443].includes(Number(port))) {
        findings.push({
          type: "High repeated destination port",
          target: port,
          count,
          severity: "Review",
        });
      }
    });

    return findings;
  }, [selectedPackets]);

  const totalPackets = analysis?.total_packets || 0;
  const totalBytes = analysis?.total_bytes || 0;
  const protocolEntries = Object.entries(displayedProtocols);

  function StatCard({ label, value, icon, note }) {
    return (
      <div className="stat-card">
        <div className="stat-top">
          <span>{label}</span>
          <span className="stat-icon">{icon}</span>
        </div>
        <div className="stat-value">{value}</div>
        <div className="stat-note">{note}</div>
      </div>
    );
  }

  function Panel({ title, tag, children }) {
    return (
      <section className="panel">
        <div className="panel-heading">
          <h3>{title}</h3>
          {tag && <span className="panel-tag">{tag}</span>}
        </div>
        {children}
      </section>
    );
  }

  function ProtocolBars({ data }) {
    const entries = Object.entries(data || {}).sort((a, b) => b[1] - a[1]);
    const max = Math.max(1, ...entries.map(([, count]) => count));

    if (!entries.length) {
      return <div className="empty-activity">No protocol data available.</div>;
    }

    return (
      <div className="protocol-list">
        {entries.map(([name, count]) => (
          <div className="protocol-row" key={name}>
            <div className="protocol-label">
              <span>{name}</span>
              <strong>{count}</strong>
            </div>
            <div className="protocol-track">
              <div className="protocol-fill" style={{ width: `${(count / max) * 100}%` }} />
            </div>
          </div>
        ))}
      </div>
    );
  }

  function PacketTable({ rows }) {
    if (!rows.length) {
      return <div className="empty-activity">No packet records available.</div>;
    }

    return (
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Source IP</th>
              <th>Destination IP</th>
              <th>Protocol</th>
              <th>Size</th>
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, rowLimit).map((packet, index) => (
              <tr key={`${packet.packet_number || index}-${index}`}>
                <td>{packet.packet_number || index + 1}</td>
                <td>{packet.source_ip || "Unknown"}</td>
                <td>{packet.destination_ip || "Unknown"}</td>
                <td><span className="protocol-badge">{packet.protocol || "OTHER"}</span></td>
                <td>{formatBytes(packet.packet_size || 0)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  function renderDashboard() {
    return (
      <>
        <div className="welcome">
          <div>
            <h2>Network Security Overview</h2>
            <p>Monitor, analyze and understand your network traffic.</p>
          </div>
          <span className={`connection-pill ${apiStatus === "Online" ? "online" : "offline"}`}>
            <i /> API {apiStatus}
          </span>
        </div>

        <div className="stats-grid">
          <StatCard label="PCAP Packets" value={totalPackets.toLocaleString()} icon="◫" note="Analyzed capture" />
          <StatCard label="PCAP Data" value={formatBytes(totalBytes)} icon="⇅" note="Capture file size" />
          <StatCard label="Live Packets" value={liveStats.total_packets.toLocaleString()} icon="⌁" note="Current monitoring session" />
          <StatCard label="Live Data" value={formatBytes(liveStats.total_bytes)} icon="◈" note="Captured traffic" />
        </div>

        <div className="dashboard-grid">
          <Panel title="Protocol Distribution" tag="PCAP">
            <ProtocolBars data={pcapProtocols} />
          </Panel>
          <Panel title="Live Monitoring" tag={liveStats.is_running ? "ACTIVE" : "IDLE"}>
            <div className="live-summary">
              <div className="live-status">
                <span className={`status-dot ${liveStats.is_running ? "active" : ""}`} />
                {liveStats.is_running ? "Capture running" : "Capture stopped"}
              </div>
              <div className="live-controls">
                <button className="start-button" onClick={handleStartLive} disabled={liveLoading || liveStats.is_running}>Start</button>
                <button className="stop-button" onClick={handleStopLive} disabled={liveLoading || !liveStats.is_running}>Stop</button>
              </div>
              {liveError && <p className="error-message">{liveError}</p>}
            </div>
          </Panel>
        </div>

        <Panel title="Recent Live Packets" tag="LATEST">
          <PacketTable rows={livePackets} />
        </Panel>
      </>
    );
  }

  function renderLiveTraffic() {
    return (
      <>
        <div className="welcome">
          <div>
            <h2>Live Traffic Monitoring</h2>
            <p>Real-time packet capture from your configured network interface.</p>
          </div>
          <span className={`connection-pill ${liveStats.is_running ? "online" : "offline"}`}>
            <i /> {liveStats.is_running ? "Monitoring" : "Stopped"}
          </span>
        </div>

        <div className="live-controls page-controls">
          <button className="start-button" onClick={handleStartLive} disabled={liveLoading || liveStats.is_running}>Start Monitoring</button>
          <button className="stop-button" onClick={handleStopLive} disabled={liveLoading || !liveStats.is_running}>Stop Monitoring</button>
          <button className="secondary-button" onClick={fetchLiveStats}>Refresh</button>
        </div>

        {liveError && <p className="error-message">{liveError}</p>}

        <div className="stats-grid">
          <StatCard label="Packets Captured" value={liveStats.total_packets.toLocaleString()} icon="⌁" note="Live session" />
          <StatCard label="Data Captured" value={formatBytes(liveStats.total_bytes)} icon="⇅" note="Total bytes" />
          <StatCard label="Protocols" value={Object.keys(liveProtocols).length} icon="◉" note="Observed types" />
          <StatCard label="Recent Records" value={livePackets.length} icon="▤" note="Stored packet metadata" />
        </div>

        <div className="dashboard-grid">
          <Panel title="Live Protocol Distribution"><ProtocolBars data={liveProtocols} /></Panel>
          <Panel title="Capture Information">
            <div className="info-list">
              <div><span>Capture status</span><strong>{liveStats.is_running ? "Running" : "Stopped"}</strong></div>
              <div><span>Stored packet limit</span><strong>200</strong></div>
              <div><span>Refresh interval</span><strong>{refreshSeconds}s</strong></div>
            </div>
          </Panel>
        </div>

        <Panel title="Recent Packets" tag="LIVE"><PacketTable rows={livePackets} /></Panel>
      </>
    );
  }

  function renderPacketAnalyzer() {
    return (
      <>
        <div className="welcome">
          <div>
            <h2>PCAP Packet Analyzer</h2>
            <p>Upload a PCAP or PCAPNG capture for inspection.</p>
          </div>
        </div>

        <Panel title="Capture File Upload" tag="MAX 25 MB">
          <div className="upload-controls">
            <input type="file" accept=".pcap,.pcapng" onChange={event => {
              setSelectedFile(event.target.files?.[0] || null);
              setError("");
            }} />
            <button className="analyze-button" onClick={handleAnalyze} disabled={loading}>
              {loading ? "Analyzing..." : "Analyze Capture"}
            </button>
          </div>
          {selectedFile && <p className="file-label">Selected: {selectedFile.name}</p>}
          {error && <p className="error-message">{error}</p>}
        </Panel>

        {analysis && (
          <>
            <div className="stats-grid">
              <StatCard label="Total Packets" value={totalPackets.toLocaleString()} icon="◫" note="Capture records" />
              <StatCard label="Total Data" value={formatBytes(totalBytes)} icon="⇅" note="Capture size" />
              <StatCard label="Protocol Types" value={Object.keys(pcapProtocols).length} icon="◉" note="Detected protocols" />
              <StatCard label="Source IPs" value={Object.keys(ipStats.source).length} icon="⌖" note="Observed addresses" />
            </div>

            <div className="dashboard-grid">
              <Panel title="Protocol Distribution"><ProtocolBars data={pcapProtocols} /></Panel>
              <Panel title="Capture Summary">
                <div className="info-list">
                  <div><span>Total packets</span><strong>{totalPackets}</strong></div>
                  <div><span>Total bytes</span><strong>{formatBytes(totalBytes)}</strong></div>
                  <div><span>Displayed packet records</span><strong>{packets.length}</strong></div>
                </div>
              </Panel>
            </div>

            <Panel title="Packet Details"><PacketTable rows={packets} /></Panel>
          </>
        )}
      </>
    );
  }

  function renderProtocols() {
    return (
      <>
        <div className="welcome">
          <div>
            <h2>Protocol Intelligence</h2>
            <p>Inspect protocol distribution from PCAP or live capture data.</p>
          </div>
        </div>

        <div className="source-controls">
          <button className={protocolSource === "pcap" ? "source-active" : ""} onClick={() => setProtocolSource("pcap")}>PCAP Analysis</button>
          <button className={protocolSource === "live" ? "source-active" : ""} onClick={() => setProtocolSource("live")}>Live Traffic</button>
        </div>

        <Panel title="Protocol Breakdown" tag={protocolSource.toUpperCase()}>
          <ProtocolBars data={displayedProtocols} />
        </Panel>

        <div className="stats-grid">
          <StatCard label="Protocol Types" value={protocolEntries.length} icon="◉" note="Observed protocols" />
          <StatCard label="Packets" value={Object.values(displayedProtocols).reduce((a, b) => a + b, 0)} icon="◫" note="Selected source" />
          <StatCard label="Source" value={protocolSource.toUpperCase()} icon="⌁" note="Data origin" />
          <StatCard label="Monitoring" value={liveStats.is_running ? "Active" : "Idle"} icon="●" note="Live capture status" />
        </div>
      </>
    );
  }

  function renderIPAnalyzer() {
    const sources = Object.entries(ipStats.source).sort((a, b) => b[1] - a[1]);
    const destinations = Object.entries(ipStats.destination).sort((a, b) => b[1] - a[1]);

    return (
      <>
        <div className="welcome">
          <div>
            <h2>IP Address Analyzer</h2>
            <p>Source and destination address frequency across available records.</p>
          </div>
        </div>

        <div className="dashboard-grid">
          <Panel title="Top Source IPs">
            <div className="ip-list">
              {sources.length ? sources.slice(0, 15).map(([ip, count]) => (
                <div className="ip-row" key={ip}><span>{ip}</span><strong>{count}</strong></div>
              )) : <div className="empty-activity">No source IP data.</div>}
            </div>
          </Panel>
          <Panel title="Top Destination IPs">
            <div className="ip-list">
              {destinations.length ? destinations.slice(0, 15).map(([ip, count]) => (
                <div className="ip-row" key={ip}><span>{ip}</span><strong>{count}</strong></div>
              )) : <div className="empty-activity">No destination IP data.</div>}
            </div>
          </Panel>
        </div>
      </>
    );
  }

  function renderAnomalies() {
    return (
      <>
        <div className="welcome">
          <div>
            <h2>Anomaly Detection</h2>
            <p>Simple metadata-based indicators for further investigation.</p>
          </div>
          <span className="connection-pill">HEURISTIC</span>
        </div>

        <div className="stats-grid">
          <StatCard label="Indicators" value={anomalies.length} icon="⚠" note="Rule matches" />
          <StatCard label="Records Reviewed" value={selectedPackets.length} icon="◫" note="Selected packet set" />
        </div>

        <Panel title="Potential Traffic Anomalies">
          {anomalies.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Indicator</th><th>Target</th><th>Occurrences</th><th>Status</th></tr></thead>
                <tbody>
                  {anomalies.map((item, index) => (
                    <tr key={index}>
                      <td>{item.type}</td><td>{item.target}</td><td>{item.count}</td>
                      <td><span className="protocol-badge">{item.severity}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="empty-activity">No rule matches in the currently selected packet records.</div>}
          <p className="muted-note">These rules are basic traffic indicators, not proof of an attack or malware.</p>
        </Panel>
      </>
    );
  }

  function renderReports() {
    const reportRows = packets.length ? packets : livePackets;

    return (
      <>
        <div className="welcome">
          <div>
            <h2>Security Reports</h2>
            <p>Export available packet metadata and analysis summaries.</p>
          </div>
        </div>

        <div className="stats-grid">
          <StatCard label="PCAP Records" value={packets.length} icon="◫" note="Current analysis" />
          <StatCard label="Live Records" value={livePackets.length} icon="⌁" note="Recent captured records" />
          <StatCard label="Anomaly Indicators" value={anomalies.length} icon="⚠" note="Current rule matches" />
          <StatCard label="Export Rows" value={reportRows.length} icon="▤" note="Selected report source" />
        </div>

        <Panel title="Export Reports">
          <div className="report-actions">
            <button className="analyze-button" disabled={!reportRows.length} onClick={() => exportCSV(reportRows)}>Export CSV</button>
            <button className="secondary-button" disabled={!reportRows.length} onClick={() => downloadFile("netscope-report.json", JSON.stringify({
              generated_at: new Date().toISOString(),
              pcap_summary: analysis ? {
                total_packets: analysis.total_packets,
                total_bytes: analysis.total_bytes,
                protocols: analysis.protocols,
              } : null,
              live_summary: liveStats,
              anomalies,
              packets: reportRows,
            }, null, 2), "application/json")}>Export JSON</button>
          </div>
          <p className="muted-note">Reports are generated locally from currently available packet metadata.</p>
        </Panel>
      </>
    );
  }

  function renderSettings() {
    return (
      <>
        <div className="welcome">
          <div>
            <h2>Application Settings</h2>
            <p>Configure dashboard refresh and account preferences.</p>
          </div>
        </div>

        <Panel title="Monitoring Preferences">
          <div className="settings-list">
            <label>
              <span>Auto refresh live statistics</span>
              <input type="checkbox" checked={autoRefresh} onChange={e => setAutoRefresh(e.target.checked)} />
            </label>
            <label>
              <span>Refresh interval</span>
              <select value={refreshSeconds} onChange={e => setRefreshSeconds(Number(e.target.value))}>
                <option value={1}>1 second</option>
                <option value={2}>2 seconds</option>
                <option value={5}>5 seconds</option>
                <option value={10}>10 seconds</option>
              </select>
            </label>
            <label>
              <span>Packet table rows</span>
              <select value={rowLimit} onChange={e => setRowLimit(Number(e.target.value))}>
                <option value={10}>10 rows</option>
                <option value={25}>25 rows</option>
                <option value={50}>50 rows</option>
                <option value={100}>100 rows</option>
              </select>
            </label>
          </div>
        </Panel>

        <Panel title="Account Security">
          <div className="info-list">
            <div><span>Signed in as</span><strong>{user?.username || "User"}</strong></div>
            <div><span>Email</span><strong>{user?.email || "—"}</strong></div>
            <div><span>Authentication</span><strong>Bearer session</strong></div>
          </div>
          <button className="stop-button" style={{ marginTop: 20 }} onClick={handleLogout}>Sign Out</button>
        </Panel>
      </>
    );
  }

  const pages = {
    Dashboard: renderDashboard,
    "Live Traffic": renderLiveTraffic,
    "Packet Analyzer": renderPacketAnalyzer,
    Protocols: renderProtocols,
    "IP Analyzer": renderIPAnalyzer,
    "Anomaly Detection": renderAnomalies,
    Reports: renderReports,
    Settings: renderSettings,
  };

  if (!authChecked) {
    return (
      <div className="auth-screen">
        <div className="auth-card">
          <div className="brand-mark">N</div>
          <h1>NETSCOPE</h1>
          <p>Verifying your secure session...</p>
        </div>
      </div>
    );
  }

  if (!token || !user) {
    return (
      <div className="auth-screen">
        <div className="auth-decoration auth-decoration-one" />
        <div className="auth-decoration auth-decoration-two" />

        <div className="auth-card">
          <div className="auth-brand">
            <div className="brand-mark">N</div>
            <div>
              <h1>NETSCOPE</h1>
              <span>NETWORK INTELLIGENCE PLATFORM</span>
            </div>
          </div>

          <div className="auth-heading">
            <span className="auth-eyebrow">SECURE ACCESS PORTAL</span>
            <h2>{authMode === "login" ? "Welcome back." : "Create your account."}</h2>
            <p>
              {authMode === "login"
                ? "Sign in to access your network security workspace."
                : "Register to start using the NETSCOPE platform."}
            </p>
          </div>

          <form className="auth-form" onSubmit={handleAuthSubmit}>
            {authMode === "register" && (
              <>
                <label>Username</label>
                <input
                  required
                  minLength={3}
                  maxLength={30}
                  placeholder="Choose a username"
                  value={authForm.username}
                  onChange={e => setAuthForm({ ...authForm, username: e.target.value })}
                />

                <label>Email address</label>
                <input
                  required
                  type="email"
                  placeholder="you@example.com"
                  value={authForm.email}
                  onChange={e => setAuthForm({ ...authForm, email: e.target.value })}
                />
              </>
            )}

            {authMode === "login" && (
              <>
                <label>Username or email</label>
                <input
                  required
                  autoComplete="username"
                  placeholder="Enter username or email"
                  value={authForm.identifier}
                  onChange={e => setAuthForm({ ...authForm, identifier: e.target.value })}
                />
              </>
            )}

            <label>Password</label>
            <input
              required
              minLength={authMode === "register" ? 8 : 1}
              type="password"
              autoComplete={authMode === "login" ? "current-password" : "new-password"}
              placeholder={authMode === "register" ? "At least 8 characters" : "Enter your password"}
              value={authForm.password}
              onChange={e => setAuthForm({ ...authForm, password: e.target.value })}
            />

            {authError && <div className="auth-error">{authError}</div>}

            <button className="auth-submit" type="submit" disabled={authLoading}>
              {authLoading
                ? "Please wait..."
                : authMode === "login"
                  ? "Sign In to NETSCOPE"
                  : "Create Account"}
            </button>
          </form>

          <div className="auth-switch">
            {authMode === "login" ? (
              <>
                Don't have an account?
                <button onClick={() => {
                  setAuthMode("register");
                  setAuthError("");
                }}>Create account</button>
              </>
            ) : (
              <>
                Already registered?
                <button onClick={() => {
                  setAuthMode("login");
                  setAuthError("");
                }}>Sign in</button>
              </>
            )}
          </div>

          <div className="auth-footer">
            <span className="status-dot active" />
            SECURE AUTHENTICATION · NETSCOPE
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">N</div>
          <div>
            <h1>NETSCOPE</h1>
            <span>NETWORK INTELLIGENCE</span>
          </div>
        </div>

        <div className="nav-caption">WORKSPACE</div>
        <nav>
          {NAV.map(([name, icon]) => (
            <button
              key={name}
              className={`nav-item ${activePage === name ? "active" : ""}`}
              onClick={() => setActivePage(name)}
            >
              <span className="nav-icon">{icon}</span>
              <span>{name}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <span className={`status-dot ${apiStatus === "Online" ? "active" : ""}`} />
          <span>Backend {apiStatus}</span>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div>
            <span className="breadcrumb">NETSCOPE / WORKSPACE /</span>
            <strong>{activePage}</strong>
          </div>
          <div className="topbar-right">
            <span className={`connection-pill ${apiStatus === "Online" ? "online" : "offline"}`}>
              <i /> {apiStatus}
            </span>
            <span className="user-avatar">{(user.username || "NS").slice(0, 2).toUpperCase()}</span>
            <button className="secondary-button" onClick={handleLogout}>Logout</button>
          </div>
        </header>

        <div className="content">
          {pages[activePage]()}
          <footer className="app-footer">
            NETSCOPE · Network Traffic Analyzer · For authorized network monitoring
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;
