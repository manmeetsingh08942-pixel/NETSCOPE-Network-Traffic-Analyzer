
import { useEffect, useState } from "react";
import "./App.css";

const API = "http://127.0.0.1:8000";

const emptyLiveStats = {
  is_running: false,
  total_packets: 0,
  total_bytes: 0,
  protocols: {},
  recent_packets: [],
};

function App() {
  const [apiStatus, setApiStatus] = useState("Checking...");
  const [activePage, setActivePage] = useState("Dashboard");

  const [selectedFile, setSelectedFile] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [liveStats, setLiveStats] = useState(emptyLiveStats);
  const [liveLoading, setLiveLoading] = useState(false);
  const [liveError, setLiveError] = useState("");

  useEffect(() => {
    fetch(`${API}/api/health`)
      .then((res) => {
        if (!res.ok) throw new Error("API unavailable");
        return res.json();
      })
      .then(() => setApiStatus("Connected"))
      .catch(() => setApiStatus("Disconnected"));
  }, []);

  const fetchLiveStats = async () => {
    const response = await fetch(`${API}/api/live/stats`);

    if (!response.ok) {
      throw new Error("Unable to fetch live traffic statistics.");
    }

    const data = await response.json();
    setLiveStats(data);
  };

  useEffect(() => {
    if (activePage !== "Live Traffic" || !liveStats.is_running) {
      return;
    }

    const interval = setInterval(() => {
      fetchLiveStats().catch((err) => setLiveError(err.message));
    }, 2000);

    return () => clearInterval(interval);
  }, [activePage, liveStats.is_running]);

  const handleAnalyze = async () => {
    if (!selectedFile) {
      setError("Please select a PCAP or PCAPNG file first.");
      return;
    }

    setLoading(true);
    setError("");
    setAnalysis(null);

    const formData = new FormData();
    formData.append("file", selectedFile);

    try {
      const response = await fetch(`${API}/api/analyze/pcap`, {
        method: "POST",
        body: formData,
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "PCAP analysis failed.");
      }

      setAnalysis(data.analysis);
    } catch (err) {
      setError(err.message || "Unable to connect to the API.");
    } finally {
      setLoading(false);
    }
  };

  const handleStartLive = async () => {
    setLiveLoading(true);
    setLiveError("");

    try {
      const response = await fetch(`${API}/api/live/start`, {
        method: "POST",
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Unable to start live monitoring.");
      }

      await fetchLiveStats();
    } catch (err) {
      setLiveError(err.message);
    } finally {
      setLiveLoading(false);
    }
  };

  const handleStopLive = async () => {
    setLiveLoading(true);
    setLiveError("");

    try {
      const response = await fetch(`${API}/api/live/stop`, {
        method: "POST",
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Unable to stop live monitoring.");
      }

      await fetchLiveStats();
    } catch (err) {
      setLiveError(err.message);
    } finally {
      setLiveLoading(false);
    }
  };

  const totalPackets = analysis?.total_packets ?? 0;
  const totalBytes = analysis?.total_bytes ?? 0;
  const protocols = analysis?.protocols ?? {};
  const sourceIPs = analysis?.top_source_ips ?? [];
  const destinationIPs = analysis?.top_destination_ips ?? [];
  const packets = analysis?.packets ?? [];

  const navItems = [
    ["Dashboard", "▦"],
    ["Live Traffic", "⌁"],
    ["Packet Analyzer", "◈"],
    ["Protocols", "◎"],
    ["IP Analyzer", "⌖"],
    ["Anomaly Detection", "⚠"],
    ["Reports", "▤"],
    ["Settings", "⚙"],
  ];

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">N</div>
          <div>
            <h2>NETSCOPE</h2>
            <span>NETWORK INTELLIGENCE</span>
          </div>
        </div>

        <div className="nav-label">MAIN MENU</div>

        <nav>
          {navItems.map(([name, icon]) => (
            <button
              key={name}
              className={activePage === name ? "nav-item active" : "nav-item"}
              onClick={() => setActivePage(name)}
            >
              <span>{icon}</span>
              {name}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-indicator">
            <span className="status-dot"></span>
            SYSTEM OPERATIONAL
          </div>
          <p>NETSCOPE v1.0.0</p>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <span className="breadcrumb">NETWORK SECURITY /</span>
            <h2>{activePage}</h2>
          </div>

          <div className="topbar-right">
            <span className="connection">
              <span
                className={`status-dot ${
                  apiStatus === "Connected" ? "" : "offline"
                }`}
              ></span>
              API {apiStatus.toUpperCase()}
            </span>
            <div className="avatar">NA</div>
          </div>
        </header>

        <section className="content">
          {activePage === "Live Traffic" ? (
            <>
              <div className="welcome">
                <div>
                  <h1>Live Traffic Monitor</h1>
                  <p>
                    Monitor packet metadata from your own computer or
                    authorized lab network.
                  </p>
                </div>

                <div className="live-badge">
                  <span className="status-dot"></span>
                  REAL-TIME MONITORING
                </div>
              </div>

              <div className="panel live-control-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Capture Controls</h3>
                    <p>Start or stop local network monitoring.</p>
                  </div>

                  <span
                    className={`panel-tag ${
                      liveStats.is_running ? "live-tag" : ""
                    }`}
                  >
                    {liveStats.is_running ? "MONITORING" : "STOPPED"}
                  </span>
                </div>

                <div className="live-controls">
                  <button
                    className="start-button"
                    onClick={handleStartLive}
                    disabled={
                      liveLoading ||
                      liveStats.is_running ||
                      apiStatus !== "Connected"
                    }
                  >
                    {liveLoading && !liveStats.is_running
                      ? "Please wait..."
                      : "▶ Start Monitoring"}
                  </button>

                  <button
                    className="stop-button"
                    onClick={handleStopLive}
                    disabled={liveLoading || !liveStats.is_running}
                  >
                    ■ Stop Monitoring
                  </button>
                </div>

                {liveError && (
                  <p className="error-message">{liveError}</p>
                )}

                <p className="stat-note">
                  Capture only traffic you are authorized to monitor.
                  Packet payloads are not stored by this feature.
                </p>
              </div>

              <div className="stats-grid">
                <div className="stat-card">
                  <span className="stat-icon blue">◈</span>
                  <p>Total Packets</p>
                  <h2>
                    {liveStats.total_packets.toLocaleString()}
                  </h2>
                  <span className="stat-note">Captured packets</span>
                </div>

                <div className="stat-card">
                  <span className="stat-icon purple">⇅</span>
                  <p>Total Data</p>
                  <h2>
                    {(liveStats.total_bytes / 1024).toFixed(2)} KB
                  </h2>
                  <span className="stat-note">Captured data</span>
                </div>

                <div className="stat-card">
                  <span className="stat-icon green">⌘</span>
                  <p>TCP Packets</p>
                  <h2>{liveStats.protocols.TCP ?? 0}</h2>
                  <span className="stat-note">TCP traffic</span>
                </div>

                <div className="stat-card">
                  <span className="stat-icon orange">◎</span>
                  <p>UDP Packets</p>
                  <h2>{liveStats.protocols.UDP ?? 0}</h2>
                  <span className="stat-note">UDP traffic</span>
                </div>
              </div>

              <div className="panel protocol-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Live Protocol Distribution</h3>
                    <p>Protocol counts from captured packets</p>
                  </div>
                </div>

                {Object.keys(liveStats.protocols).length > 0 ? (
                  Object.entries(liveStats.protocols).map(
                    ([protocol, count]) => (
                      <div className="protocol-row" key={protocol}>
                        <div>
                          <span>{protocol}</span>
                          <strong>{count}</strong>
                        </div>

                        <div className="protocol-track">
                          <div
                            className="protocol-fill"
                            style={{
                              width: `${
                                liveStats.total_packets
                                  ? Math.min(
                                      (count / liveStats.total_packets) * 100,
                                      100
                                    )
                                  : 0
                              }%`,
                            }}
                          ></div>
                        </div>
                      </div>
                    )
                  )
                ) : (
                  <div className="empty-activity">
                    No live protocol data yet. Start monitoring to collect
                    packets.
                  </div>
                )}

                <p className="stat-note">
                  DNS is classified separately and may overlap with UDP.
                </p>
              </div>

              <div className="panel activity-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Live Packet Activity</h3>
                    <p>Most recent captured packet metadata</p>
                  </div>

                  <span className="panel-tag">
                    {liveStats.recent_packets.length} RECORDS
                  </span>
                </div>

                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Source IP</th>
                        <th>Destination IP</th>
                        <th>Protocol</th>
                        <th>Size (bytes)</th>
                      </tr>
                    </thead>

                    <tbody>
                      {liveStats.recent_packets.length > 0 ? (
                        liveStats.recent_packets.map((packet, index) => (
                          <tr key={`${index}-${packet.source_ip}-${packet.packet_size}`}>
                            <td>{packet.source_ip}</td>
                            <td>{packet.destination_ip}</td>
                            <td>{packet.protocol}</td>
                            <td>{packet.packet_size}</td>
                          </tr>
                        ))
                      ) : (
                        <tr>
                          <td colSpan="4">
                            No packets captured yet.
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          ) : (
            <>
              <div className="welcome">
                <div>
                  <h1>Network Overview</h1>
                  <p>
                    Monitor and analyze your network infrastructure.
                  </p>
                </div>

                <div className="live-badge">
                  <span className="status-dot"></span>
                  PCAP ANALYSIS
                </div>
              </div>

              <div className="panel upload-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Packet Capture Analyzer</h3>
                    <p>
                      Upload a PCAP file from your own lab or sample data.
                    </p>
                  </div>
                  <span className="panel-tag">OFFLINE ANALYSIS</span>
                </div>

                <div className="upload-controls">
                  <input
                    type="file"
                    accept=".pcap,.pcapng"
                    onChange={(event) => {
                      setSelectedFile(event.target.files?.[0] ?? null);
                      setError("");
                      setAnalysis(null);
                    }}
                  />

                  <button
                    className="analyze-button"
                    onClick={handleAnalyze}
                    disabled={loading || apiStatus !== "Connected"}
                  >
                    {loading ? "Analyzing..." : "Analyze PCAP"}
                  </button>
                </div>

                {selectedFile && (
                  <p className="selected-file">
                    Selected file: <strong>{selectedFile.name}</strong>
                  </p>
                )}

                {error && <p className="error-message">{error}</p>}

                {analysis && (
                  <p className="success-message">
                    Analysis completed successfully.
                  </p>
                )}
              </div>

              <div className="stats-grid">
                <div className="stat-card">
                  <span className="stat-icon blue">◈</span>
                  <p>Total Packets</p>
                  <h2>{totalPackets.toLocaleString()}</h2>
                  <span className="stat-note">Packets analyzed</span>
                </div>

                <div className="stat-card">
                  <span className="stat-icon purple">⇅</span>
                  <p>Total Data</p>
                  <h2>{(totalBytes / 1024).toFixed(2)} KB</h2>
                  <span className="stat-note">Capture file size</span>
                </div>

                <div className="stat-card">
                  <span className="stat-icon green">⌘</span>
                  <p>Source IPs</p>
                  <h2>{sourceIPs.length}</h2>
                  <span className="stat-note">Unique source addresses</span>
                </div>

                <div className="stat-card">
                  <span className="stat-icon orange">◎</span>
                  <p>Destination IPs</p>
                  <h2>{destinationIPs.length}</h2>
                  <span className="stat-note">Unique destination addresses</span>
                </div>
              </div>

              <div className="dashboard-grid">
                <div className="panel traffic-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Packet Analysis</h3>
                      <p>Capture summary</p>
                    </div>
                    <span className="panel-tag">
                      {analysis ? "ANALYZED" : "WAITING"}
                    </span>
                  </div>

                  <div className="empty-chart">
                    <div className="chart-icon">⌁</div>
                    <h3>
                      {analysis
                        ? `${totalPackets} packets processed`
                        : "Waiting for capture file"}
                    </h3>
                    <p>
                      {analysis
                        ? "The packet details are available in the table below."
                        : "Select a PCAP file above to begin offline analysis."}
                    </p>
                  </div>
                </div>

                <div className="panel protocol-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Protocol Distribution</h3>
                      <p>Detected protocol counts</p>
                    </div>
                  </div>

                  {Object.keys(protocols).length > 0 ? (
                    Object.entries(protocols).map(([protocol, count]) => (
                      <div className="protocol-row" key={protocol}>
                        <div>
                          <span>{protocol}</span>
                          <strong>{count}</strong>
                        </div>
                        <div className="protocol-track">
                          <div
                            className="protocol-fill"
                            style={{
                              width: `${
                                totalPackets
                                  ? Math.min(
                                      (count / totalPackets) * 100,
                                      100
                                    )
                                  : 0
                              }%`,
                            }}
                          ></div>
                        </div>
                      </div>
                    ))
                  ) : (
                    <div className="empty-activity">
                      No protocol data yet.
                    </div>
                  )}

                  {analysis && (
                    <p className="stat-note">
                      DNS is counted separately and may overlap with UDP.
                    </p>
                  )}
                </div>
              </div>

              {analysis && (
                <>
                  <div className="dashboard-grid ip-grid">
                    <div className="panel">
                      <div className="panel-heading">
                        <div>
                          <h3>Top Source IPs</h3>
                          <p>Addresses sending packets</p>
                        </div>
                      </div>

                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>IP Address</th>
                              <th>Packets</th>
                            </tr>
                          </thead>
                          <tbody>
                            {sourceIPs.map(([ip, count]) => (
                              <tr key={ip}>
                                <td>{ip}</td>
                                <td>{count}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    <div className="panel">
                      <div className="panel-heading">
                        <div>
                          <h3>Top Destination IPs</h3>
                          <p>Addresses receiving packets</p>
                        </div>
                      </div>

                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>IP Address</th>
                              <th>Packets</th>
                            </tr>
                          </thead>
                          <tbody>
                            {destinationIPs.map(([ip, count]) => (
                              <tr key={ip}>
                                <td>{ip}</td>
                                <td>{count}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>

                  <div className="panel activity-panel">
                    <div className="panel-heading">
                      <div>
                        <h3>Packet Details</h3>
                        <p>Showing up to 100 packets from this capture</p>
                      </div>
                      <span className="panel-tag">
                        {packets.length} RECORDS
                      </span>
                    </div>

                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Source IP</th>
                            <th>Destination IP</th>
                            <th>Protocol</th>
                            <th>Size (bytes)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {packets.map((packet, index) => (
                            <tr key={index}>
                              <td>{packet.source_ip}</td>
                              <td>{packet.destination_ip}</td>
                              <td>{packet.protocol}</td>
                              <td>{packet.packet_size}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </>
              )}
            </>
          )}

          <footer>NETSCOPE © 2026 · NETWORK INTELLIGENCE PLATFORM</footer>
        </section>
      </main>
    </div>
  );
}

export default App;
