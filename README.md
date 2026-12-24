# NETSCOPE - Network Traffic Analyzer

**Network Visibility. Security Intelligence.**

NETSCOPE is a network traffic analysis platform built using Python, FastAPI, React, and SQLite. It provides packet inspection, live network monitoring, protocol statistics, IP analysis, anomaly detection, and security reporting through a modern web interface.

## Key Features

- **Dashboard:** Overview of network activity and monitoring statistics.
- **Live Traffic Monitoring:** Monitor live network packets.
- **Packet Analyzer:** Upload and inspect PCAP and PCAPNG files.
- **Protocol Analysis:** View network protocol statistics.
- **IP Analyzer:** Examine source and destination IP addresses.
- **Anomaly Detection:** Identify potentially unusual network activity.
- **Reports:** Generate and export analysis reports.
- **Settings:** Manage application preferences.
- **Authentication:** User registration, login, password hashing, and session management.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, Vite 8, CSS |
| Backend | Python, FastAPI |
| Database | SQLite |
| Packet Analysis | Scapy |
| API | REST API |
| Authentication | PBKDF2 password hashing |

## Project Structure

```text
NETSCOPE-Network-Traffic-Analyzer/
â”‚
â”œâ”€â”€ backend/
â”‚   â”œâ”€â”€ main.py
â”‚   â””â”€â”€ services/
â”‚       â”œâ”€â”€ auth.py
â”‚       â”œâ”€â”€ live_capture.py
â”‚       â”œâ”€â”€ packet_analyzer.py
â”‚       â”œâ”€â”€ report_generator.py
â”‚       â””â”€â”€ tcp_analyzer.py
â”‚
â”œâ”€â”€ frontend/
â”‚   â”œâ”€â”€ src/
â”‚   â”‚   â”œâ”€â”€ App.jsx
â”‚   â”‚   â””â”€â”€ App.css
â”‚   â”œâ”€â”€ package.json
â”‚   â””â”€â”€ package-lock.json
â”‚
â”œâ”€â”€ data/
â”œâ”€â”€ logs/
â”œâ”€â”€ reports/
â”œâ”€â”€ tests/
â”œâ”€â”€ requirements.txt
â”œâ”€â”€ .gitignore
â””â”€â”€ README.md
```

## Requirements

Before installation, make sure you have:

- Windows 10 or Windows 11
- Python 3
- Node.js and npm
- Git
- Npcap (required for Windows live packet capture)

## Installation Guide

### 1. Clone the repository

```powershell
git clone https://github.com/manmeetsingh08942-pixel/NETSCOPE-Network-Traffic-Analyzer.git
```

### 2. Open the project directory

```powershell
cd NETSCOPE-Network-Traffic-Analyzer
```

### 3. Create a Python virtual environment

```powershell
python -m venv .venv
```

### 4. Install Python dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip
```

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 5. Install frontend dependencies

```powershell
cd frontend
npm ci
```

After installation, return to the project root:

```powershell
cd ..
```

## Running the Application

NETSCOPE requires two separate terminal windows.

### Terminal 1 â€“ Start Backend

Open PowerShell in the project root directory:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

Backend URL:

http://127.0.0.1:8000

### Terminal 2 â€“ Start Frontend

Open another PowerShell window:

```powershell
cd NETSCOPE-Network-Traffic-Analyzer\frontend
npm run dev
```

Frontend URL:

http://localhost:5173

If you are already inside the frontend directory, simply run:

```powershell
npm run dev
```

## Access the Application

| Service | URL |
|---|---|
| NETSCOPE Web Interface | http://localhost:5173 |
| Backend API | http://127.0.0.1:8000 |
| API Documentation | http://127.0.0.1:8000/docs |
| Backend Health Check | http://127.0.0.1:8000/api/health |

## Authentication

1. Open the NETSCOPE web interface.
2. Create an account using the registration page.
3. Log in using your credentials.
4. Access the protected dashboard.
5. Use the Settings page to sign out.

User accounts and sessions are stored in a local SQLite database. The database is initialized automatically by the backend.

## Live Network Capture

Live traffic monitoring requires:

- Npcap installed on Windows.
- A compatible network interface.
- Appropriate permissions to capture traffic.

The current capture implementation uses the `Wi-Fi` interface name. If your adapter has a different name, update the interface setting in `backend/services/live_capture.py`.

Only capture traffic on networks and devices you own or are authorized to monitor.

## Packet Analysis

1. Open the Packet Analyzer module.
2. Select a supported PCAP or PCAPNG file.
3. Upload the file for analysis.
4. Review packet statistics, protocols, IP addresses, and findings.

## Security Considerations

- Never commit user databases or private credentials.
- Keep `.env`, `.venv`, `node_modules`, and database files out of Git.
- Use strong passwords.
- Do not expose the development server publicly without appropriate security configuration.
- Use network monitoring features only with proper authorization.

## Troubleshooting

**Backend does not start**

Check that you are in the project root and that dependencies are installed:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Frontend does not start**

Run:

```powershell
cd frontend
npm ci
npm run dev
```

**Live capture does not work**

Check Npcap installation, network interface name, and permissions.

**API is unavailable**

Make sure the backend terminal is running and check:

http://127.0.0.1:8000/api/health

## Project Purpose

NETSCOPE is a cybersecurity learning and network analysis project demonstrating practical concepts in packet inspection, network monitoring, API development, authentication, and security-focused application development.

## Author

**Manmeet Singh Mehra**

GitHub: [manmeetsingh08942-pixel](https://github.com/manmeetsingh08942-pixel)

## Repository

[NETSCOPE â€“ Network Traffic Analyzer](https://github.com/manmeetsingh08942-pixel/NETSCOPE-Network-Traffic-Analyzer)

---

**NETSCOPE â€“ Network Visibility. Security Intelligence.**
