# NETSCOPE – Network Traffic Analyzer

NETSCOPE is a modern network traffic analysis platform built using Python, FastAPI, React, and SQLite. It provides tools to inspect network packets, monitor live traffic, analyze protocols, identify suspicious activity, and generate security reports.

## Features

- **Dashboard:** Network monitoring overview and statistics.
- **Live Traffic:** Real-time network traffic monitoring.
- **Packet Analyzer:** Upload and analyze PCAP/PCAPNG files.
- **Protocol Analysis:** View network protocol statistics.
- **IP Analyzer:** Analyze source and destination IP addresses.
- **Anomaly Detection:** Identify potentially unusual network activity.
- **Reports:** Generate and export analysis reports.
- **Settings:** Manage application preferences.
- **Authentication:** User registration, login, password hashing, and session management.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, Vite, CSS |
| Backend | Python, FastAPI |
| Database | SQLite |
| Packet Analysis | Scapy |
| API | REST API |
| Authentication | PBKDF2 password hashing |

## Project Structure

```text
NETSCOPE/
│
├── backend/
│   ├── main.py
│   └── services/
│       ├── auth.py
│       ├── packet_analyzer.py
│       ├── live_capture.py
│       ├── report_generator.py
│       └── tcp_analyzer.py
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   └── App.css
│   └── package.json
│
├── data/
├── logs/
├── reports/
├── tests/
├── .gitignore
└── README.md
```

## Requirements

- Windows 10/11
- Python 3
- Node.js and npm
- Git
- Npcap for Windows live packet capture

## Installation

### 1. Clone the repository

```powershell
git clone https://github.com/manmeetsingh08942-pixel/NETSCOPE-Network-Traffic-Analyzer.git
```

### 2. Open the project folder

```powershell
cd NETSCOPE-Network-Traffic-Analyzer
```

### 3. Create a Python virtual environment

```powershell
python -m venv .venv
```

### 4. Install backend dependencies

```powershell
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn python-multipart scapy
```

If the project has additional dependencies, install those as well.

### 5. Install frontend dependencies

```powershell
cd frontend
npm install
```

## Running NETSCOPE

Run the backend and frontend in two separate PowerShell terminals.

### Terminal 1 – Backend

From the project root:

```powershell
cd NETSCOPE-Network-Traffic-Analyzer
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

Backend runs at:

http://127.0.0.1:8000

### Terminal 2 – Frontend

```powershell
cd NETSCOPE-Network-Traffic-Analyzer\frontend
npm run dev
```

Frontend runs at:

http://localhost:5173

## API Documentation

FastAPI Swagger documentation:

http://127.0.0.1:8000/docs

Backend health check:

http://127.0.0.1:8000/api/health

## Authentication

1. Open the NETSCOPE frontend.
2. Create a new account.
3. Log in using your registered credentials.
4. Access the protected dashboard.
5. Use the Settings page to sign out.

The application uses SQLite for user and session storage.

## Live Traffic Monitoring

Live packet capture requires a compatible network interface and Npcap installation on Windows.

Administrator permissions may be required. Only monitor networks and traffic that you own or have explicit authorization to analyze.

## Security Notes

- Never upload database files containing user information.
- Never commit passwords, API keys, or environment secrets.
- Keep `.env`, `.venv`, `node_modules`, and database files out of Git.
- Do not expose the development server publicly without appropriate security configuration.

## Project Purpose

NETSCOPE is a cybersecurity learning and network analysis project designed to demonstrate practical knowledge of network monitoring, packet inspection, API development, and security-focused application development.

## Author

**Manmeet Singh Mehra**

GitHub: https://github.com/manmeetsingh08942-pixel

---

**NETSCOPE – Network Visibility. Security Intelligence.**
