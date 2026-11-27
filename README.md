
# CyberGuard

CyberGuard is a Python and Flask-based cybersecurity dashboard for monitoring network activity and demonstrating threat detection.

## Features

- Network activity monitoring
- Rule-based threat detection
- Machine-learning anomaly detection using Isolation Forest
- Detection demonstrations for possible port scans, brute-force attempts, and high outbound traffic
- Live dashboard and monitoring settings
- Activity history stored in SQLite
- Threat logs stored in JSON
- Simulated normal and suspicious activity tests

## Technology Stack

- Python
- Flask
- HTML, CSS, JavaScript
- SQLite
- Scikit-learn
- Psutil

## Project Structure

```text
CyberGuard/
├── backend/
├── frontend/
├── ml/
├── database/
├── logs/
├── tests/
├── requirements.txt
├── .gitignore
└── README.md
```

## Run Locally

### 1. Activate the virtual environment

```powershell
.\venv\Scripts\Activate.ps1
```

### 2. Install dependencies

```powershell
pip install -r requirements.txt
```

### 3. Start CyberGuard

```powershell
python backend\app.py
```

### 4. Open the dashboard

http://127.0.0.1:5000/dashboard

## Limitations

This is an educational portfolio project, not a production security monitoring system. Live network statistics are aggregate local system data. The current implementation does not identify threats by individual remote IP or automatically collect failed login events from authentication logs. ML anomaly results are indicators, not proof of an attack.
