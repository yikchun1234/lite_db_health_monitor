<div align="center">
  <h1>📊 Lite DB Health Monitor</h1>
  <p><i>A lightweight, zero-footprint web dashboard for real-time monitoring of SQL Server, MySQL, MariaDB, PostgreSQL and Oracle health, security, and performance.</i></p>

  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Multi--DB-2471A3?style=for-the-badge" alt="Multi Database">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge" alt="License">
  
  <br>
  
  <img src="https://img.shields.io/badge/Flask-black?style=for-the-badge&logo=flask&logoColor=white" alt="Flask">
  <img src="https://img.shields.io/badge/SQLite-07405E?style=for-the-badge&logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows">

  <br><br>

  <img src="https://img.shields.io/github/last-commit/yikchun1234/lite_db_health_monitor?style=for-the-badge" alt="Last Commit">
  <img src="https://img.shields.io/github/repo-size/yikchun1234/lite_db_health_monitor?style=for-the-badge" alt="Repo Size">
</div>

---

### 🚀 Key Features

* **⚡ Live Performance Metrics:** Monitor CPU utilization, wait statistics, connections and long-running queries in real-time where supported by each platform.
* **💽 Disk & I/O Tracking:** Automated tracking of drive space and aggregated physical disk I/O latency.
* **🛡️ Security Auditing:** Detect brute-force login attempts, orphaned users, and sysadmin logins instantly.
* **🔎 Smart Index Scanner:** Background-cached index fragmentation analysis with **Zero-Impact** on production performance.
* **👻 Ghost Table Hunter:** Automatically categorizes tables based on last read/write timestamps to safely identify dead tables for archiving.
* **⏱️ Active Queries:** Identify long-running, blocked, or high-resource sessions at a glance.
* **📄 Native PDF Reporting:** Generate multi-page, crisp, and memory-safe PDF reports using native text tables. Users can easily copy and paste raw data directly from the exported documents!
* **✨ Modern UI & UX:** Features a sleek, responsive dashboard with custom floating-icon dropdowns, intelligently centered modals, and built-in performance warnings to guide users on heavy scans.
* **🗂️ Smart Data Sorting:** Complex multi-database results (like Index Fragmentation) are automatically grouped by Database A-Z, Table A-Z, and highest fragmentation severity.

---

### 📋 Prerequisites

Before running the application, ensure you have the following installed:

1. **Python 3.x:** [Download here](https://www.python.org/downloads/)
2. **ODBC Driver 17 for SQL Server:** Only required if you monitor SQL Server instances. Other platform drivers are installed by `requirements.txt`.

---

### 🛠️ Installation & Setup

**1. Clone the Repository:**

    git clone https://github.com/yikchun1234/lite_db_health_monitor.git
    cd lite_db_health_monitor

**2. Install Dependencies:**

    pip install -r requirements.txt

**3. Configure Environment:**
* Open `.env.example` and fill in your desired Admin credentials.
* **Rename** `.env.example` to `.env`.

**4. Launch the Dashboard:**
* Simply double-click `start_dashboard.bat` (or run `python app.py`).

---

### 🖥️ How to Use

1. **Access the UI:** Open your browser to `http://localhost:5000`.
2. **Login:** Use the credentials defined in your `.env` file.
3. **Add Servers:** Use the **"+"** button to securely register your database servers (SQL Server, MySQL, MariaDB, PostgreSQL or Oracle). Passwords are encrypted locally in SQLite.
4. **Refresh:** Select your server and click **Refresh Dashboard** for live data.

> [!CAUTION]
> **Security Warning:** Never upload your `monitor.db` or `encryption.key` to public repositories. These files contain your encrypted server credentials and are blocked by the `.gitignore` file included in this repo.

---

### 🗄️ Database Platforms

- **Microsoft SQL Server** (default): full health checks as before.
- **MySQL**: port `3306`, uses `PyMySQL`.
- **MariaDB**: port `3306`, reuses the MySQL-compatible adapter.
- **PostgreSQL**: port `5432`, uses `psycopg[binary]`. Optional database field defaults to `postgres`.
- **Oracle**: port `1521`, uses `oracledb` thin mode (no Instant Client required). Service name is required.

  Use a **read-only** account. Platform-specific cards are hidden automatically when the platform cannot provide the metric (AG, VLF, TempDB, drives, SQL Agent jobs, etc.). “Dead table” checks use a rolling cutoff of **today minus 2 years**.

The dashboard UI is displayed in **Simplified Chinese** while all existing functions, IDs, APIs, and themes are preserved.

### 🔒 Security Notes

- All POST/PUT/PATCH/DELETE requests require a CSRF token.
- Login is rate-limited; scans are rate-limited per server.
- Sessions expire server-side after 5 minutes of inactivity.
- Database and table names are validated against the live catalog before use; no raw identifier concatenation from user input.
- The app binds to `127.0.0.1` by default. For LAN use, set `BIND_HOST=0.0.0.0` in `.env` and put it behind HTTPS before any public exposure.
- Audit trails are written to `audit.log` in the project folder.

---

### 📄 License & Usage

* **Non-Commercial Use Only:** This project is strictly for personal, educational, and non-commercial use. You may not use this application or its source code for any business, commercial, or monetized purposes.
* **Forks & Attribution:** You are welcome to fork, modify, and experiment with this code for your own personal projects! However, if you share your forked version, **you must provide proper citation** to the original author (Amos) and include a direct link back to this repository.

---

<div align="center">
  <b>Designed and Developed by Amos</b><br>
  <i>Protecting production one query at a time.</i>
</div>
