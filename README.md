# CyberScope
### Security Event Intelligence & Investigation Platform

CyberScope is a Python-based cybersecurity investigation platform designed to transform security event logs into structured, understandable and actionable investigation records.

It provides a centralized interface to import security events, analyze them using predefined detection rules, explore event timelines, manage investigations and generate PDF reports.

## Features

### 1. Dashboard
- Overview of stored security events.
- Suspicious event statistics.
- Open investigation statistics.
- Recent security events.

### 2. Event Explorer
- Import security events through CSV and JSON files.
- Browse stored security events.
- Search and filter events.
- Store imported records in SQLite.

### 3. Event Intelligence
- Rule-based security event classification.
- Severity and risk-level assessment.
- Matched rule identification.
- Recommended investigation actions.

### 4. Security Event Timeline
- Chronological event visualization.
- Event severity indicators.
- Search and severity filtering.
- Event source and timestamp information.

### 5. Investigation Centre
- Create investigation cases.
- Link security events to investigations.
- Add analyst notes.
- Update investigation status.
- Review investigation details.

### 6. PDF Report Generator
- Generate downloadable investigation reports.
- Include case information and linked events.
- Include analyst notes.
- Provide a structured investigation summary.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Flask | Web application framework |
| SQLite | Database |
| HTML | Page structure |
| CSS | User interface design |
| JavaScript | Frontend interactions |
| ReportLab | PDF generation |

## User Interface

CyberScope uses a Frutiger Aero-inspired visual design featuring:
- Aqua and sky-blue colours.
- Fresh green accents.
- Glass-inspired interface elements.
- Rounded cards and clean layouts.

## Project Structure

```text
CyberScope/
│
├── app.py
├── db.py
├── investigation_store.py
├── intelligence_engine.py
│
├── database/
│   └── cyberscope.db
│
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── page.html
│   └── investigation_detail.html
│
├── static/
│   └── css/
│       └── style.css
│
└── README.md
```

Additional files may be present as development continues.

## Installation and Setup

### Prerequisites
- Python 3
- pip
- Visual Studio Code (recommended)

### 1. Clone the repository

```bash
git clone https://github.com/kishorescyber/CyberScope-.git
```

### 2. Navigate to the project directory

```bash
cd CyberScope
```

### 3. Install dependencies

Install Flask and ReportLab:

```bash
python -m pip install flask reportlab
```

Install any additional dependencies listed in the project's requirements file, if provided.

### 4. Run the application

```bash
python app.py
```

### 5. Open CyberScope

Visit the following address in your browser:

```text
http://127.0.0.1:5000
```

## Project Scope

CyberScope is an educational cybersecurity investigation project.

Its current intelligence engine uses predefined rule-based matching to classify security events and assess their risk levels. Its findings are intended to support investigation and should not be treated as verified attack detection.

The application is designed for local testing and demonstrations using synthetic or authorized security event data.

It is not currently intended to replace an enterprise SIEM, endpoint protection platform or production security monitoring solution.

## Project Status

**Development and initial functional testing completed.**

Implemented modules:
- Dashboard
- Event Explorer
- Event Intelligence
- Security Event Timeline
- Investigation Centre
- PDF Report Generator

## Author

Developed as a cybersecurity project to explore security event analysis, investigation workflows and incident reporting.

---

*CyberScope – Making Security Events Easier to Understand and Investigate.*