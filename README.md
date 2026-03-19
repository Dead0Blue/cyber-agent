# Cyber Agent - Web Vulnerability Scanner

A comprehensive web-based security scanner that detects OWASP Top 10 vulnerabilities in web applications. Built with Flask and Python.

![Flask](https://img.shields.io/badge/Flask-2.3+-blue.svg)
![Python](https://img.shields.io/badge/Python-3.11+-green.svg)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)

## Features

### Vulnerability Detection
- **Cross-Site Scripting (XSS)** - Detects reflected XSS vulnerabilities in forms and URL parameters
- **SQL Injection** - Identifies SQL injection points with error-based detection
- **CSRF Protection** - Checks for missing CSRF tokens in forms
- **Security Headers** - Validates HTTP security headers (HSTS, CSP, X-Frame-Options, etc.)
- **Information Disclosure** - Finds exposed sensitive data, debug info, and version leaks

### Web Dashboard
- **Target Management** - Add and organize web applications to scan
- **Real-time Scanning** - Monitor scan progress with live updates
- **Findings Review** - Detailed vulnerability reports with evidence and remediation
- **Severity Filtering** - Filter findings by Critical, High, Medium, Low, Info
- **Security Assistant** - Built-in chatbot for security guidance

### Scan Engine
- Async scanning to avoid blocking the UI
- Web crawler with configurable depth
- Rate limiting to be respectful to target servers
- SQLite database for scan storage

## Installation

### Prerequisites
- Python 3.11 or higher
- pip (Python package manager)

### Setup

1. Clone the repository:
```bash
git clone https://github.com/yourusername/cyber-agent.git
cd cyber-agent
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Run the application:
```bash
python app.py
```

4. Open your browser and navigate to:
```
http://localhost:5000
```

## Usage

### 1. Add a Target
- Navigate to the **Targets** page
- Enter the target name and URL (including http:// or https://)
- Click "Add Target"

### 2. Run a Scan
- Find your target in the list
- Click the **Scan** button
- Monitor progress on the scan details page

### 3. Review Findings
- Go to the **Findings** page
- Filter by severity level
- Click on any finding to see detailed information and remediation steps

### 4. Security Assistant
- Click the **Security Assistant** button in the top navigation
- Ask questions about vulnerabilities, security best practices, or scanner usage

## Vulnerability Coverage

| Vulnerability Type | Detection Method | Severity |
|-------------------|------------------|----------|
| XSS | Form/URL parameter testing, pattern matching | High |
| SQL Injection | Error-based detection, payload testing | Critical |
| CSRF | Token validation, cookie SameSite check | Medium |
| Missing Security Headers | Header presence validation | Low-Medium |
| Information Disclosure | Pattern matching for sensitive data | Low-Medium |
| Clickjacking | X-Frame-Options check | Medium |
| Insecure Cookies | SameSite attribute check | Medium |

## Architecture

```
cyber-agent/
├── app.py                 # Flask application entry
├── scanner/               # Core scanning engine
│   ├── engine.py          # Main scan orchestrator
│   ├── crawler.py         # Web crawler
│   └── checks/            # Vulnerability check modules
│       ├── xss_scanner.py
│       ├── sqli_scanner.py
│       ├── csrf_scanner.py
│       ├── header_scanner.py
│       └── info_scanner.py
├── templates/             # HTML templates
├── static/                # CSS/JS assets
├── models.py              # Database models
└── requirements.txt       # Python dependencies
```

## Technology Stack

- **Backend**: Flask, Flask-SQLAlchemy
- **Database**: SQLite
- **Frontend**: TailwindCSS, Font Awesome
- **Scanning**: Requests, BeautifulSoup4
- **Async**: Threading for non-blocking scans

## Security Notice

⚠️ **IMPORTANT**: This tool is for authorized security testing only. Always ensure you have permission before scanning any website or application. Unauthorized scanning may violate laws and terms of service.

## Development

### Database Schema

The application uses SQLAlchemy ORM with three main models:
- **Target** - Stores scan targets
- **Scan** - Stores scan sessions and status
- **Finding** - Stores discovered vulnerabilities

### Adding New Vulnerability Checks

1. Create a new scanner class in `scanner/checks/`
2. Implement the `scan(page_data)` method
3. Return a list of finding dictionaries
4. Register the scanner in `scanner/engine.py`

Example finding dictionary:
```python
{
    'type': 'Vulnerability Name',
    'severity': 'High',  # Critical, High, Medium, Low, Info
    'description': 'Detailed description',
    'parameter': 'affected_param',
    'evidence': 'Proof of vulnerability',
    'remediation': 'How to fix',
    'cve_id': 'CVE-2023-XXXX',  # Optional
    'cvss_score': 7.5  # Optional
}
```

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Disclaimer

This tool is provided for educational and authorized testing purposes only. The authors are not responsible for any misuse or damage caused by this tool. Always ensure you have proper authorization before testing any system.

## Acknowledgments

- OWASP Foundation for vulnerability guidelines
- Flask team for the excellent web framework
- Security community for best practices and research
