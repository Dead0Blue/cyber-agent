from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, send_file
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import os
import threading
import json

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cyber-agent-secret-key-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///scanner.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

from scanner.engine import ScanEngine
from scanner.crawler import WebCrawler

scan_engine = ScanEngine()
active_scans = {}

class Target(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)
    scans = db.relationship('Scan', backref='target', lazy=True, cascade='all, delete-orphan')

class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target_id = db.Column(db.Integer, db.ForeignKey('target.id'), nullable=False)
    status = db.Column(db.String(50), default='pending')
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime)
    total_urls = db.Column(db.Integer, default=0)
    scanned_urls = db.Column(db.Integer, default=0)
    findings_count = db.Column(db.Integer, default=0)
    scan_config = db.Column(db.Text, default='{}')
    
class Finding(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scan.id'), nullable=False)
    vulnerability_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    url = db.Column(db.String(500))
    parameter = db.Column(db.String(200))
    description = db.Column(db.Text)
    evidence = db.Column(db.Text)
    remediation = db.Column(db.Text)
    cve_id = db.Column(db.String(50))
    cvss_score = db.Column(db.Float)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

with app.app_context():
    db.create_all()

@app.route('/')
def dashboard():
    targets_count = Target.query.count()
    scans_count = Scan.query.count()
    findings_count = Finding.query.count()
    critical_count = Finding.query.filter_by(severity='Critical').count()
    high_count = Finding.query.filter_by(severity='High').count()
    
    recent_scans = Scan.query.order_by(Scan.started_at.desc()).limit(5).all()
    recent_findings = Finding.query.order_by(Finding.created_at.desc()).limit(10).all()
    
    return render_template('dashboard.html', 
                         targets_count=targets_count,
                         scans_count=scans_count,
                         findings_count=findings_count,
                         critical_count=critical_count,
                         high_count=high_count,
                         recent_scans=recent_scans,
                         recent_findings=recent_findings)

@app.route('/targets')
def targets():
    all_targets = Target.query.order_by(Target.created_at.desc()).all()
    return render_template('targets.html', targets=all_targets)

@app.route('/targets/add', methods=['POST'])
def add_target():
    name = request.form.get('name')
    url = request.form.get('url')
    description = request.form.get('description')
    
    if not name or not url:
        flash('Name and URL are required', 'error')
        return redirect(url_for('targets'))
    
    target = Target(name=name, url=url, description=description)
    db.session.add(target)
    db.session.commit()
    
    flash(f'Target "{name}" added successfully', 'success')
    return redirect(url_for('targets'))

@app.route('/targets/<int:target_id>/delete', methods=['POST'])
def delete_target(target_id):
    target = Target.query.get_or_404(target_id)
    db.session.delete(target)
    db.session.commit()
    flash(f'Target "{target.name}" deleted', 'success')
    return redirect(url_for('targets'))

@app.route('/scans')
def scans():
    all_scans = Scan.query.order_by(Scan.started_at.desc()).all()
    return render_template('scans.html', scans=all_scans)

@app.route('/scans/start/<int:target_id>', methods=['POST'])
def start_scan(target_id):
    target = Target.query.get_or_404(target_id)
    
    scan = Scan(
        target_id=target_id,
        status='running',
        scan_config=json.dumps({'checks': ['xss', 'sqli', 'csrf', 'headers', 'info']})
    )
    db.session.add(scan)
    db.session.commit()
    
    def run_scan():
        try:
            scan_engine.run_scan(scan.id, target.url, db)
        except Exception as e:
            scan = Scan.query.get(scan.id)
            scan.status = 'failed'
            db.session.commit()
    
    thread = threading.Thread(target=run_scan)
    thread.daemon = True
    thread.start()
    
    active_scans[scan.id] = thread
    
    flash(f'Scan started for {target.name}', 'success')
    return redirect(url_for('scans'))

@app.route('/scans/<int:scan_id>')
def scan_details(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    findings = Finding.query.filter_by(scan_id=scan_id).order_by(
        db.case(
            (Finding.severity == 'Critical', 1),
            (Finding.severity == 'High', 2),
            (Finding.severity == 'Medium', 3),
            (Finding.severity == 'Low', 4),
            else_=5
        )
    ).all()
    
    severity_counts = {
        'Critical': Finding.query.filter_by(scan_id=scan_id, severity='Critical').count(),
        'High': Finding.query.filter_by(scan_id=scan_id, severity='High').count(),
        'Medium': Finding.query.filter_by(scan_id=scan_id, severity='Medium').count(),
        'Low': Finding.query.filter_by(scan_id=scan_id, severity='Low').count(),
        'Info': Finding.query.filter_by(scan_id=scan_id, severity='Info').count()
    }
    
    return render_template('scan_details.html', scan=scan, findings=findings, severity_counts=severity_counts)

@app.route('/scans/<int:scan_id>/status')
def scan_status(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return jsonify({
        'status': scan.status,
        'scanned_urls': scan.scanned_urls,
        'total_urls': scan.total_urls,
        'findings_count': scan.findings_count,
        'progress': (scan.scanned_urls / scan.total_urls * 100) if scan.total_urls > 0 else 0
    })

@app.route('/findings')
def findings():
    severity_filter = request.args.get('severity', 'all')
    
    query = Finding.query
    if severity_filter != 'all':
        query = query.filter_by(severity=severity_filter)
    
    all_findings = query.order_by(Finding.created_at.desc()).all()
    
    severity_counts = {
        'Critical': Finding.query.filter_by(severity='Critical').count(),
        'High': Finding.query.filter_by(severity='High').count(),
        'Medium': Finding.query.filter_by(severity='Medium').count(),
        'Low': Finding.query.filter_by(severity='Low').count(),
        'Info': Finding.query.filter_by(severity='Info').count()
    }
    
    return render_template('findings.html', findings=all_findings, severity_counts=severity_counts, current_filter=severity_filter)

@app.route('/api/stats')
def api_stats():
    return jsonify({
        'targets': Target.query.count(),
        'scans': Scan.query.count(),
        'findings': Finding.query.count(),
        'critical': Finding.query.filter_by(severity='Critical').count(),
        'high': Finding.query.filter_by(severity='High').count()
    })

@app.route('/chatbot')
def chatbot():
    return render_template('chatbot.html')

@app.route('/api/chat', methods=['POST'])
def chat():
    data = request.get_json()
    message = data.get('message', '').lower()
    
    responses = {
        'xss': {
            'response': 'Cross-Site Scripting (XSS) is a vulnerability that allows attackers to inject malicious scripts into web pages viewed by other users.',
            'mitigation': 'To prevent XSS: 1) Use output encoding/escaping, 2) Implement Content Security Policy (CSP), 3) Use HTTP-only cookies, 4) Validate and sanitize all user input.',
            'severity': 'High to Critical'
        },
        'sql injection': {
            'response': 'SQL Injection allows attackers to execute arbitrary SQL commands through user input fields.',
            'mitigation': 'To prevent SQLi: 1) Use parameterized queries/prepared statements, 2) Use ORM frameworks, 3) Implement input validation, 4) Apply principle of least privilege to database accounts.',
            'severity': 'Critical'
        },
        'csrf': {
            'response': 'Cross-Site Request Forgery (CSRF) tricks authenticated users into performing unwanted actions.',
            'mitigation': 'To prevent CSRF: 1) Implement anti-CSRF tokens, 2) Use SameSite cookies, 3) Validate Referer/Origin headers, 4) Require re-authentication for sensitive actions.',
            'severity': 'Medium'
        },
        'csp': {
            'response': 'Content Security Policy (CSP) is a security header that helps prevent XSS and data injection attacks.',
            'mitigation': 'Implement CSP with directives like default-src, script-src, style-src. Avoid unsafe-inline and unsafe-eval. Use nonces or hashes for inline scripts.',
            'severity': 'Recommended'
        },
        'headers': {
            'response': 'Security headers like HSTS, X-Frame-Options, X-Content-Type-Options add defense-in-depth protection.',
            'mitigation': 'Implement: Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy headers.',
            'severity': 'Recommended'
        },
        'password': {
            'response': 'Strong password policies are essential for account security.',
            'mitigation': 'Require: minimum 12 characters, mixed case, numbers, special characters. Implement password hashing (bcrypt/Argon2), rate limiting, and MFA.',
            'severity': 'High'
        },
        'mfa': {
            'response': 'Multi-Factor Authentication (MFA) adds an extra layer of security beyond passwords.',
            'mitigation': 'Implement TOTP-based MFA using apps like Google Authenticator or hardware keys like YubiKey. Enforce MFA for privileged accounts.',
            'severity': 'Recommended'
        },
        'scan': {
            'response': 'To start a vulnerability scan, go to the Targets page, add a website URL, then click the Scan button.',
            'mitigation': 'The scanner checks for XSS, SQL injection, CSRF, security headers, and information disclosure vulnerabilities.',
            'severity': 'N/A'
        },
        'finding': {
            'response': 'Findings are security issues discovered during scans. They are categorized by severity: Critical, High, Medium, Low, and Info.',
            'mitigation': 'Review each finding, check the evidence and remediation steps, then apply the recommended fixes to your application.',
            'severity': 'N/A'
        }
    }
    
    for keyword, info in responses.items():
        if keyword in message:
            return jsonify({
                'response': f"**{keyword.upper()}**\\n\\n{info['response']}\\n\\n**Severity:** {info['severity']}\\n\\n**Mitigation:** {info['mitigation']}"
            })
    
    general_response = """I'm your cybersecurity assistant. I can help with:

**Vulnerabilities:**
- XSS (Cross-Site Scripting)
- SQL Injection
- CSRF (Cross-Site Request Forgery)
- Security Headers (CSP, HSTS, etc.)

**Best Practices:**
- Password policies
- MFA (Multi-Factor Authentication)
- Secure coding guidelines

**Using the Scanner:**
- Type "scan" to learn about running scans
- Type "finding" to understand scan results

What would you like to know about?"""
    
    return jsonify({'response': general_response})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
