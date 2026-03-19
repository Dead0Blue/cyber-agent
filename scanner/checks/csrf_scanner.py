import requests
from bs4 import BeautifulSoup

class CSRFScanner:
    def __init__(self):
        self.csrf_patterns = [
            'csrf',
            'xsrf',
            '_token',
            'authenticity_token',
            'csrf_token',
            'csrfmiddlewaretoken',
            'security_token',
            'request_token',
            'verification_token'
        ]
    
    def scan(self, page_data):
        findings = []
        forms = page_data.get('forms', [])
        headers = page_data.get('headers', {})
        
        for form in forms:
            if form.get('method', 'GET') == 'POST':
                has_csrf_token = self._check_csrf_token(form)
                
                if not has_csrf_token:
                    findings.append({
                        'type': 'Cross-Site Request Forgery (CSRF)',
                        'severity': 'Medium',
                        'description': f'Form at {form.get("action", "unknown")} lacks CSRF protection token',
                        'parameter': None,
                        'evidence': 'POST form without CSRF token detected',
                        'remediation': 'Add a unique, unpredictable CSRF token to all state-changing forms. Validate the token on the server side for each request.',
                        'cve_id': 'CVE-2021-44228',
                        'cvss_score': 6.5
                    })
        
        cookies = headers.get('Set-Cookie', '')
        if cookies:
            if 'SameSite=None' in cookies or 'SameSite' not in cookies:
                findings.append({
                    'type': 'Insecure Cookie Configuration',
                    'severity': 'Medium',
                    'description': 'Cookies are missing SameSite attribute or set to None, making them vulnerable to CSRF attacks',
                    'parameter': None,
                    'evidence': f'Set-Cookie header: {cookies[:200]}',
                    'remediation': 'Set SameSite=Lax or SameSite=Strict on all cookies. For cross-site requirements, use SameSite=None with Secure flag.',
                    'cve_id': None,
                    'cvss_score': 5.5
                })
        
        if headers.get('X-Frame-Options') is None:
            findings.append({
                'type': 'Clickjacking Risk',
                'severity': 'Medium',
                'description': 'X-Frame-Options header is missing. The site may be vulnerable to clickjacking attacks.',
                'parameter': None,
                'evidence': 'X-Frame-Options header not present',
                'remediation': 'Add X-Frame-Options header with value DENY or SAMEORIGIN. Alternatively, use Content-Security-Policy frame-ancestors directive.',
                'cve_id': None,
                'cvss_score': 5.0
            })
        
        return findings
    
    def _check_csrf_token(self, form):
        inputs = form.get('inputs', [])
        
        for input_field in inputs:
            field_name = input_field.get('name', '').lower()
            if any(pattern in field_name for pattern in self.csrf_patterns):
                return True
        
        return False
