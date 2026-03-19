import requests
from urllib.parse import urljoin

class XSSScanner:
    def __init__(self):
        self.payloads = [
            '<script>alert("XSS")</script>',
            '<img src=x onerror=alert("XSS")>',
            "'><script>alert('XSS')</script>",
            '"><script>alert("XSS")</script>',
            '<svg onload=alert("XSS")>',
            'javascript:alert("XSS")',
            '<body onload=alert("XSS")>',
            '<iframe src="javascript:alert(\'XSS\')"></iframe>',
            '<input type="text" onfocus=alert("XSS") autofocus>',
            "<script>alert(String.fromCharCode(88,83,83))</script>",
        ]
        self.reflected_patterns = ['<script>', 'alert(', 'onerror=', 'onload=', 'javascript:']
    
    def scan(self, page_data):
        findings = []
        url = page_data['url']
        forms = page_data.get('forms', [])
        
        for form in forms:
            for payload in self.payloads:
                test_result = self._test_form(form, payload)
                if test_result:
                    findings.append({
                        'type': 'Cross-Site Scripting (XSS)',
                        'severity': 'High',
                        'description': f'Reflected XSS vulnerability detected in form at {form.get("action", url)}',
                        'parameter': test_result.get('parameter', 'Unknown'),
                        'evidence': f'Payload: {payload}',
                        'remediation': 'Implement proper input validation and output encoding. Use context-aware sanitization and Content Security Policy (CSP) headers.',
                        'cve_id': 'CVE-2021-44228',
                        'cvss_score': 7.5
                    })
                    break
        
        for param_name in page_data.get('parameters', {}):
            for payload in self.payloads[:3]:
                test_result = self._test_url_param(url, param_name, payload)
                if test_result:
                    findings.append({
                        'type': 'Cross-Site Scripting (XSS)',
                        'severity': 'High',
                        'description': f'Reflected XSS vulnerability in URL parameter "{param_name}"',
                        'parameter': param_name,
                        'evidence': f'Payload: {payload}',
                        'remediation': 'Sanitize and encode all user input before rendering in HTML. Use parameterized queries and implement a strong Content Security Policy.',
                        'cve_id': None,
                        'cvss_score': 7.5
                    })
                    break
        
        content = page_data.get('content', '')
        if any(pattern in content for pattern in self.reflected_patterns):
            soup = BeautifulSoup(content, 'html.parser')
            scripts = soup.find_all('script')
            inline_scripts = [s for s in scripts if not s.get('src')]
            
            if len(inline_scripts) > 5:
                findings.append({
                    'type': 'Potential DOM XSS',
                    'severity': 'Medium',
                    'description': f'Multiple inline scripts detected ({len(inline_scripts)}). Review for unsafe DOM manipulation.',
                    'parameter': None,
                    'evidence': f'Found {len(inline_scripts)} inline <script> tags',
                    'remediation': 'Avoid using innerHTML, document.write, or eval() with user-controlled data. Use textContent instead.',
                    'cve_id': None,
                    'cvss_score': 5.5
                })
        
        return findings
    
    def _test_form(self, form, payload):
        try:
            data = {}
            target_param = None
            
            for input_field in form.get('inputs', []):
                if input_field.get('type') in ['text', 'search', 'url', 'email', 'password', '']:
                    data[input_field['name']] = payload
                    if not target_param:
                        target_param = input_field['name']
                else:
                    data[input_field['name']] = input_field.get('value', 'test')
            
            if form.get('method', 'GET') == 'POST':
                response = requests.post(form.get('action', ''), data=data, timeout=10, allow_redirects=True)
            else:
                response = requests.get(form.get('action', ''), params=data, timeout=10, allow_redirects=True)
            
            if payload in response.text:
                return {'parameter': target_param, 'vulnerable': True}
            
            return None
        except:
            return None
    
    def _test_url_param(self, url, param_name, payload):
        try:
            from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
            
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            params[param_name] = [payload]
            
            new_query = urlencode(params, doseq=True)
            new_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
            
            response = requests.get(new_url, timeout=10)
            
            if payload in response.text:
                return {'parameter': param_name, 'vulnerable': True}
            
            return None
        except:
            return None

from bs4 import BeautifulSoup
