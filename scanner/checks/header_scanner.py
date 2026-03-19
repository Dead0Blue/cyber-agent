import requests

class HeaderScanner:
    def __init__(self):
        self.security_headers = {
            'Strict-Transport-Security': {
                'description': 'HSTS ensures HTTPS is always used',
                'severity': 'Medium',
                'remediation': 'Add Strict-Transport-Security header with max-age directive'
            },
            'Content-Security-Policy': {
                'description': 'CSP prevents XSS and data injection attacks',
                'severity': 'Medium',
                'remediation': 'Implement Content-Security-Policy header with appropriate directives'
            },
            'X-Content-Type-Options': {
                'description': 'Prevents MIME type sniffing',
                'severity': 'Low',
                'remediation': 'Add X-Content-Type-Options: nosniff header'
            },
            'Referrer-Policy': {
                'description': 'Controls referrer information leakage',
                'severity': 'Low',
                'remediation': 'Add Referrer-Policy header (e.g., strict-origin-when-cross-origin)'
            },
            'Permissions-Policy': {
                'description': 'Controls browser feature access',
                'severity': 'Low',
                'remediation': 'Add Permissions-Policy header to restrict unnecessary features'
            }
        }
        
        self.leaky_headers = [
            'Server',
            'X-Powered-By',
            'X-AspNet-Version',
            'X-AspNetMvc-Version',
            'X-Generator'
        ]
    
    def scan(self, page_data):
        findings = []
        headers = page_data.get('headers', {})
        
        for header, info in self.security_headers.items():
            if header not in headers:
                findings.append({
                    'type': 'Missing Security Header',
                    'severity': info['severity'],
                    'description': f"{header} header is missing. {info['description']}",
                    'parameter': None,
                    'evidence': f'Expected header: {header}',
                    'remediation': info['remediation'],
                    'cve_id': None,
                    'cvss_score': 4.0 if info['severity'] == 'Medium' else 2.0
                })
        
        for header in self.leaky_headers:
            if header in headers:
                value = headers[header]
                findings.append({
                    'type': 'Information Disclosure - Server Version',
                    'severity': 'Low',
                    'description': f"{header} header reveals server technology: {value}",
                    'parameter': None,
                    'evidence': f'{header}: {value}',
                    'remediation': f'Remove or obfuscate the {header} header in server configuration',
                    'cve_id': None,
                    'cvss_score': 2.0
                })
        
        if headers.get('X-Frame-Options'):
            xfo = headers['X-Frame-Options']
            if xfo.lower() == 'allowall' or xfo == '*':
                findings.append({
                    'type': 'Weak X-Frame-Options',
                    'severity': 'Medium',
                    'description': 'X-Frame-Options is set to allow all, enabling clickjacking',
                    'parameter': None,
                    'evidence': f'X-Frame-Options: {xfo}',
                    'remediation': 'Set X-Frame-Options to DENY or SAMEORIGIN',
                    'cve_id': None,
                    'cvss_score': 5.5
                })
        
        csp = headers.get('Content-Security-Policy', '')
        if csp and "unsafe-inline" in csp:
            findings.append({
                'type': 'Weak Content Security Policy',
                'severity': 'Medium',
                'description': 'CSP allows unsafe-inline scripts, reducing XSS protection',
                'parameter': None,
                'evidence': 'unsafe-inline directive found in CSP',
                'remediation': 'Remove unsafe-inline and use nonce or hash-based CSP',
                'cve_id': None,
                'cvss_score': 5.0
            })
        
        sts = headers.get('Strict-Transport-Security', '')
        if sts:
            if 'max-age=0' in sts:
                findings.append({
                    'type': 'Disabled HSTS',
                    'severity': 'High',
                    'description': 'HSTS max-age is set to 0, effectively disabling protection',
                    'parameter': None,
                    'evidence': 'Strict-Transport-Security: max-age=0',
                    'remediation': 'Set max-age to at least 31536000 seconds (1 year)',
                    'cve_id': None,
                    'cvss_score': 7.0
                })
            elif 'max-age=' in sts:
                import re
                match = re.search(r'max-age=(\d+)', sts)
                if match:
                    age = int(match.group(1))
                    if age < 2592000:
                        findings.append({
                            'type': 'Short HSTS max-age',
                            'severity': 'Low',
                            'description': f'HSTS max-age is short ({age} seconds). Consider at least 1 month.',
                            'parameter': None,
                            'evidence': f'max-age={age}',
                            'remediation': 'Increase max-age to at least 2592000 seconds (30 days)',
                            'cve_id': None,
                            'cvss_score': 2.5
                        })
        
        return findings
