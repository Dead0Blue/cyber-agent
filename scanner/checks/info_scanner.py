import re
import requests

class InfoDisclosureScanner:
    def __init__(self):
        self.sensitive_patterns = {
            'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            'ipv4': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'phone': r'\b(?:\+?1[-.]?)?\(?([0-9]{3})\)?[-.]?([0-9]{3})[-.]?([0-9]{4})\b',
            'credit_card': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
            'aws_key': r'AKIA[0-9A-Z]{16}',
            'api_key': r'api[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{16,}["\']?',
            'password': r'password["\']?\s*[:=]\s*["\'][^"\']+["\']',
            'secret': r'secret["\']?\s*[:=]\s*["\'][^"\']+["\']',
            'private_key': r'-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----'
        }
        
        self.debug_patterns = [
            'debug',
            'traceback',
            'stack trace',
            'exception in thread',
            'caused by:',
            'root cause:',
            'detailed error',
            'internal server error',
            'error details:',
            'application error',
            'diagnostic information'
        ]
        
        self.path_patterns = [
            r'(/[a-zA-Z0-9_]+/){2,}[a-zA-Z0-9_]+\.\w+',
            r'(C:\\|/home/|/var/|/opt/|/usr/)[a-zA-Z0-9_\\/]+',
            r'file://[a-zA-Z0-9_\\/:.]+'
        ]
    
    def scan(self, page_data):
        findings = []
        content = page_data.get('content', '')
        headers = page_data.get('headers', {})
        url = page_data.get('url', '')
        
        content_lower = content.lower()
        
        if any(pattern in content_lower for pattern in self.debug_patterns):
            matches = []
            for pattern in self.debug_patterns:
                if pattern in content_lower:
                    idx = content_lower.find(pattern)
                    snippet = content[max(0, idx-50):min(len(content), idx+100)]
                    matches.append(snippet.replace('\n', ' '))
            
            if matches:
                findings.append({
                    'type': 'Information Disclosure - Debug Information',
                    'severity': 'Medium',
                    'description': 'Debug information or stack traces may be exposed in production',
                    'parameter': None,
                    'evidence': f'Found: {matches[0][:150]}...',
                    'remediation': 'Disable debug mode in production. Configure custom error pages. Log detailed errors server-side only.',
                    'cve_id': None,
                    'cvss_score': 5.0
                })
        
        for pattern_name, pattern_regex in self.sensitive_patterns.items():
            matches = re.findall(pattern_regex, content)
            if matches:
                if pattern_name in ['email', 'ipv4'] and len(matches) > 5:
                    findings.append({
                        'type': f'Information Disclosure - {pattern_name.upper()}',
                        'severity': 'Low',
                        'description': f'Found {len(matches)} potential {pattern_name}(s) in page content',
                        'parameter': None,
                        'evidence': f'Sample: {str(matches[0])[:50]}',
                        'remediation': 'Remove sensitive data from public-facing pages. Implement data masking.',
                        'cve_id': None,
                        'cvss_score': 2.5
                    })
                elif pattern_name in ['api_key', 'aws_key', 'password', 'secret', 'private_key']:
                    findings.append({
                        'type': f'Information Disclosure - {pattern_name.replace("_", " ").title()}',
                        'severity': 'Critical',
                        'description': f'Potential {pattern_name} exposed in page content',
                        'parameter': None,
                        'evidence': 'Sensitive credential pattern detected',
                        'remediation': 'Immediately remove exposed credentials. Rotate all potentially compromised keys. Implement secrets management.',
                        'cve_id': 'CVE-2023-28432',
                        'cvss_score': 9.0
                    })
        
        for path_pattern in self.path_patterns:
            path_matches = re.findall(path_pattern, content)
            if len(path_matches) > 3:
                findings.append({
                    'type': 'Information Disclosure - File Paths',
                    'severity': 'Low',
                    'description': f'Multiple file system paths exposed ({len(path_matches)} found)',
                    'parameter': None,
                    'evidence': f'Sample paths: {str(path_matches[:2])}',
                    'remediation': 'Sanitize error messages. Avoid exposing internal file paths.',
                    'cve_id': None,
                    'cvss_score': 2.0
                })
                break
        
        comments = re.findall(r'<!--(.*?)-->', content, re.DOTALL)
        for comment in comments:
            comment_lower = comment.lower()
            if any(term in comment_lower for term in ['todo', 'fixme', 'hack', 'temp', 'password', 'secret', 'admin', 'login']):
                findings.append({
                    'type': 'Information Disclosure - Sensitive Comment',
                    'severity': 'Low',
                    'description': 'HTML comment may contain sensitive information or implementation details',
                    'parameter': None,
                    'evidence': f'Comment: {comment.strip()[:100]}',
                    'remediation': 'Remove sensitive information from HTML comments before deployment.',
                    'cve_id': None,
                    'cvss_score': 2.5
                })
                break
        
        if '<!--' in content and any(dev_term in content_lower for dev_term in ['wordpress', 'drupal', 'joomla', 'rails', 'django', 'laravel']):
            cms_matches = re.findall(r'(wordpress|drupal|joomla|rails|django|laravel)[/\s]*([0-9.]+)?', content_lower)
            if cms_matches:
                cms_info = cms_matches[0]
                version_info = f' version {cms_info[1]}' if len(cms_info) > 1 and cms_info[1] else ''
                findings.append({
                    'type': 'Information Disclosure - CMS/Platform Version',
                    'severity': 'Low',
                    'description': f'{cms_info[0].title()}{version_info} identified in page source',
                    'parameter': None,
                    'evidence': 'Platform/version info in HTML comments or meta tags',
                    'remediation': 'Remove version identifiers from HTML. Hide platform information.',
                    'cve_id': None,
                    'cvss_score': 2.0
                })
        
        return findings
