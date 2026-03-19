from .crawler import WebCrawler
from .checks.xss_scanner import XSSScanner
from .checks.sqli_scanner import SQLiScanner
from .checks.csrf_scanner import CSRFScanner
from .checks.header_scanner import HeaderScanner
from .checks.info_scanner import InfoDisclosureScanner
import time

class ScanEngine:
    def __init__(self):
        self.scanners = {
            'xss': XSSScanner(),
            'sqli': SQLiScanner(),
            'csrf': CSRFScanner(),
            'headers': HeaderScanner(),
            'info': InfoDisclosureScanner()
        }
    
    def run_scan(self, scan_id, target_url, db):
        from app import Scan, Finding
        
        scan = Scan.query.get(scan_id)
        if not scan:
            return
        
        try:
            crawler = WebCrawler(target_url, max_urls=50, delay=0.3)
            crawled_urls = crawler.crawl()
            
            scan.total_urls = len(crawled_urls)
            db.session.commit()
            
            all_findings = []
            
            for idx, page_data in enumerate(crawled_urls):
                if 'error' in page_data:
                    continue
                
                scan.scanned_urls = idx + 1
                db.session.commit()
                
                for scanner_name, scanner in self.scanners.items():
                    findings = scanner.scan(page_data)
                    all_findings.extend(findings)
                    
                    for finding_data in findings:
                        finding = Finding(
                            scan_id=scan_id,
                            vulnerability_type=finding_data['type'],
                            severity=finding_data['severity'],
                            url=page_data.get('url', ''),
                            parameter=finding_data.get('parameter', ''),
                            description=finding_data['description'],
                            evidence=finding_data.get('evidence', ''),
                            remediation=finding_data.get('remediation', ''),
                            cve_id=finding_data.get('cve_id', None),
                            cvss_score=finding_data.get('cvss_score', None)
                        )
                        db.session.add(finding)
                    
                    db.session.commit()
            
            scan.status = 'completed'
            scan.findings_count = len(all_findings)
            scan.completed_at = db.func.now()
            db.session.commit()
            
        except Exception as e:
            scan.status = 'failed'
            db.session.commit()
            raise
