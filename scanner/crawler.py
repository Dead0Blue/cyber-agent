import requests
from urllib.parse import urljoin, urlparse, parse_qs
from bs4 import BeautifulSoup
import time
import random

class WebCrawler:
    def __init__(self, base_url, max_urls=100, delay=0.5):
        self.base_url = base_url
        self.max_urls = max_urls
        self.delay = delay
        self.visited_urls = set()
        self.urls_to_visit = [base_url]
        self.forms = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
    
    def crawl(self):
        urls = []
        
        while self.urls_to_visit and len(self.visited_urls) < self.max_urls:
            url = self.urls_to_visit.pop(0)
            
            if url in self.visited_urls:
                continue
            
            try:
                time.sleep(self.delay)
                response = self.session.get(url, timeout=10, allow_redirects=True)
                self.visited_urls.add(url)
                
                if 'text/html' in response.headers.get('Content-Type', ''):
                    soup = BeautifulSoup(response.content, 'html.parser')
                    
                    urls.append({
                        'url': url,
                        'status_code': response.status_code,
                        'title': soup.title.string if soup.title else 'No title',
                        'forms': self._extract_forms(soup, url),
                        'parameters': self._extract_parameters(url),
                        'headers': dict(response.headers),
                        'content': response.text
                    })
                    
                    links = self._extract_links(soup, url)
                    for link in links:
                        if link not in self.visited_urls and link not in self.urls_to_visit:
                            self.urls_to_visit.append(link)
                            
            except Exception as e:
                self.visited_urls.add(url)
                urls.append({
                    'url': url,
                    'status_code': 0,
                    'error': str(e)
                })
        
        return urls
    
    def _extract_links(self, soup, base_url):
        links = []
        for anchor in soup.find_all('a', href=True):
            href = anchor['href']
            full_url = urljoin(base_url, href)
            
            if self._is_same_domain(full_url) and self._is_valid_url(full_url):
                clean_url = self._clean_url(full_url)
                if clean_url not in links:
                    links.append(clean_url)
        
        return links
    
    def _extract_forms(self, soup, page_url):
        forms = []
        for form in soup.find_all('form'):
            form_data = {
                'action': urljoin(page_url, form.get('action', '')),
                'method': form.get('method', 'GET').upper(),
                'inputs': []
            }
            
            for input_tag in form.find_all(['input', 'textarea', 'select']):
                input_data = {
                    'name': input_tag.get('name', ''),
                    'type': input_tag.get('type', 'text'),
                    'value': input_tag.get('value', '')
                }
                form_data['inputs'].append(input_data)
            
            forms.append(form_data)
        
        return forms
    
    def _extract_parameters(self, url):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        return {k: v[0] for k, v in params.items()}
    
    def _is_same_domain(self, url):
        return urlparse(url).netloc == urlparse(self.base_url).netloc
    
    def _is_valid_url(self, url):
        parsed = urlparse(url)
        return parsed.scheme in ['http', 'https'] and not any(
            parsed.path.lower().endswith(ext) for ext in 
            ['.pdf', '.jpg', '.jpeg', '.png', '.gif', '.css', '.js', '.ico', '.svg', '.zip', '.exe', '.mp4', '.mp3']
        )
    
    def _clean_url(self, url):
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
