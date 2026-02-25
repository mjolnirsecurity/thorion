#!/usr/bin/env python3
"""
Thorion OSINT Module - Advanced Darkweb Intelligence Gathering

This module provides comprehensive OSINT capabilities for darkweb investigations:
- Multi-engine darkweb search
- Onion site crawling and indexing
- Content extraction and analysis
- Evidence collection and hashing
- Screenshot capture (requires selenium)
"""

import os
import re
import json
import time
import hashlib
import base64
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Set
from urllib.parse import urljoin, urlparse
from dataclasses import dataclass, field, asdict
from concurrent.futures import ThreadPoolExecutor, as_completed

import subprocess
import sys as _sys

try:
    import requests
except ImportError:
    subprocess.run([_sys.executable, '-m', 'pip', 'install', 'requests', '--break-system-packages', '-q'], check=True)
    import requests

try:
    from bs4 import BeautifulSoup
except ImportError:
    subprocess.run([_sys.executable, '-m', 'pip', 'install', 'beautifulsoup4', '--break-system-packages', '-q'], check=True)
    from bs4 import BeautifulSoup

try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.table import Table
except ImportError:
    subprocess.run([_sys.executable, '-m', 'pip', 'install', 'rich', '--break-system-packages', '-q'], check=True)
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich.table import Table

console = Console()


@dataclass
class OnionSite:
    """Represents an .onion site with metadata."""
    url: str
    title: Optional[str] = None
    description: Optional[str] = None
    status: str = "unknown"
    status_code: Optional[int] = None
    response_time: Optional[float] = None
    last_checked: Optional[str] = None
    onion_version: int = 3
    category: Optional[str] = None
    language: Optional[str] = None
    emails_found: List[str] = field(default_factory=list)
    internal_links: List[str] = field(default_factory=list)
    external_onion_links: List[str] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    content_hash: Optional[str] = None
    screenshot_path: Optional[str] = None
    
    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass 
class CrawlResult:
    """Results from a crawl operation."""
    base_url: str
    pages_crawled: int = 0
    total_links_found: int = 0
    onion_sites: List[OnionSite] = field(default_factory=list)
    emails: Set[str] = field(default_factory=set)
    errors: List[Dict] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now().isoformat())
    completed_at: Optional[str] = None
    duration_seconds: Optional[float] = None


class DarkwebSearchEngine:
    """Interface for searching darkweb search engines."""
    
    def __init__(self, socks_proxy: str = "socks5h://127.0.0.1:9050"):
        self.session = requests.Session()
        self.session.proxies = {
            'http': socks_proxy,
            'https': socks_proxy
        }
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0'
        })
        
        # Search engine configurations
        self.engines = {
            'ahmia': {
                'clearnet_url': 'https://ahmia.fi/search/',
                'onion_url': 'http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/',
                'param': 'q'
            },
            'torch': {
                'onion_url': 'http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion/cgi-bin/omega/omega',
                'param': 'P'
            },
            'haystak': {
                'onion_url': 'http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion/',
                'param': 'q'
            },
            'darkdump': {
                'clearnet_url': 'https://darkdump.vercel.app/api/search',
                'param': 'query'
            }
        }
    
    def _extract_onion_urls(self, html: str) -> List[str]:
        """Extract .onion URLs from HTML content."""
        # V3 onion addresses (56 chars)
        v3_pattern = r'(?:https?://)?([a-z2-7]{56}\.onion)(?:/[^\s<>"\']*)?'
        # V2 onion addresses (16 chars) - legacy
        v2_pattern = r'(?:https?://)?([a-z2-7]{16}\.onion)(?:/[^\s<>"\']*)?'
        
        urls = set()
        urls.update(re.findall(v3_pattern, html, re.IGNORECASE))
        urls.update(re.findall(v2_pattern, html, re.IGNORECASE))
        
        return [f"http://{url}" if not url.startswith('http') else url for url in urls]
    
    def search_ahmia(self, query: str, use_onion: bool = False) -> List[Dict]:
        """Search Ahmia search engine."""
        results = []
        try:
            if use_onion:
                url = f"{self.engines['ahmia']['onion_url']}?q={requests.utils.quote(query)}"
            else:
                url = f"{self.engines['ahmia']['clearnet_url']}?q={requests.utils.quote(query)}"
            
            resp = self.session.get(url, timeout=30)
            soup = BeautifulSoup(resp.text, 'html.parser')
            
            # Parse Ahmia search results
            for result in soup.select('li.result'):
                title_elem = result.select_one('a')
                desc_elem = result.select_one('p')
                
                if title_elem and title_elem.get('href'):
                    href = title_elem.get('href')
                    # Extract actual onion URL from Ahmia redirect
                    if 'redirect_url=' in href:
                        actual_url = href.split('redirect_url=')[-1]
                        actual_url = requests.utils.unquote(actual_url)
                    else:
                        actual_url = href
                    
                    results.append({
                        'url': actual_url,
                        'title': title_elem.get_text(strip=True),
                        'description': desc_elem.get_text(strip=True) if desc_elem else None,
                        'source': 'ahmia'
                    })
            
            # Fallback: extract any onion URLs found
            if not results:
                onion_urls = self._extract_onion_urls(resp.text)
                for url in onion_urls[:20]:
                    results.append({
                        'url': url,
                        'title': None,
                        'description': None,
                        'source': 'ahmia'
                    })
                    
        except Exception as e:
            console.print(f"[yellow]Ahmia search error: {e}[/yellow]")
        
        return results
    
    def search_torch(self, query: str) -> List[Dict]:
        """Search Torch search engine (onion only)."""
        results = []
        try:
            url = f"{self.engines['torch']['onion_url']}?P={requests.utils.quote(query)}"
            resp = self.session.get(url, timeout=60)
            
            onion_urls = self._extract_onion_urls(resp.text)
            for url in onion_urls[:30]:
                results.append({
                    'url': url,
                    'title': None,
                    'description': None,
                    'source': 'torch'
                })
                
        except Exception as e:
            console.print(f"[yellow]Torch search error: {e}[/yellow]")
        
        return results
    
    def search_haystak(self, query: str) -> List[Dict]:
        """Search Haystak search engine (onion only)."""
        results = []
        try:
            url = f"{self.engines['haystak']['onion_url']}?q={requests.utils.quote(query)}"
            resp = self.session.get(url, timeout=60)
            
            onion_urls = self._extract_onion_urls(resp.text)
            for url in onion_urls[:30]:
                results.append({
                    'url': url,
                    'title': None,
                    'description': None,
                    'source': 'haystak'
                })
                
        except Exception as e:
            console.print(f"[yellow]Haystak search error: {e}[/yellow]")
        
        return results
    
    def search_all(self, query: str, engines: List[str] = None) -> List[Dict]:
        """Search multiple engines and combine results."""
        if engines is None:
            engines = ['ahmia']  # Default to ahmia (most reliable)
        
        all_results = []
        seen_urls = set()
        
        engine_methods = {
            'ahmia': self.search_ahmia,
            'torch': self.search_torch,
            'haystak': self.search_haystak
        }
        
        for engine in engines:
            if engine in engine_methods:
                console.print(f"[cyan]Searching {engine}...[/cyan]")
                results = engine_methods[engine](query)
                
                for result in results:
                    url = result['url'].split('?')[0].rstrip('/')  # Normalize URL
                    if url not in seen_urls:
                        seen_urls.add(url)
                        all_results.append(result)
        
        return all_results


class OnionCrawler:
    """Advanced crawler for .onion sites."""
    
    def __init__(self, socks_proxy: str = "socks5h://127.0.0.1:9050", output_dir: Path = None):
        self.session = requests.Session()
        self.session.proxies = {
            'http': socks_proxy,
            'https': socks_proxy
        }
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'DNT': '1'
        })
        self.output_dir = output_dir or Path.home() / ".thorion" / "crawls"
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def _get_onion_version(self, url: str) -> int:
        """Determine onion address version (v2 or v3)."""
        parsed = urlparse(url)
        hostname = parsed.netloc.replace('.onion', '')
        return 3 if len(hostname) == 56 else 2
    
    def _extract_metadata(self, soup: BeautifulSoup, url: str) -> Dict[str, Any]:
        """Extract metadata from HTML content."""
        metadata = {
            'title': None,
            'description': None,
            'keywords': [],
            'language': None,
            'generator': None
        }
        
        # Title
        title_tag = soup.find('title')
        if title_tag:
            metadata['title'] = title_tag.get_text(strip=True)[:500]
        
        # Meta tags
        for meta in soup.find_all('meta'):
            name = meta.get('name', '').lower()
            content = meta.get('content', '')
            
            if name == 'description':
                metadata['description'] = content[:1000]
            elif name == 'keywords':
                metadata['keywords'] = [k.strip() for k in content.split(',')][:20]
            elif name == 'generator':
                metadata['generator'] = content
            elif meta.get('http-equiv', '').lower() == 'content-language':
                metadata['language'] = content
        
        # Language from html tag
        html_tag = soup.find('html')
        if html_tag and not metadata['language']:
            metadata['language'] = html_tag.get('lang')
        
        return metadata
    
    def _extract_links(self, soup: BeautifulSoup, base_url: str) -> Dict[str, List[str]]:
        """Extract and categorize links from HTML."""
        links = {
            'internal': [],
            'external_onion': [],
            'external_clearnet': []
        }
        
        parsed_base = urlparse(base_url)
        base_domain = parsed_base.netloc
        
        for a_tag in soup.find_all('a', href=True):
            href = a_tag['href']
            
            # Skip empty, javascript, and mailto links
            if not href or href.startswith(('#', 'javascript:', 'mailto:')):
                continue
            
            # Resolve relative URLs
            full_url = urljoin(base_url, href)
            parsed_url = urlparse(full_url)
            
            if '.onion' in parsed_url.netloc:
                if parsed_url.netloc == base_domain:
                    links['internal'].append(full_url)
                else:
                    links['external_onion'].append(full_url)
            elif parsed_url.scheme in ('http', 'https'):
                links['external_clearnet'].append(full_url)
        
        # Deduplicate
        for key in links:
            links[key] = list(set(links[key]))[:100]  # Limit to 100 per category
        
        return links
    
    def _extract_emails(self, text: str) -> List[str]:
        """Extract email addresses from text."""
        email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        emails = list(set(re.findall(email_pattern, text)))
        return emails[:50]  # Limit to 50 emails
    
    def _detect_technologies(self, soup: BeautifulSoup, headers: Dict) -> List[str]:
        """Detect technologies used by the site."""
        technologies = []
        
        # Server header
        server = headers.get('Server', '')
        if server:
            technologies.append(f"Server: {server}")
        
        # X-Powered-By
        powered_by = headers.get('X-Powered-By', '')
        if powered_by:
            technologies.append(f"Powered-By: {powered_by}")
        
        # Check for common frameworks
        html = str(soup)
        
        if 'wp-content' in html or 'wordpress' in html.lower():
            technologies.append('WordPress')
        if 'drupal' in html.lower():
            technologies.append('Drupal')
        if 'joomla' in html.lower():
            technologies.append('Joomla')
        if 'bootstrap' in html.lower():
            technologies.append('Bootstrap')
        if 'jquery' in html.lower():
            technologies.append('jQuery')
        if 'react' in html.lower() or 'data-reactroot' in html:
            technologies.append('React')
        if 'angular' in html.lower() or 'ng-' in html:
            technologies.append('Angular')
        if 'vue' in html.lower() or 'v-' in html:
            technologies.append('Vue.js')
        
        return technologies[:10]
    
    def _hash_content(self, content: str) -> str:
        """Generate SHA256 hash of content."""
        return hashlib.sha256(content.encode('utf-8', errors='ignore')).hexdigest()
    
    def scan_site(self, url: str, timeout: int = 30) -> OnionSite:
        """Scan a single .onion site and extract information."""
        if not url.startswith(('http://', 'https://')):
            url = f"http://{url}"
        
        site = OnionSite(
            url=url,
            onion_version=self._get_onion_version(url),
            last_checked=datetime.now().isoformat()
        )
        
        start_time = time.time()
        
        try:
            resp = self.session.get(url, timeout=timeout, allow_redirects=True)
            site.response_time = round(time.time() - start_time, 2)
            site.status_code = resp.status_code
            site.status = "online" if resp.status_code == 200 else f"error_{resp.status_code}"
            
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, 'html.parser')
                
                # Extract metadata
                metadata = self._extract_metadata(soup, url)
                site.title = metadata['title']
                site.description = metadata['description']
                site.keywords = metadata['keywords']
                site.language = metadata['language']
                
                # Extract links
                links = self._extract_links(soup, url)
                site.internal_links = links['internal']
                site.external_onion_links = links['external_onion']
                
                # Extract emails
                site.emails_found = self._extract_emails(resp.text)
                
                # Detect technologies
                site.technologies = self._detect_technologies(soup, dict(resp.headers))
                
                # Content hash
                site.content_hash = self._hash_content(resp.text)
        
        except requests.exceptions.Timeout:
            site.status = "timeout"
            site.response_time = timeout
        except requests.exceptions.ConnectionError as e:
            site.status = "connection_error"
        except Exception as e:
            site.status = f"error: {str(e)[:100]}"
        
        return site
    
    def crawl(self, start_url: str, max_pages: int = 50, max_depth: int = 2, 
              delay: float = 1.0) -> CrawlResult:
        """Crawl an .onion site starting from the given URL."""
        if not start_url.startswith(('http://', 'https://')):
            start_url = f"http://{start_url}"
        
        result = CrawlResult(base_url=start_url)
        start_time = time.time()
        
        visited = set()
        to_visit = [(start_url, 0)]  # (url, depth)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console
        ) as progress:
            task = progress.add_task(f"[cyan]Crawling {start_url}...", total=max_pages)
            
            while to_visit and result.pages_crawled < max_pages:
                url, depth = to_visit.pop(0)
                
                # Normalize URL
                url = url.split('#')[0].rstrip('/')
                
                if url in visited or depth > max_depth:
                    continue
                
                visited.add(url)
                progress.update(task, description=f"[cyan]Crawling: {url[:60]}...")
                
                site = self.scan_site(url)
                result.onion_sites.append(site)
                result.pages_crawled += 1
                result.emails.update(site.emails_found)
                
                # Add internal links to queue
                if depth < max_depth:
                    for link in site.internal_links:
                        if link not in visited:
                            to_visit.append((link, depth + 1))
                
                # Add external onion links to results
                result.total_links_found += len(site.external_onion_links)
                
                progress.advance(task)
                time.sleep(delay)
        
        result.completed_at = datetime.now().isoformat()
        result.duration_seconds = round(time.time() - start_time, 2)
        
        return result
    
    def bulk_scan(self, urls: List[str], max_workers: int = 5, 
                  timeout: int = 30) -> List[OnionSite]:
        """Scan multiple .onion sites concurrently."""
        results = []
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Scanning sites...", total=len(urls))
            
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_to_url = {
                    executor.submit(self.scan_site, url, timeout): url 
                    for url in urls
                }
                
                for future in as_completed(future_to_url):
                    url = future_to_url[future]
                    try:
                        site = future.result()
                        results.append(site)
                    except Exception as e:
                        results.append(OnionSite(
                            url=url,
                            status=f"error: {str(e)[:100]}",
                            last_checked=datetime.now().isoformat()
                        ))
                    progress.advance(task)
        
        return results
    
    def save_results(self, sites: List[OnionSite], filename: str = None) -> Path:
        """Save scan results to JSON file."""
        if filename is None:
            filename = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        filepath = self.output_dir / filename
        
        data = {
            'scan_date': datetime.now().isoformat(),
            'total_sites': len(sites),
            'online': len([s for s in sites if s.status == 'online']),
            'offline': len([s for s in sites if s.status != 'online']),
            'sites': [site.to_dict() for site in sites]
        }
        
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=list)
        
        return filepath


class ContentAnalyzer:
    """Analyze and categorize darkweb content."""
    
    # Content category patterns (simplified, extend as needed)
    CATEGORY_PATTERNS = {
        'marketplace': ['shop', 'market', 'store', 'vendor', 'product', 'buy', 'sell', 'price'],
        'forum': ['forum', 'board', 'discussion', 'thread', 'post', 'reply', 'member'],
        'financial': ['bitcoin', 'btc', 'crypto', 'wallet', 'payment', 'exchange', 'money'],
        'hosting': ['hosting', 'server', 'vps', 'domain', 'web host', 'email'],
        'social': ['social', 'chat', 'message', 'community', 'network'],
        'news': ['news', 'blog', 'article', 'report', 'journalism'],
        'search': ['search', 'index', 'directory', 'list', 'catalog'],
        'leak': ['leak', 'dump', 'breach', 'data', 'database'],
        'hacking': ['hack', 'exploit', 'vulnerability', 'malware', 'tool']
    }
    
    @classmethod
    def categorize(cls, site: OnionSite) -> str:
        """Categorize a site based on its content."""
        text = ' '.join([
            site.title or '',
            site.description or '',
            ' '.join(site.keywords)
        ]).lower()
        
        scores = {}
        for category, patterns in cls.CATEGORY_PATTERNS.items():
            score = sum(1 for pattern in patterns if pattern in text)
            if score > 0:
                scores[category] = score
        
        if scores:
            return max(scores, key=scores.get)
        return 'unknown'
    
    @classmethod
    def extract_indicators(cls, text: str) -> Dict[str, List[str]]:
        """Extract potential indicators of compromise (IOCs) from text."""
        indicators = {
            'bitcoin_addresses': [],
            'monero_addresses': [],
            'emails': [],
            'onion_urls': [],
            'ipv4_addresses': [],
            'md5_hashes': [],
            'sha256_hashes': []
        }
        
        # Bitcoin addresses (simplified pattern)
        btc_pattern = r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'
        indicators['bitcoin_addresses'] = list(set(re.findall(btc_pattern, text)))[:20]
        
        # Monero addresses
        xmr_pattern = r'\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b'
        indicators['monero_addresses'] = list(set(re.findall(xmr_pattern, text)))[:10]
        
        # Emails
        email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        indicators['emails'] = list(set(re.findall(email_pattern, text)))[:50]
        
        # Onion URLs
        onion_pattern = r'[a-z2-7]{16,56}\.onion'
        indicators['onion_urls'] = list(set(re.findall(onion_pattern, text, re.IGNORECASE)))[:30]
        
        # IPv4 addresses
        ipv4_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
        indicators['ipv4_addresses'] = list(set(re.findall(ipv4_pattern, text)))[:20]
        
        # MD5 hashes
        md5_pattern = r'\b[a-fA-F0-9]{32}\b'
        indicators['md5_hashes'] = list(set(re.findall(md5_pattern, text)))[:20]
        
        # SHA256 hashes
        sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
        indicators['sha256_hashes'] = list(set(re.findall(sha256_pattern, text)))[:20]
        
        return indicators


def display_site_info(site: OnionSite):
    """Display site information in a formatted table."""
    table = Table(title=f"Site Analysis: {site.url[:70]}", show_header=False)
    table.add_column("Property", style="cyan", width=20)
    table.add_column("Value", style="white")
    
    status_color = "green" if site.status == "online" else "red"
    table.add_row("Status", f"[{status_color}]{site.status}[/{status_color}]")
    table.add_row("Status Code", str(site.status_code or "N/A"))
    table.add_row("Response Time", f"{site.response_time}s" if site.response_time else "N/A")
    table.add_row("Onion Version", f"v{site.onion_version}")
    table.add_row("Title", (site.title or "N/A")[:60])
    table.add_row("Description", (site.description or "N/A")[:100])
    table.add_row("Language", site.language or "N/A")
    table.add_row("Category", site.category or "N/A")
    table.add_row("Internal Links", str(len(site.internal_links)))
    table.add_row("External Onion Links", str(len(site.external_onion_links)))
    table.add_row("Emails Found", str(len(site.emails_found)))
    table.add_row("Technologies", ", ".join(site.technologies[:5]) or "N/A")
    table.add_row("Last Checked", site.last_checked or "N/A")
    
    console.print(table)


def display_crawl_results(result: CrawlResult):
    """Display crawl results summary."""
    console.print("\n[bold cyan]═══ Crawl Results ═══[/bold cyan]")
    
    summary_table = Table(title="Crawl Summary", show_header=False)
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", style="white")
    
    online_count = len([s for s in result.onion_sites if s.status == "online"])
    
    summary_table.add_row("Base URL", result.base_url)
    summary_table.add_row("Pages Crawled", str(result.pages_crawled))
    summary_table.add_row("Online Pages", f"[green]{online_count}[/green]")
    summary_table.add_row("Offline/Error Pages", f"[red]{result.pages_crawled - online_count}[/red]")
    summary_table.add_row("Unique Emails Found", str(len(result.emails)))
    summary_table.add_row("External Onion Links", str(result.total_links_found))
    summary_table.add_row("Duration", f"{result.duration_seconds}s")
    
    console.print(summary_table)
    
    # Show discovered onion sites
    if result.onion_sites:
        sites_table = Table(title="Discovered Pages")
        sites_table.add_column("#", style="dim", width=4)
        sites_table.add_column("URL", style="cyan", max_width=50)
        sites_table.add_column("Status", width=10)
        sites_table.add_column("Title", max_width=30)
        
        for i, site in enumerate(result.onion_sites[:20], 1):
            status_color = "green" if site.status == "online" else "red"
            sites_table.add_row(
                str(i),
                site.url[:50],
                f"[{status_color}]{site.status}[/{status_color}]",
                (site.title or "N/A")[:30]
            )
        
        console.print(sites_table)


# Example usage when run directly
if __name__ == "__main__":
    console.print("[bold cyan]Thorion OSINT Module Test[/bold cyan]")
    
    # Test search
    search_engine = DarkwebSearchEngine()
    console.print("\n[cyan]Testing Ahmia search...[/cyan]")
    results = search_engine.search_ahmia("security")
    console.print(f"Found {len(results)} results")
    
    # Test crawler
    crawler = OnionCrawler()
    console.print("\n[cyan]Testing site scan...[/cyan]")
    site = crawler.scan_site("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion")
    display_site_info(site)
