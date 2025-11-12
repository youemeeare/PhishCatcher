"""
PhishCatcher - URL Analyzer Module
Performs rule-based checks on URLs for phishing indicators
"""

import re
import socket
import ssl
import requests
from datetime import datetime
from typing import Dict, List, Tuple
from urllib.parse import urlparse
import whois


class URLAnalyzer:
    """Analyzes URLs for phishing indicators using rule-based checks"""
    
    def __init__(self):
        self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        self.legitimate_domains = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com']
        
    def analyze_url(self, url: str) -> Tuple[float, List[str]]:
        """
        Main analysis function that runs all checks
        
        Args:
            url: URL to analyze
            
        Returns:
            Tuple of (phishing_score, list of indicators)
        """
        score = 0.0
        indicators = []
        
        # Parse URL
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Check 1: IP-based URL
        if self._is_ip_address(domain):
            score += 30
            indicators.append("URL uses IP address instead of domain name")
        
        # Check 2: Long URL
        if len(url) > 75:
            score += 10
            indicators.append(f"Unusually long URL ({len(url)} characters)")
        
        # Check 3: Multiple subdomains
        subdomain_count = domain.count('.')
        if subdomain_count > 3:
            score += 15
            indicators.append(f"Excessive subdomains ({subdomain_count} dots in domain)")
        
        # Check 4: Hyphens in domain
        if '-' in domain:
            hyphen_count = domain.count('-')
            if hyphen_count > 2:
                score += 20
                indicators.append(f"Multiple hyphens in domain ({hyphen_count} found)")
            else:
                score += 10
                indicators.append("Domain contains hyphens")
        
        # Check 5: @ symbol in URL
        if '@' in url:
            score += 25
            indicators.append("URL contains @ symbol (potential obfuscation)")
        
        # Check 6: Suspicious TLD
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                score += 20
                indicators.append(f"Suspicious top-level domain: {tld}")
                break
        
        # Check 7: Brand name imitation
        brand_score, brand_indicators = self._check_brand_imitation(domain)
        score += brand_score
        indicators.extend(brand_indicators)
        
        # Check 8: HTTPS and SSL validation
        if parsed.scheme == 'http':
            score += 15
            indicators.append("No HTTPS encryption")
        elif parsed.scheme == 'https':
            ssl_score, ssl_indicators = self._check_ssl(domain)
            score += ssl_score
            indicators.extend(ssl_indicators)
        
        # Check 9: Domain age (requires whois lookup)
        age_score, age_indicators = self._check_domain_age(domain)
        score += age_score
        indicators.extend(age_indicators)
        
        # Check 10: Redirect chains
        redirect_score, redirect_indicators = self._check_redirects(url)
        score += redirect_score
        indicators.extend(redirect_indicators)
        
        # Check 11: Port number in URL
        if parsed.port and parsed.port not in [80, 443]:
            score += 15
            indicators.append(f"Unusual port number: {parsed.port}")
        
        return min(score, 100.0), indicators
    
    def _is_ip_address(self, domain: str) -> bool:
        """Check if domain is an IP address"""
        # Remove port if present
        domain = domain.split(':')[0]
        ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
        return bool(ip_pattern.match(domain))
    
    def _check_brand_imitation(self, domain: str) -> Tuple[float, List[str]]:
        """Check if domain tries to imitate legitimate brands"""
        score = 0.0
        indicators = []
        
        brands = {
            'paypal': ['paypal.com'],
            'amazon': ['amazon.com'],
            'microsoft': ['microsoft.com'],
            'apple': ['apple.com'],
            'google': ['google.com'],
            'facebook': ['facebook.com'],
            'netflix': ['netflix.com'],
            'linkedin': ['linkedin.com']
        }
        
        domain_lower = domain.lower()
        
        for brand, legitimate in brands.items():
            if brand in domain_lower and not any(legit in domain_lower for legit in legitimate):
                score += 30
                indicators.append(f"Domain impersonates '{brand}' but is not legitimate")
                break
        
        return score, indicators
    
    def _check_ssl(self, domain: str) -> Tuple[float, List[str]]:
        """Check SSL certificate validity"""
        score = 0.0
        indicators = []
        
        try:
            # Remove port if present
            hostname = domain.split(':')[0]
            context = ssl.create_default_context()
            
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check if self-signed
                    issuer = dict(x[0] for x in cert['issuer'])
                    subject = dict(x[0] for x in cert['subject'])
                    
                    if issuer.get('organizationName') == subject.get('organizationName'):
                        score += 25
                        indicators.append("Self-signed SSL certificate detected")
                    
                    # Check certificate expiry
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_until_expiry = (not_after - datetime.now()).days
                    
                    if days_until_expiry < 30:
                        score += 15
                        indicators.append(f"SSL certificate expires soon ({days_until_expiry} days)")
                    
        except ssl.SSLError:
            score += 30
            indicators.append("Invalid or untrusted SSL certificate")
        except (socket.timeout, socket.gaierror, ConnectionRefusedError):
            indicators.append("Could not verify SSL certificate (connection failed)")
        except Exception as e:
            indicators.append(f"SSL check failed: {str(e)[:50]}")
        
        return score, indicators
    
    def _check_domain_age(self, domain: str) -> Tuple[float, List[str]]:
        """Check domain registration age"""
        score = 0.0
        indicators = []
        
        try:
            # Remove port and subdomain for whois lookup
            hostname = domain.split(':')[0]
            parts = hostname.split('.')
            if len(parts) > 2:
                hostname = '.'.join(parts[-2:])
            
            w = whois.whois(hostname)
            
            if w.creation_date:
                creation = w.creation_date
                if isinstance(creation, list):
                    creation = creation[0]
                
                age_days = (datetime.now() - creation).days
                
                if age_days < 30:
                    score += 30
                    indicators.append(f"Very new domain (registered {age_days} days ago)")
                elif age_days < 180:
                    score += 15
                    indicators.append(f"Recently registered domain ({age_days} days old)")
                    
        except Exception:
            # Whois lookup can fail for various reasons, don't penalize
            pass
        
        return score, indicators
    
    def _check_redirects(self, url: str) -> Tuple[float, List[str]]:
        """Check for suspicious redirect chains"""
        score = 0.0
        indicators = []
        
        try:
            response = requests.get(url, allow_redirects=True, timeout=5)
            
            if len(response.history) > 0:
                redirect_count = len(response.history)
                if redirect_count > 3:
                    score += 20
                    indicators.append(f"Multiple redirects detected ({redirect_count} hops)")
                elif redirect_count > 1:
                    score += 10
                    indicators.append(f"URL redirects {redirect_count} times")
                
                # Check if redirects to different domain
                final_domain = urlparse(response.url).netloc
                original_domain = urlparse(url).netloc
                
                if final_domain != original_domain:
                    score += 15
                    indicators.append(f"Redirects to different domain: {final_domain}")
                    
        except requests.RequestException:
            # Can't check redirects, don't penalize
            pass
        
        return score, indicators
    
    def extract_features(self, url: str) -> Dict:
        """
        Extract numerical features for ML model
        
        Returns:
            Dictionary of features
        """
        parsed = urlparse(url)
        domain = parsed.netloc.split(':')[0]
        
        features = {
            'url_length': len(url),
            'domain_length': len(domain),
            'num_dots': domain.count('.'),
            'num_hyphens': domain.count('-'),
            'num_underscores': domain.count('_'),
            'num_slashes': url.count('/'),
            'num_at': url.count('@'),
            'num_digits': sum(c.isdigit() for c in url),
            'has_ip': int(self._is_ip_address(domain)),
            'is_https': int(parsed.scheme == 'https'),
            'has_suspicious_tld': int(any(domain.endswith(tld) for tld in self.suspicious_tlds)),
        }
        
        return features