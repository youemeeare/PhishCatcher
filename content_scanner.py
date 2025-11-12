"""
PhishCatcher - Content Scanner Module
Fetches and analyzes webpage content for phishing indicators
"""

import re
import requests
from bs4 import BeautifulSoup
from typing import Dict, List, Tuple


class ContentScanner:
    """Scans webpage content for phishing indicators"""
    
    def __init__(self):
        self.suspicious_form_actions = ['login', 'signin', 'verify', 'update', 'confirm']
        self.brand_keywords = ['paypal', 'amazon', 'microsoft', 'apple', 'google', 'bank']
        
    def scan_url_content(self, url: str) -> Tuple[float, List[str]]:
        """
        Fetch and analyze webpage content
        
        Args:
            url: URL to scan
            
        Returns:
            Tuple of (phishing_score, list of indicators)
        """
        score = 0.0
        indicators = []
        
        try:
            # Fetch page with timeout
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            response = requests.get(url, headers=headers, timeout=10, allow_redirects=True)
            html = response.text
            soup = BeautifulSoup(html, 'html.parser')
            
            # Check 1: Login forms
            form_score, form_indicators = self._check_login_forms(soup, url)
            score += form_score
            indicators.extend(form_indicators)
            
            # Check 2: Suspicious JavaScript
            js_score, js_indicators = self._check_suspicious_js(soup)
            score += js_score
            indicators.extend(js_indicators)
            
            # Check 3: External resources
            ext_score, ext_indicators = self._check_external_resources(soup, url)
            score += ext_score
            indicators.extend(ext_indicators)
            
            # Check 4: Hidden elements
            hidden_score, hidden_indicators = self._check_hidden_elements(soup)
            score += hidden_score
            indicators.extend(hidden_indicators)
            
            # Check 5: Favicon mismatch
            favicon_score, favicon_indicators = self._check_favicon(soup, url)
            score += favicon_score
            indicators.extend(favicon_indicators)
            
            # Check 6: Missing security indicators
            security_score, security_indicators = self._check_security_indicators(soup)
            score += security_score
            indicators.extend(security_indicators)
            
            # Check 7: Copyright and footer
            footer_score, footer_indicators = self._check_footer(soup)
            score += footer_score
            indicators.extend(footer_indicators)
            
        except requests.Timeout:
            indicators.append("Page request timed out (possible slow server)")
            score += 5
        except requests.RequestException as e:
            indicators.append(f"Failed to fetch page content: {str(e)[:50]}")
        
        return min(score, 100.0), indicators
    
    def _check_login_forms(self, soup: BeautifulSoup, url: str) -> Tuple[float, List[str]]:
        """Check for suspicious login forms"""
        score = 0.0
        indicators = []
        
        forms = soup.find_all('form')
        
        for form in forms:
            # Check for password inputs
            password_inputs = form.find_all('input', {'type': 'password'})
            
            if password_inputs:
                # Check form action
                action = form.get('action', '').lower()
                
                # External form submission
                if action.startswith('http') and url not in action:
                    score += 30
                    indicators.append(f"Login form submits to external domain: {action[:50]}")
                
                # Missing action or suspicious action
                if not action or any(keyword in action for keyword in self.suspicious_form_actions):
                    score += 10
                    indicators.append("Suspicious login form detected")
                
                # Check for missing HTTPS on login
                if not url.startswith('https'):
                    score += 25
                    indicators.append("Login form on non-HTTPS page (credentials at risk)")
        
        return score, indicators
    
    def _check_suspicious_js(self, soup: BeautifulSoup) -> Tuple[float, List[str]]:
        """Check for suspicious JavaScript patterns"""
        score = 0.0
        indicators = []
        
        scripts = soup.find_all('script')
        
        suspicious_patterns = {
            r'document\.write': 'Dynamic content injection detected',
            r'eval\(': 'JavaScript eval() function found (code obfuscation)',
            r'fromCharCode': 'Character encoding obfuscation detected',
            r'window\.location\s*=': 'JavaScript redirect detected',
            r'XMLHttpRequest': 'AJAX request to external server',
        }
        
        for script in scripts:
            script_text = script.string if script.string else ''
            
            for pattern, message in suspicious_patterns.items():
                if re.search(pattern, script_text, re.IGNORECASE):
                    score += 8
                    indicators.append(message)
                    break  # Only count once per script
        
        return score, indicators
    
    def _check_external_resources(self, soup: BeautifulSoup, url: str) -> Tuple[float, List[str]]:
        """Check for resources loaded from external domains"""
        score = 0.0
        indicators = []
        
        from urllib.parse import urlparse
        main_domain = urlparse(url).netloc
        
        # Check images
        images = soup.find_all('img', src=True)
        external_images = 0
        
        for img in images:
            src = img['src']
            if src.startswith('http') and main_domain not in src:
                external_images += 1
        
        if external_images > 10:
            score += 15
            indicators.append(f"Many images loaded from external domains ({external_images} found)")
        
        # Check for brand logos from external sources
        for brand in self.brand_keywords:
            brand_imgs = soup.find_all('img', src=re.compile(brand, re.IGNORECASE))
            for img in brand_imgs:
                src = img.get('src', '')
                if src.startswith('http') and main_domain not in src:
                    score += 20
                    indicators.append(f"Brand logo ({brand}) loaded from external source")
                    break
        
        return score, indicators
    
    def _check_hidden_elements(self, soup: BeautifulSoup) -> Tuple[float, List[str]]:
        """Check for hidden form fields or elements"""
        score = 0.0
        indicators = []
        
        # Hidden inputs
        hidden_inputs = soup.find_all('input', {'type': 'hidden'})
        
        if len(hidden_inputs) > 5:
            score += 10
            indicators.append(f"Multiple hidden form fields ({len(hidden_inputs)} found)")
        
        # Elements with display:none or visibility:hidden
        hidden_elements = soup.find_all(style=re.compile(r'display\s*:\s*none|visibility\s*:\s*hidden', re.IGNORECASE))
        
        if len(hidden_elements) > 10:
            score += 5
            indicators.append("Many hidden elements detected")
        
        return score, indicators
    
    def _check_favicon(self, soup: BeautifulSoup, url: str) -> Tuple[float, List[str]]:
        """Check if favicon is from a different domain"""
        score = 0.0
        indicators = []
        
        from urllib.parse import urlparse
        main_domain = urlparse(url).netloc
        
        # Find favicon link
        favicon = soup.find('link', rel=re.compile('icon', re.IGNORECASE))
        
        if favicon and favicon.get('href'):
            href = favicon['href']
            if href.startswith('http') and main_domain not in href:
                score += 15
                indicators.append("Favicon loaded from external domain")
        
        return score, indicators
    
    def _check_security_indicators(self, soup: BeautifulSoup) -> Tuple[float, List[str]]:
        """Check for missing security/trust indicators"""
        score = 0.0
        indicators = []
        
        text_content = soup.get_text().lower()
        
        # Check for privacy policy link
        privacy_links = soup.find_all('a', href=re.compile('privacy', re.IGNORECASE))
        if not privacy_links:
            score += 5
            indicators.append("No privacy policy link found")
        
        # Check for terms of service
        terms_links = soup.find_all('a', href=re.compile('terms', re.IGNORECASE))
        if not terms_links:
            score += 5
            indicators.append("No terms of service link found")
        
        # Check for contact information
        if 'contact' not in text_content and 'email' not in text_content:
            score += 8
            indicators.append("No contact information found")
        
        return score, indicators
    
    def _check_footer(self, soup: BeautifulSoup) -> Tuple[float, List[str]]:
        """Check for proper footer with copyright"""
        score = 0.0
        indicators = []
        
        footer = soup.find('footer')
        
        if not footer:
            score += 5
            indicators.append("No footer element found")
        else:
            footer_text = footer.get_text().lower()
            
            # Check for copyright
            if '©' not in footer_text and 'copyright' not in footer_text:
                score += 8
                indicators.append("No copyright notice in footer")
        
        return score, indicators
    
    def extract_page_features(self, url: str) -> Dict:
        """
        Extract features from webpage for ML model
        
        Returns:
            Dictionary of features
        """
        features = {
            'num_forms': 0,
            'num_password_fields': 0,
            'num_links': 0,
            'num_images': 0,
            'num_scripts': 0,
            'has_favicon': 0,
            'has_footer': 0,
            'external_resources': 0,
        }
        
        try:
            headers = {'User-Agent': 'Mozilla/5.0'}
            response = requests.get(url, headers=headers, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            features['num_forms'] = len(soup.find_all('form'))
            features['num_password_fields'] = len(soup.find_all('input', {'type': 'password'}))
            features['num_links'] = len(soup.find_all('a'))
            features['num_images'] = len(soup.find_all('img'))
            features['num_scripts'] = len(soup.find_all('script'))
            features['has_favicon'] = int(soup.find('link', rel=re.compile('icon', re.IGNORECASE)) is not None)
            features['has_footer'] = int(soup.find('footer') is not None)
            
            # Count external resources
            from urllib.parse import urlparse
            main_domain = urlparse(url).netloc
            
            for img in soup.find_all('img', src=True):
                if img['src'].startswith('http') and main_domain not in img['src']:
                    features['external_resources'] += 1
                    
        except Exception:
            pass
        
        return features