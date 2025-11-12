"""
PhishCatcher - Email Analyzer Module
Extracts and validates email headers, SPF/DKIM, reply-to mismatches
"""

import email
import re
from email import policy
from email.parser import BytesParser
from typing import Dict, List, Tuple


class EmailAnalyzer:
    """Analyzes email files for phishing indicators"""
    
    def __init__(self):
        self.suspicious_keywords = [
            'urgent', 'verify', 'suspended', 'locked', 'unusual activity',
            'confirm your account', 'click here immediately', 'prize',
            'congratulations', 'winner', 'tax refund', 'inherit'
        ]
    
    def parse_email(self, email_path: str) -> Dict:
        """
        Parse .eml file and extract headers
        
        Args:
            email_path: Path to .eml file
            
        Returns:
            Dictionary with email metadata
        """
        try:
            with open(email_path, 'rb') as f:
                msg = BytesParser(policy=policy.default).parse(f)
            
            return {
                'from': msg.get('From', ''),
                'to': msg.get('To', ''),
                'subject': msg.get('Subject', ''),
                'reply_to': msg.get('Reply-To', ''),
                'return_path': msg.get('Return-Path', ''),
                'date': msg.get('Date', ''),
                'received': msg.get_all('Received', []),
                'spf': self._extract_spf(msg),
                'dkim': self._extract_dkim(msg),
                'body': self._get_body(msg)
            }
        except Exception as e:
            return {'error': f'Failed to parse email: {str(e)}'}
    
    def _extract_spf(self, msg) -> str:
        """Extract SPF authentication result"""
        auth_results = msg.get('Authentication-Results', '')
        spf_match = re.search(r'spf=(\w+)', auth_results, re.IGNORECASE)
        return spf_match.group(1) if spf_match else 'none'
    
    def _extract_dkim(self, msg) -> str:
        """Extract DKIM authentication result"""
        auth_results = msg.get('Authentication-Results', '')
        dkim_match = re.search(r'dkim=(\w+)', auth_results, re.IGNORECASE)
        return dkim_match.group(1) if dkim_match else 'none'
    
    def _get_body(self, msg) -> str:
        """Extract email body text"""
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    body += part.get_payload(decode=True).decode('utf-8', errors='ignore')
        else:
            body = msg.get_payload(decode=True).decode('utf-8', errors='ignore')
        return body
    
    def analyze_email(self, email_data: Dict) -> Tuple[float, List[str]]:
        """
        Analyze email for phishing indicators
        
        Args:
            email_data: Parsed email dictionary
            
        Returns:
            Tuple of (phishing_score, list of indicators)
        """
        if 'error' in email_data:
            return 0.0, [email_data['error']]
        
        score = 0.0
        indicators = []
        
        # Check SPF/DKIM failures
        if email_data['spf'].lower() in ['fail', 'softfail']:
            score += 25
            indicators.append(f"SPF check failed: {email_data['spf']}")
        
        if email_data['dkim'].lower() == 'fail':
            score += 20
            indicators.append("DKIM signature validation failed")
        
        # Check reply-to mismatch
        from_addr = self._extract_email(email_data['from'])
        reply_to = self._extract_email(email_data['reply_to'])
        
        if reply_to and from_addr != reply_to:
            # Check if domains differ
            from_domain = from_addr.split('@')[-1] if '@' in from_addr else ''
            reply_domain = reply_to.split('@')[-1] if '@' in reply_to else ''
            
            if from_domain != reply_domain:
                score += 30
                indicators.append(f"Reply-To domain mismatch: {from_domain} vs {reply_domain}")
        
        # Check for suspicious keywords in subject
        subject = email_data['subject'].lower()
        suspicious_found = [kw for kw in self.suspicious_keywords if kw in subject]
        if suspicious_found:
            score += 15
            indicators.append(f"Suspicious subject keywords: {', '.join(suspicious_found)}")
        
        # Check for suspicious keywords in body
        body = email_data['body'].lower()
        body_keywords = [kw for kw in self.suspicious_keywords if kw in body]
        if len(body_keywords) >= 3:
            score += 10
            indicators.append(f"Multiple urgent keywords in body ({len(body_keywords)} found)")
        
        # Check for URLs in body
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', body)
        if urls:
            # Check for IP-based URLs
            ip_urls = [url for url in urls if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url)]
            if ip_urls:
                score += 20
                indicators.append(f"Email contains IP-based URLs: {len(ip_urls)} found")
        
        # Check for mismatched display names
        if '<' in email_data['from'] and '>' in email_data['from']:
            display_name = email_data['from'].split('<')[0].strip()
            actual_email = self._extract_email(email_data['from'])
            
            # Check if display name looks like a brand but email doesn't match
            brands = ['paypal', 'amazon', 'microsoft', 'apple', 'google', 'bank']
            display_lower = display_name.lower()
            
            for brand in brands:
                if brand in display_lower and brand not in actual_email.lower():
                    score += 25
                    indicators.append(f"Spoofed sender: Display name suggests '{brand}' but email is '{actual_email}'")
                    break
        
        return min(score, 100.0), indicators
    
    def _extract_email(self, email_str: str) -> str:
        """Extract email address from string like 'Name <email@example.com>'"""
        match = re.search(r'<(.+?)>', email_str)
        if match:
            return match.group(1)
        # If no angle brackets, assume the whole string is the email
        return email_str.strip()