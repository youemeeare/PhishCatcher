"""
PhishCatcher - Main Integration Module
Orchestrates all analysis modules and generates final results
"""

import os
from typing import Dict, Tuple, List
from email_analyzer import EmailAnalyzer
from url_analyzer import URLAnalyzer
from content_scanner import ContentScanner
from ml_model import PhishingMLModel
from report_generator import ReportGenerator


class PhishCatcher:
    """Main orchestration class for phishing detection"""
    
    def __init__(self):
        self.email_analyzer = EmailAnalyzer()
        self.url_analyzer = URLAnalyzer()
        self.content_scanner = ContentScanner()
        self.ml_model = PhishingMLModel()
        self.report_generator = ReportGenerator()
        
        print("✓ PhishCatcher initialized")
    
    def analyze_url(self, url: str, generate_report: bool = False) -> Dict:
        """
        Analyze a URL for phishing indicators
        
        Args:
            url: URL to analyze
            generate_report: Whether to generate PDF report
            
        Returns:
            Dictionary with analysis results
        """
        print(f"\n{'='*60}")
        print(f"Analyzing URL: {url}")
        print(f"{'='*60}\n")
        
        all_indicators = []
        module_scores = {}
        
        # 1. URL Analysis
        print("→ Running URL structure analysis...")
        url_score, url_indicators = self.url_analyzer.analyze_url(url)
        module_scores['URL Structure'] = url_score
        all_indicators.extend(url_indicators)
        print(f"  URL Score: {url_score:.1f}%")
        
        # 2. Content Scanning
        print("→ Scanning webpage content...")
        content_score, content_indicators = self.content_scanner.scan_url_content(url)
        module_scores['Content Analysis'] = content_score
        all_indicators.extend(content_indicators)
        print(f"  Content Score: {content_score:.1f}%")
        
        # 3. ML Prediction
        print("→ Running ML prediction...")
        url_features = self.url_analyzer.extract_features(url)
        content_features = self.content_scanner.extract_page_features(url)
        
        # Combine features
        ml_features = {**url_features, **content_features}
        ml_prob, ml_class = self.ml_model.predict(ml_features)
        ml_score = ml_prob * 100
        module_scores['ML Model'] = ml_score
        print(f"  ML Score: {ml_score:.1f}%")
        
        # Calculate weighted final score
        weights = {
            'URL Structure': 0.35,
            'Content Analysis': 0.30,
            'ML Model': 0.35
        }
        
        final_score = sum(module_scores[module] * weights[module] for module in weights.keys())
        
        # Compile results
        results = {
            'target': url,
            'type': 'URL Analysis',
            'phishing_probability': final_score,
            'risk_level': self._get_risk_level(final_score),
            'ml_prediction': 'Phishing' if ml_class == 1 else 'Legitimate',
            'indicators': all_indicators,
            'module_scores': module_scores,
            'timestamp': self._get_timestamp()
        }
        
        # Print summary
        self._print_summary(results)
        
        # Generate report if requested
        if generate_report:
            report_path = self.report_generator.generate_report(results)
            results['report_path'] = report_path
            print(f"\n✓ PDF report generated: {report_path}")
        
        return results
    
    def analyze_email(self, email_path: str, generate_report: bool = False) -> Dict:
        """
        Analyze an email file for phishing indicators
        
        Args:
            email_path: Path to .eml file
            generate_report: Whether to generate PDF report
            
        Returns:
            Dictionary with analysis results
        """
        print(f"\n{'='*60}")
        print(f"Analyzing Email: {email_path}")
        print(f"{'='*60}\n")
        
        all_indicators = []
        module_scores = {}
        
        # 1. Parse and analyze email
        print("→ Parsing email headers and body...")
        email_data = self.email_analyzer.parse_email(email_path)
        
        if 'error' in email_data:
            return {'error': email_data['error']}
        
        email_score, email_indicators = self.email_analyzer.analyze_email(email_data)
        module_scores['Email Headers'] = email_score
        all_indicators.extend(email_indicators)
        print(f"  Email Score: {email_score:.1f}%")
        
        # 2. Extract and analyze URLs from email body
        import re
        body = email_data.get('body', '')
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', body)
        
        url_scores = []
        if urls:
            print(f"→ Found {len(urls)} URL(s) in email, analyzing...")
            for i, url in enumerate(urls[:3], 1):  # Analyze up to 3 URLs
                print(f"  Analyzing URL {i}: {url[:50]}...")
                url_score, url_indicators = self.url_analyzer.analyze_url(url)
                url_scores.append(url_score)
                all_indicators.extend([f"URL {i}: {ind}" for ind in url_indicators])
            
            avg_url_score = sum(url_scores) / len(url_scores)
            module_scores['Embedded URLs'] = avg_url_score
            print(f"  Average URL Score: {avg_url_score:.1f}%")
        else:
            module_scores['Embedded URLs'] = 0
            print("  No URLs found in email")
        
        # Calculate final score
        if urls:
            weights = {'Email Headers': 0.4, 'Embedded URLs': 0.6}
            final_score = sum(module_scores[module] * weights[module] for module in weights.keys())
        else:
            final_score = email_score
        
        # Compile results
        results = {
            'target': email_path,
            'type': 'Email Analysis',
            'from': email_data.get('from', 'N/A'),
            'subject': email_data.get('subject', 'N/A'),
            'phishing_probability': final_score,
            'risk_level': self._get_risk_level(final_score),
            'indicators': all_indicators,
            'module_scores': module_scores,
            'embedded_urls': urls[:5] if urls else [],
            'timestamp': self._get_timestamp()
        }
        
        # Print summary
        self._print_summary(results)
        
        # Generate report if requested
        if generate_report:
            report_path = self.report_generator.generate_report(results)
            results['report_path'] = report_path
            print(f"\n✓ PDF report generated: {report_path}")
        
        return results
    
    def _get_risk_level(self, probability: float) -> str:
        """Determine risk level from probability"""
        if probability >= 75:
            return "CRITICAL"
        elif probability >= 50:
            return "HIGH"
        elif probability >= 25:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_timestamp(self) -> str:
        """Get current timestamp"""
        from datetime import datetime
        return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    def _print_summary(self, results: Dict):
        """Print analysis summary to console"""
        print(f"\n{'='*60}")
        print("ANALYSIS SUMMARY")
        print(f"{'='*60}")
        print(f"Target: {results['target']}")
        print(f"Phishing Probability: {results['phishing_probability']:.1f}%")
        print(f"Risk Level: {results['risk_level']}")
        
        if results.get('ml_prediction'):
            print(f"ML Prediction: {results['ml_prediction']}")
        
        print(f"\nIndicators Found: {len(results['indicators'])}")
        for i, indicator in enumerate(results['indicators'][:10], 1):
            print(f"  {i}. {indicator}")
        
        if len(results['indicators']) > 10:
            print(f"  ... and {len(results['indicators']) - 10} more")
        
        print(f"\nRecommendation: {self._get_recommendation(results['phishing_probability'])}")
        print(f"{'='*60}\n")
    
    def _get_recommendation(self, probability: float) -> str:
        """Get action recommendation based on probability"""
        if probability >= 75:
            return "BLOCK IMMEDIATELY - High risk of phishing"
        elif probability >= 50:
            return "BLOCK - Likely phishing attempt"
        elif probability >= 25:
            return "CAUTION - Investigate before proceeding"
        else:
            return "PROCEED WITH CAUTION - Low risk detected"


def main():
    """Main entry point for command-line usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='PhishCatcher - Intelligent Phishing Detection')
    parser.add_argument('target', help='URL or email file path to analyze')
    parser.add_argument('--type', choices=['url', 'email'], help='Analysis type (auto-detected if not specified)')
    parser.add_argument('--report', action='store_true', help='Generate PDF report')
    
    args = parser.parse_args()
    
    # Initialize PhishCatcher
    catcher = PhishCatcher()
    
    # Determine analysis type
    if args.type == 'email' or args.target.endswith('.eml'):
        results = catcher.analyze_email(args.target, generate_report=args.report)
    else:
        results = catcher.analyze_url(args.target, generate_report=args.report)
    
    return results


if __name__ == "__main__":
    # Example usage
    print("PhishCatcher - Intelligent Phishing Detection Suite")
    print("=" * 60)
    
    # Example 1: Analyze a suspicious URL
    catcher = PhishCatcher()
    
    print("\n[Example 1] Analyzing suspicious URL...")
    url_result = catcher.analyze_url(
        "http://paypal-secure-login-verify.tk/signin",
        generate_report=True
    )
    
    # Example 2: Analyze email file (if exists)
    import os
    if os.path.exists('test_samples/phishing_email.eml'):
        print("\n[Example 2] Analyzing email file...")
        email_result = catcher.analyze_email(
            'test_samples/phishing_email.eml',
            generate_report=True
        )
    
    print("\n✓ PhishCatcher analysis complete!")