# 🚀 PhishCatcher Quick Start Guide

Get up and running with PhishCatcher in 5 minutes!

## 📦 Installation

### Step 1: Set Up Environment

```bash
# Create project directory
mkdir PhishCatcher
cd PhishCatcher

# Create virtual environment (recommended)
python -m venv venv

# Activate virtual environment
# On Windows:
venv\Scripts\activate
# On macOS/Linux:
source venv/bin/activate
```

### Step 2: Install Dependencies

```bash
# Install required packages
pip install requests beautifulsoup4 python-whois dnspython
pip install scikit-learn numpy pandas
pip install streamlit plotly
pip install reportlab
```

Or use the requirements file:
```bash
pip install -r requirements.txt
```

### Step 3: Run Setup Script

```bash
python setup_and_run.py
```

This will:
- ✅ Create necessary directories
- ✅ Check all dependencies
- ✅ Train the ML model
- ✅ Create sample test files
- ✅ Run a demo analysis

## 🎯 Usage Examples

### 1. Interactive Dashboard (Recommended)

```bash
streamlit run app.py
```

Then open http://localhost:8501 in your browser.

**Features:**
- Real-time URL analysis
- Email file upload and analysis
- Visual risk indicators
- PDF report generation
- Analysis history tracking

### 2. Command Line

**Analyze a URL:**
```bash
python main.py "http://suspicious-site.com" --type url --report
```

**Analyze an email:**
```bash
python main.py test_samples/phishing_email.eml --type email --report
```

**Options:**
- `--type url|email` - Specify analysis type (auto-detected if omitted)
- `--report` - Generate PDF report

### 3. Python API

```python
from main import PhishCatcher

# Initialize
catcher = PhishCatcher()

# Analyze URL
results = catcher.analyze_url(
    "http://paypal-verify-account.tk",
    generate_report=True
)

print(f"Risk: {results['risk_level']}")
print(f"Probability: {results['phishing_probability']:.1f}%")
print(f"Indicators: {len(results['indicators'])}")

# Analyze Email
email_results = catcher.analyze_email(
    "suspicious_email.eml",
    generate_report=True
)
```

## 🧪 Test with Sample URLs

### Phishing Examples (for testing):

```python
test_urls = [
    "http://paypal-secure-login.tk/verify",
    "http://192.168.1.1/banking/login", 
    "https://amaz0n-security.ml/update",
    "http://microsoft-support-team.com/signin",
]

for url in test_urls:
    results = catcher.analyze_url(url)
    print(f"{url}: {results['risk_level']}")
```

### Legitimate Examples:

```python
safe_urls = [
    "https://www.paypal.com",
    "https://www.amazon.com",
    "https://www.microsoft.com",
]
```

## 📊 Understanding Results

### Risk Levels

| Risk Level | Probability | Action |
|------------|-------------|--------|
| **CRITICAL** | 75-100% | ⛔ Block immediately |
| **HIGH** | 50-74% | ⚠️ Block, investigate |
| **MEDIUM** | 25-49% | ⚡ Proceed with caution |
| **LOW** | 0-24% | ✅ Relatively safe |

### Common Indicators

**URL-based:**
- IP address instead of domain
- Suspicious TLD (.tk, .ml, .ga)
- Brand impersonation
- Long URLs or many subdomains
- Missing HTTPS

**Email-based:**
- SPF/DKIM failures
- Reply-To mismatch
- Spoofed sender
- Urgent language
- Suspicious links

**Content-based:**
- Fake login forms
- External resource loading
- Missing security indicators
- Obfuscated JavaScript

## 📝 Sample Output

```
==============================================================
ANALYSIS SUMMARY
==============================================================
Target: http://paypal-secure-login.tk/verify
Phishing Probability: 91.8%
Risk Level: CRITICAL
ML Prediction: Phishing

Indicators Found: 8
  1. Suspicious top-level domain: .tk
  2. Domain impersonates 'paypal' but is not legitimate
  3. Self-signed SSL certificate detected
  4. Very new domain (registered 3 days ago)
  5. Login form submits to external domain
  6. Many images loaded from external domains
  7. Suspicious JavaScript patterns detected
  8. No privacy policy link found

Recommendation: BLOCK IMMEDIATELY - High risk of phishing
==============================================================
```

## 🎨 Dashboard Features

### URL Analysis Tab
1. Enter URL to analyze
2. Click "Analyze URL"
3. View risk gauge and module scores
4. Review detected indicators
5. Export PDF report

### Email Analysis Tab
1. Upload .eml file
2. Click "Analyze Email"
3. View email metadata
4. Check embedded URLs
5. Review risk assessment

### History Panel
- Track all analyses
- View recent results
- Filter by risk level
- Export history

## 🛠️ Customization

### Adjust Detection Sensitivity

Edit `url_analyzer.py`:
```python
# Make detection more strict
self.suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', 
                        '.xyz', '.top', '.click', '.link']

# Adjust scoring
if domain.endswith(tld):
    score += 30  # Increase from 20
```

Edit `email_analyzer.py`:
```python
# Add more suspicious keywords
self.suspicious_keywords = [
    'urgent', 'verify', 'suspended', 'confirm',
    'unusual activity', 'locked', 'expire',
    'update required', 'action needed'
]
```

### Train Custom ML Model

```python
from ml_model import PhishingMLModel
import numpy as np
import pandas as pd

# Load your dataset
df = pd.read_csv('your_phishing_dataset.csv')
X = df.drop('is_phishing', axis=1).values
y = df['is_phishing'].values

# Train model
model = PhishingMLModel()
model.train_model(X, y, save=True)

# Evaluate
from sklearn.model_selection import train_test_split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2)
results = model.evaluate_model(X_test, y_test)
print(f"Accuracy: {results['accuracy']:.2%}")
```

## 🐛 Troubleshooting

### "No module named 'X'"
```bash
pip install X
```

### "Model not found"
```bash
python setup_and_run.py
```

### "SSL certificate verify failed"
```bash
# For testing only, not recommended for production
export PYTHONHTTPSVERIFY=0  # macOS/Linux
set PYTHONHTTPSVERIFY=0     # Windows
```

### Dashboard not opening
```bash
# Check if port 8501 is available
streamlit run app.py --server.port 8502
```

### Slow URL analysis
- Some checks require network requests
- Timeout is set to 5-10 seconds per check
- Use `--timeout` flag to adjust

## 📚 File Descriptions

| File | Purpose |
|------|---------|
| `email_analyzer.py` | Email header & SPF/DKIM validation |
| `url_analyzer.py` | URL structure & domain analysis |
| `content_scanner.py` | Webpage content inspection |
| `ml_model.py` | Machine learning classifier |
| `report_generator.py` | PDF report creation |
| `main.py` | Core integration logic |
| `app.py` | Streamlit dashboard |
| `setup_and_run.py` | Automated setup script |

## 🔐 Security Notes

1. **Never test on production systems** without permission
2. **Use VPN/sandbox** when analyzing suspicious URLs
3. **Don't click links** in suspected phishing emails
4. **Verify independently** before blocking legitimate sites
5. **Keep dependencies updated** for security patches

## 🎓 Learning Resources

- [OWASP Phishing Guide](https://owasp.org/www-community/attacks/Phishing)
- [PhishTank Database](https://phishtank.org)
- [Anti-Phishing Working Group](https://apwg.org)
- [Scikit-learn Documentation](https://scikit-learn.org)
- [Streamlit Docs](https://docs.streamlit.io)

## 💡 Tips & Best Practices

1. **Train on real data**: Use actual phishing datasets for better accuracy
2. **Combine methods**: Use both rules and ML for robust detection
3. **Monitor false positives**: Regularly review and adjust thresholds
4. **Update indicators**: Add new phishing patterns as they emerge
5. **Share findings**: Report confirmed phishing to authorities

## 🚀 Next Steps

After getting familiar with PhishCatcher:

1. ✅ Integrate with your email gateway
2. ✅ Build a database of known phishing domains
3. ✅ Set up automated scanning pipelines
4. ✅ Create custom detection rules for your organization
5. ✅ Train on your historical phishing data

## 📞 Need Help?

- 📖 Check the full README.md
- 💬 Review code comments
- 🔍 Search for similar issues
- 👥 Consult your security team

---

**Ready to catch some phish? Run the dashboard and start analyzing!** 🎣

```bash
streamlit run app.py
```