# 📂 PhishCatcher Project Structure

Complete file organization and module dependencies for the PhishCatcher phishing detection suite.

## 🗂️ Directory Structure

```
PhishCatcher/
│
├── 📄 Core Modules
│   ├── email_analyzer.py          # Email header & authentication analysis
│   ├── url_analyzer.py             # URL structure & domain validation  
│   ├── content_scanner.py          # Webpage content inspection
│   ├── ml_model.py                 # Machine learning classifier
│   ├── report_generator.py         # PDF report generation
│   ├── main.py                     # Core orchestration & CLI
│   └── app.py                      # Streamlit web dashboard
│
├── 📋 Configuration & Setup
│   ├── requirements.txt            # Python dependencies
│   ├── setup_and_run.py           # Automated setup script
│   ├── README.md                   # Main documentation
│   ├── QUICKSTART.md              # Quick start guide
│   └── PROJECT_STRUCTURE.md        # This file
│
├── 📁 Data Directories
│   ├── models/                     # Trained ML models
│   │   └── phishing_model.pkl      # RandomForest classifier
│   │
│   ├── reports/                    # Generated PDF reports
│   │   └── phishing_report_*.pdf   # Timestamped reports
│   │
│   └── test_samples/               # Sample test files
│       ├── phishing_email.eml      # Example phishing email
│       └── legitimate_email.eml    # Example safe email
│
└── 📊 Output Files
    ├── *.pdf                       # Generated analysis reports
    └── *.log                       # Optional log files
```

## 🔗 Module Dependencies

```
┌─────────────────────────────────────────────────────────────┐
│                         app.py                              │
│                   (Streamlit Dashboard)                     │
│                                                             │
│  ┌──────────────────────────────────────────────────────┐  │
│  │                     main.py                          │  │
│  │              (PhishCatcher Class)                    │  │
│  │                                                      │  │
│  │  ┌────────────┐  ┌────────────┐  ┌──────────────┐  │  │
│  │  │   email_   │  │    url_    │  │   content_   │  │  │
│  │  │  analyzer  │  │  analyzer  │  │   scanner    │  │  │
│  │  └────────────┘  └────────────┘  └──────────────┘  │  │
│  │         │               │                 │         │  │
│  │         └───────────────┴─────────────────┘         │  │
│  │                         │                           │  │
│  │                  ┌──────▼─────┐                     │  │
│  │                  │  ml_model  │                     │  │
│  │                  └────────────┘                     │  │
│  │                         │                           │  │
│  │                  ┌──────▼────────┐                  │  │
│  │                  │report_generator│                 │  │
│  │                  └───────────────┘                  │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘

External Dependencies:
├── requests (HTTP requests)
├── beautifulsoup4 (HTML parsing)
├── python-whois (Domain info)
├── dnspython (DNS queries)
├── scikit-learn (ML model)
├── streamlit (Web UI)
├── plotly (Visualizations)
└── reportlab (PDF generation)
```

## 📦 Module Breakdown

### 1. email_analyzer.py (450 lines)
**Purpose:** Parse and analyze email files for phishing indicators

**Key Classes:**
- `EmailAnalyzer` - Main email analysis class

**Key Methods:**
- `parse_email(email_path)` - Parse .eml file
- `analyze_email(email_data)` - Run all email checks
- `_extract_spf(msg)` - Extract SPF result
- `_extract_dkim(msg)` - Extract DKIM result
- `_check_reply_to_mismatch()` - Detect spoofing
- `_check_suspicious_keywords()` - Find phishing language

**Dependencies:** `email`, `re`

**Features Detected:**
- SPF/DKIM failures (25-20 points)
- Reply-To mismatches (30 points)
- Suspicious keywords (15 points)
- Brand impersonation (25 points)
- IP-based URLs in body (20 points)

---

### 2. url_analyzer.py (400 lines)
**Purpose:** Analyze URL structure and domain characteristics

**Key Classes:**
- `URLAnalyzer` - Main URL analysis class

**Key Methods:**
- `analyze_url(url)` - Run all URL checks
- `_is_ip_address(domain)` - Detect IP-based URLs
- `_check_brand_imitation(domain)` - Find spoofed brands
- `_check_ssl(domain)` - Validate SSL certificate
- `_check_domain_age(domain)` - Check WHOIS data
- `_check_redirects(url)` - Analyze redirect chains
- `extract_features(url)` - Extract ML features

**Dependencies:** `re`, `socket`, `ssl`, `requests`, `whois`

**Features Detected:**
- IP addresses (30 points)
- Long URLs (10 points)
- Multiple subdomains (15 points)
- Hyphens in domain (10-20 points)
- Suspicious TLDs (20 points)
- Brand imitation (30 points)
- Self-signed SSL (25 points)
- New domains <30 days (30 points)
- Excessive redirects (20 points)

---

### 3. content_scanner.py (500 lines)
**Purpose:** Fetch and analyze webpage content

**Key Classes:**
- `ContentScanner` - Main content analysis class

**Key Methods:**
- `scan_url_content(url)` - Fetch and analyze page
- `_check_login_forms(soup)` - Find suspicious forms
- `_check_suspicious_js(soup)` - Detect malicious JS
- `_check_external_resources(soup)` - Find external content
- `_check_hidden_elements(soup)` - Find hidden fields
- `_check_favicon(soup)` - Verify favicon source
- `_check_security_indicators(soup)` - Find trust signals
- `extract_page_features(url)` - Extract ML features

**Dependencies:** `requests`, `beautifulsoup4`

**Features Detected:**
- External form submission (30 points)
- Non-HTTPS login forms (25 points)
- Suspicious JavaScript (8 points each)
- External brand logos (20 points)
- Hidden form fields (10 points)
- External favicon (15 points)
- Missing privacy/terms (5-8 points)
- Missing footer (8 points)

---

### 4. ml_model.py (350 lines)
**Purpose:** Machine learning classification

**Key Classes:**
- `PhishingMLModel` - RandomForest classifier wrapper

**Key Methods:**
- `train_model(X, y)` - Train new model
- `predict(features)` - Get phishing probability
- `evaluate_model(X_test, y_test)` - Calculate metrics
- `get_feature_importance()` - Show feature weights
- `_train_default_model()` - Create baseline model

**Key Functions:**
- `create_sample_dataset()` - Generate synthetic training data

**Dependencies:** `scikit-learn`, `numpy`, `pickle`

**Features Used (19 total):**
- URL: length, dots, hyphens, @ symbols, digits, IP, HTTPS, TLD
- Content: forms, password fields, links, images, scripts, favicon, footer, external resources

**Model Performance:**
- Algorithm: RandomForest (100 trees)
- Training samples: 2000 (1000 phishing, 1000 legitimate)
- Accuracy: ~92% on test data
- False positive rate: ~5-8%

---

### 5. report_generator.py (300 lines)
**Purpose:** Generate professional PDF reports

**Key Classes:**
- `ReportGenerator` - PDF creation class

**Key Methods:**
- `generate_report(analysis_data)` - Create full report
- `_get_risk_level(probability)` - Determine risk category
- `_get_risk_color(risk_level)` - Get color for risk
- `_generate_recommendations(prob, indicators)` - Create advice

**Dependencies:** `reportlab`

**Report Sections:**
1. Title and metadata
2. Risk assessment with color coding
3. Detected indicators list
4. Module scores breakdown
5. Recommendations based on risk
6. Footer with report ID

---

### 6. main.py (350 lines)
**Purpose:** Core orchestration and integration

**Key Classes:**
- `PhishCatcher` - Main controller class

**Key Methods:**
- `analyze_url(url, report)` - Complete URL analysis
- `analyze_email(path, report)` - Complete email analysis
- `_print_summary(results)` - Console output
- `_get_recommendation(prob)` - Action guidance

**Command Line Interface:**
```bash
python main.py <target> [--type url|email] [--report]
```

**Scoring Algorithm:**
- URL analysis: 35% weight
- Content analysis: 30% weight
- ML prediction: 35% weight
- Final score: Weighted average (0-100)

---

### 7. app.py (450 lines)
**Purpose:** Interactive Streamlit web dashboard

**Key Functions:**
- `initialize_phishcatcher()` - Load PhishCatcher
- `create_gauge_chart(prob)` - Phishing probability gauge
- `create_module_scores_chart(scores)` - Bar chart
- `display_risk_badge(level)` - Color-coded risk display

**Pages:**
1. **URL Analysis Tab:**
   - Text input for URLs
   - Sample URL buttons
   - Real-time analysis
   - Visual results

2. **Email Analysis Tab:**
   - File uploader for .eml
   - Email metadata display
   - Embedded URL extraction
   - Risk assessment

3. **Sidebar:**
   - Analysis options
   - Statistics
   - History clearing

4. **History Panel:**
   - Recent analyses table
   - Filterable results

**Dependencies:** `streamlit`, `plotly`, `pandas`

---

## 🔄 Data Flow

### URL Analysis Flow
```
1. User Input → URL string
2. url_analyzer → Extract URL features, run checks
3. content_scanner → Fetch page, analyze HTML
4. ml_model → Extract all features, predict
5. main.py → Combine scores (weighted average)
6. report_generator → Create PDF (if requested)
7. app.py → Display results with charts
```

### Email Analysis Flow
```
1. User Input → .eml file path
2. email_analyzer → Parse headers, check SPF/DKIM
3. email_analyzer → Extract URLs from body
4. url_analyzer → Analyze each embedded URL
5. main.py → Combine email + URL scores
6. report_generator → Create PDF (if requested)
7. app.py → Display results with metadata
```

## 📊 Scoring System

### Risk Thresholds
- **CRITICAL**: 75-100 points → Block immediately
- **HIGH**: 50-74 points → Block, investigate
- **MEDIUM**: 25-49 points → Caution advised
- **LOW**: 0-24 points → Relatively safe

### Score Calculation
```python
final_score = (
    url_score * 0.35 +
    content_score * 0.30 +
    ml_score * 0.35
)
```

### Module Weights Rationale
- **URL Analysis (35%)**: Fast, reliable indicators
- **Content Analysis (30%)**: Deeper inspection, slower
- **ML Model (35%)**: Pattern recognition, adaptive

## 🛠️ Configuration Files

### requirements.txt
Lists all Python dependencies with version constraints for reproducibility.

### setup_and_run.py
Automated setup script that:
1. Creates directory structure
2. Checks dependencies
3. Creates sample data
4. Trains ML model
5. Runs demo analysis

## 📈 Performance Characteristics

| Metric | Value |
|--------|-------|
| URL Analysis Time | 2-5 seconds |
| Email Analysis Time | 3-8 seconds |
| Memory Usage | ~100 MB |
| Model Size | ~5 MB |
| Report Generation | <1 second |
| Concurrent Users | 10-20 (Streamlit) |

## 🔐 Security Considerations

1. **Network Requests**: Some checks require outbound connections
2. **Timeout Handling**: All network operations have 5-10s timeouts
3. **Error Handling**: Graceful degradation if checks fail
4. **Input Validation**: URLs and files sanitized before processing
5. **Sandbox Recommended**: Test suspicious content in isolated environment

## 📝 Code Quality Metrics

| File | Lines | Functions | Classes | Complexity |
|------|-------|-----------|---------|------------|
| email_analyzer.py | 450 | 12 | 1 | Medium |
| url_analyzer.py | 400 | 15 | 1 | High |
| content_scanner.py | 500 | 14 | 1 | High |
| ml_model.py | 350 | 10 | 1 | Medium |
| report_generator.py | 300 | 8 | 1 | Low |
| main.py | 350 | 10 | 1 | Medium |
| app.py | 450 | 8 | 0 | Medium |
| **Total** | **2,800** | **77** | **6** | - |

## 🚀 Extension Points

### Adding New Detection Rules
1. Create new method in appropriate analyzer
2. Return `(score, indicators)` tuple
3. Call from main `analyze_*` method
4. Update feature extraction for ML

### Adding New ML Features
1. Extract feature in analyzer's `extract_features()`
2. Add feature name to `ml_model.feature_names`
3. Retrain model with new feature
4. Test feature importance

### Creating Custom Analyzers
```python
class CustomAnalyzer:
    def analyze(self, target):
        score = 0
        indicators = []
        # Your custom logic
        return score, indicators
```

Then integrate in `main.py`:
```python
self.custom_analyzer = CustomAnalyzer()
custom_score, custom_indicators = self.custom_analyzer.analyze(target)
```

## 📚 Additional Resources

- **ML Model Details**: See comments in `ml_model.py`
- **API Documentation**: See docstrings in each module
- **Usage Examples**: See `QUICKSTART.md`
- **Full Guide**: See `README.md`

---

**Project Statistics:**
- Total Files: 12
- Total Lines: ~3,500
- Languages: Python 100%
- License: Educational/Research Use
- Version: 1.0.0

**Built for cybersecurity professionals, researchers, and developers** 🛡️