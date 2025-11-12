"""
PhishCatcher Setup and Quick Start Script
Initializes the project and runs sample analyses
"""

import os
import sys

def create_directory_structure():
    """Create necessary directories"""
    directories = ['models', 'reports', 'test_samples']
    
    print("Creating directory structure...")
    for directory in directories:
        os.makedirs(directory, exist_ok=True)
        print(f"  ✓ Created {directory}/")
    print()

def create_sample_email():
    """Create a sample phishing email for testing"""
    email_content = """From: PayPal Security Team <noreply@paypal-secure-verification.tk>
To: user@example.com
Subject: Urgent Action Required: Verify Your PayPal Account
Reply-To: support@verification-center.ml
Date: Mon, 10 Nov 2024 15:23:45 +0000
Authentication-Results: spf=fail; dkim=fail
Content-Type: text/plain; charset=UTF-8

Dear Valued Customer,

We have detected unusual activity on your PayPal account. 
To protect your account and prevent suspension, please verify 
your identity immediately.

Your account will be locked within 24 hours if no action is taken.

Click here to verify: http://paypal-secure-login-verify.tk/signin

If you did not request this, please contact support@verification-center.ml

PayPal Security Team
© 2024 PayPal Inc.
"""
    
    email_path = 'test_samples/phishing_email.eml'
    print("Creating sample phishing email...")
    with open(email_path, 'w', encoding='utf-8') as f:
        f.write(email_content)
    print(f"  ✓ Created {email_path}")
    print()

def check_dependencies():
    """Check if required packages are installed"""
    required_packages = [
        'requests', 'bs4', 'whois', 'sklearn', 
        'streamlit', 'reportlab', 'plotly'
    ]
    
    print("Checking dependencies...")
    missing = []
    
    for package in required_packages:
        try:
            if package == 'bs4':
                __import__('bs4')
            elif package == 'sklearn':
                __import__('sklearn')
            else:
                __import__(package)
            print(f"  ✓ {package}")
        except ImportError:
            print(f"  ✗ {package} (missing)")
            missing.append(package)
    
    if missing:
        print(f"\n⚠️  Missing packages: {', '.join(missing)}")
        print("Install with: pip install -r requirements.txt")
        return False
    else:
        print("\n✅ All dependencies installed!")
        return True

def initialize_ml_model():
    """Initialize and train the ML model"""
    print("\nInitializing ML model...")
    try:
        from ml_model import PhishingMLModel, create_sample_dataset
        
        # Check if model already exists
        if os.path.exists('models/phishing_model.pkl'):
            print("  ✓ Model already exists")
            return True
        
        # Create and train model
        print("  Training new model on synthetic data...")
        X_train, X_test, y_train, y_test = create_sample_dataset()
        
        model = PhishingMLModel()
        model.train_model(X_train, y_train)
        
        # Evaluate
        results = model.evaluate_model(X_test, y_test)
        accuracy = results['accuracy']
        
        print(f"  ✓ Model trained with {accuracy:.2%} accuracy")
        return True
        
    except Exception as e:
        print(f"  ✗ Model initialization failed: {e}")
        return False

def run_demo():
    """Run demonstration analyses"""
    print("\n" + "="*60)
    print("Running PhishCatcher Demo")
    print("="*60 + "\n")
    
    try:
        from main import PhishCatcher
        
        catcher = PhishCatcher()
        
        # Demo 1: Analyze suspicious URL
        print("\n[DEMO 1] Analyzing suspicious URL...")
        print("-" * 60)
        url = "http://paypal-secure-login-verify.tk/signin"
        results = catcher.analyze_url(url, generate_report=True)
        
        # Demo 2: Analyze email if it exists
        email_path = 'test_samples/phishing_email.eml'
        if os.path.exists(email_path):
            print("\n[DEMO 2] Analyzing phishing email...")
            print("-" * 60)
            results = catcher.analyze_email(email_path, generate_report=True)
        
        print("\n" + "="*60)
        print("✅ Demo completed successfully!")
        print("="*60)
        
        return True
        
    except Exception as e:
        print(f"\n✗ Demo failed: {e}")
        return False

def show_next_steps():
    """Display next steps for the user"""
    print("\n" + "="*60)
    print("🎣 PhishCatcher Setup Complete!")
    print("="*60)
    print("\nNext Steps:")
    print("\n1. Launch the Dashboard:")
    print("   streamlit run app.py")
    print("\n2. Analyze URLs via Command Line:")
    print("   python main.py \"http://suspicious-site.com\" --report")
    print("\n3. Analyze Emails via Command Line:")
    print("   python main.py test_samples/phishing_email.eml --report")
    print("\n4. Use the Python API:")
    print("   from main import PhishCatcher")
    print("   catcher = PhishCatcher()")
    print("   results = catcher.analyze_url('http://example.com')")
    print("\n" + "="*60)
    print("\n📚 Check README.md for full documentation")
    print("📊 Generated reports are saved in reports/")
    print("🤖 ML model is saved in models/")
    print("\n")

def main():
    """Main setup function"""
    print("\n" + "="*60)
    print("🎣 PhishCatcher Setup & Initialization")
    print("="*60 + "\n")
    
    # Step 1: Create directories
    create_directory_structure()
    
    # Step 2: Check dependencies
    if not check_dependencies():
        print("\n⚠️  Please install missing dependencies and run again.")
        return
    
    # Step 3: Create sample data
    create_sample_email()
    
    # Step 4: Initialize ML model
    if not initialize_ml_model():
        print("\n⚠️  ML model initialization failed. You can still use rule-based detection.")
    
    # Step 5: Run demo
    print("\nWould you like to run a demo analysis? (y/n): ", end='')
    try:
        response = input().strip().lower()
        if response in ['y', 'yes']:
            run_demo()
    except KeyboardInterrupt:
        print("\n\nSetup cancelled.")
        return
    
    # Show next steps
    show_next_steps()

if __name__ == "__main__":
    main()