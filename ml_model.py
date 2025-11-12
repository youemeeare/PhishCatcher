"""
PhishCatcher - Machine Learning Model Module
Trains and uses RandomForest classifier for phishing detection
"""

import os
import pickle
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from typing import Dict, Tuple


class PhishingMLModel:
    """Machine learning model for phishing detection"""
    
    def __init__(self, model_path: str = 'models/phishing_model.pkl'):
        self.model_path = model_path
        self.model = None
        self.feature_names = [
            'url_length', 'domain_length', 'num_dots', 'num_hyphens',
            'num_underscores', 'num_slashes', 'num_at', 'num_digits',
            'has_ip', 'is_https', 'has_suspicious_tld', 'num_forms',
            'num_password_fields', 'num_links', 'num_images', 'num_scripts',
            'has_favicon', 'has_footer', 'external_resources'
        ]
        
        # Try to load existing model
        self._load_model()
    
    def _load_model(self):
        """Load trained model from disk"""
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path, 'rb') as f:
                    self.model = pickle.load(f)
                print(f"✓ Model loaded from {self.model_path}")
            except Exception as e:
                print(f"Failed to load model: {e}")
                self.model = None
        else:
            print("No existing model found. Train a new model using train_model()")
    
    def train_model(self, X_train: np.ndarray, y_train: np.ndarray, save: bool = True):
        """
        Train a new Random Forest classifier
        
        Args:
            X_train: Training features
            y_train: Training labels (0=legitimate, 1=phishing)
            save: Whether to save the trained model
        """
        print("Training Random Forest classifier...")
        
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1
        )
        
        self.model.fit(X_train, y_train)
        
        if save:
            self._save_model()
        
        print("✓ Model training complete")
    
    def _save_model(self):
        """Save trained model to disk"""
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        
        with open(self.model_path, 'wb') as f:
            pickle.dump(self.model, f)
        
        print(f"✓ Model saved to {self.model_path}")
    
    def predict(self, features: Dict) -> Tuple[float, int]:
        """
        Predict phishing probability for a given URL
        
        Args:
            features: Dictionary of extracted features
            
        Returns:
            Tuple of (probability, predicted_class)
            probability: float between 0-1 (probability of phishing)
            predicted_class: 0=legitimate, 1=phishing
        """
        if self.model is None:
            print("Warning: No model loaded. Using default dataset to train...")
            self._train_default_model()
        
        # Convert features dict to array in correct order
        feature_vector = np.array([[features.get(name, 0) for name in self.feature_names]])
        
        # Get prediction probability
        probabilities = self.model.predict_proba(feature_vector)[0]
        phishing_prob = probabilities[1]  # Probability of class 1 (phishing)
        
        # Get predicted class
        predicted_class = self.model.predict(feature_vector)[0]
        
        return phishing_prob, predicted_class
    
    def evaluate_model(self, X_test: np.ndarray, y_test: np.ndarray) -> Dict:
        """
        Evaluate model performance on test data
        
        Returns:
            Dictionary with accuracy and classification report
        """
        if self.model is None:
            return {"error": "No model loaded"}
        
        predictions = self.model.predict(X_test)
        accuracy = accuracy_score(y_test, predictions)
        report = classification_report(y_test, predictions, output_dict=True)
        
        return {
            "accuracy": accuracy,
            "classification_report": report
        }
    
    def get_feature_importance(self) -> Dict:
        """Get feature importance scores"""
        if self.model is None:
            return {}
        
        importances = self.model.feature_importances_
        
        return {
            name: float(importance) 
            for name, importance in zip(self.feature_names, importances)
        }
    
    def _train_default_model(self):
        """Train model on synthetic default dataset for demonstration"""
        print("Generating synthetic training data...")
        
        # Generate synthetic phishing examples
        np.random.seed(42)
        n_samples = 1000
        
        # Phishing URLs (500 samples)
        phishing_features = []
        for _ in range(500):
            phishing_features.append([
                np.random.randint(60, 150),  # url_length (long)
                np.random.randint(20, 50),   # domain_length
                np.random.randint(3, 8),     # num_dots (many)
                np.random.randint(2, 6),     # num_hyphens (many)
                np.random.randint(0, 3),     # num_underscores
                np.random.randint(4, 10),    # num_slashes
                np.random.randint(0, 2),     # num_at
                np.random.randint(10, 30),   # num_digits
                np.random.choice([0, 1], p=[0.7, 0.3]),  # has_ip
                np.random.choice([0, 1], p=[0.4, 0.6]),  # is_https
                np.random.choice([0, 1], p=[0.6, 0.4]),  # has_suspicious_tld
                np.random.randint(1, 4),     # num_forms
                np.random.randint(1, 3),     # num_password_fields
                np.random.randint(5, 20),    # num_links
                np.random.randint(3, 15),    # num_images
                np.random.randint(2, 8),     # num_scripts
                np.random.choice([0, 1], p=[0.4, 0.6]),  # has_favicon
                np.random.choice([0, 1], p=[0.5, 0.5]),  # has_footer
                np.random.randint(5, 20),    # external_resources (many)
            ])
        
        # Legitimate URLs (500 samples)
        legitimate_features = []
        for _ in range(500):
            legitimate_features.append([
                np.random.randint(20, 60),   # url_length (shorter)
                np.random.randint(10, 25),   # domain_length
                np.random.randint(1, 3),     # num_dots (few)
                np.random.randint(0, 2),     # num_hyphens (few)
                np.random.randint(0, 1),     # num_underscores
                np.random.randint(2, 5),     # num_slashes
                0,                           # num_at (none)
                np.random.randint(0, 10),    # num_digits
                0,                           # has_ip (no)
                1,                           # is_https (yes)
                0,                           # has_suspicious_tld (no)
                np.random.randint(0, 2),     # num_forms
                np.random.randint(0, 1),     # num_password_fields
                np.random.randint(10, 50),   # num_links
                np.random.randint(5, 30),    # num_images
                np.random.randint(3, 12),    # num_scripts
                1,                           # has_favicon (yes)
                1,                           # has_footer (yes)
                np.random.randint(0, 5),     # external_resources (few)
            ])
        
        # Combine and create labels
        X = np.array(phishing_features + legitimate_features)
        y = np.array([1] * 500 + [0] * 500)  # 1=phishing, 0=legitimate
        
        # Shuffle
        indices = np.random.permutation(len(X))
        X = X[indices]
        y = y[indices]
        
        # Train model
        self.train_model(X, y, save=True)
        
        print("✓ Default model trained on synthetic data")


def create_sample_dataset():
    """
    Create a sample dataset for demonstration
    
    Returns:
        Tuple of (X_train, X_test, y_train, y_test)
    """
    np.random.seed(42)
    
    # Generate more realistic synthetic data
    n_samples = 2000
    
    # Phishing URLs
    phishing = []
    for _ in range(n_samples // 2):
        phishing.append([
            np.random.randint(70, 200),      # Very long URLs
            np.random.randint(25, 60),       # Long domains
            np.random.randint(4, 10),        # Many dots
            np.random.randint(2, 8),         # Many hyphens
            np.random.randint(0, 4),         # Underscores
            np.random.randint(5, 15),        # Many slashes
            np.random.choice([0, 1, 2], p=[0.6, 0.3, 0.1]),  # @ symbols
            np.random.randint(15, 40),       # Many digits
            np.random.choice([0, 1], p=[0.6, 0.4]),  # Sometimes IP
            np.random.choice([0, 1], p=[0.3, 0.7]),  # Often HTTPS too
            np.random.choice([0, 1], p=[0.5, 0.5]),  # Suspicious TLD
            np.random.randint(1, 5),         # Login forms
            np.random.randint(1, 3),         # Password fields
            np.random.randint(3, 25),        # Links
            np.random.randint(2, 20),        # Images
            np.random.randint(2, 10),        # Scripts
            np.random.choice([0, 1], p=[0.3, 0.7]),  # Favicon
            np.random.choice([0, 1], p=[0.4, 0.6]),  # Footer
            np.random.randint(8, 30),        # Many external resources
        ])
    
    # Legitimate URLs
    legitimate = []
    for _ in range(n_samples // 2):
        legitimate.append([
            np.random.randint(15, 70),       # Shorter URLs
            np.random.randint(8, 30),        # Normal domains
            np.random.randint(1, 4),         # Few dots
            np.random.randint(0, 2),         # Few hyphens
            np.random.randint(0, 1),         # Rare underscores
            np.random.randint(1, 6),         # Normal slashes
            0,                               # No @ symbol
            np.random.randint(0, 15),        # Fewer digits
            0,                               # No IP addresses
            1,                               # Always HTTPS
            0,                               # Normal TLD
            np.random.randint(0, 3),         # Fewer forms
            np.random.randint(0, 2),         # Fewer password fields
            np.random.randint(15, 80),       # More links
            np.random.randint(10, 50),       # More images
            np.random.randint(5, 20),        # More scripts
            1,                               # Has favicon
            1,                               # Has footer
            np.random.randint(0, 8),         # Few external resources
        ])
    
    X = np.array(phishing + legitimate)
    y = np.array([1] * (n_samples // 2) + [0] * (n_samples // 2))
    
    # Shuffle
    indices = np.random.permutation(len(X))
    X = X[indices]
    y = y[indices]
    
    return train_test_split(X, y, test_size=0.2, random_state=42)