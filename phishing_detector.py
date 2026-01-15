"""
Phishing Detection and Analysis Tool
A machine learning-based system to detect phishing URLs and emails
Author: Your Name
"""

import re
import pickle
import requests
from urllib.parse import urlparse
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
import warnings
warnings.filterwarnings('ignore')

class PhishingDetector:
    """
    Main class for phishing detection using URL feature extraction
    and machine learning classification
    """
    
    def __init__(self):
        """Initialize the detector with a trained model"""
        self.model = None
        self.vectorizer = None
        
    def extract_url_features(self, url):
        """
        Extract security-relevant features from a URL
        
        Args:
            url (str): The URL to analyze
            
        Returns:
            dict: Dictionary containing extracted features
        """
        features = {}
        
        try:
            # Parse the URL into components
            parsed = urlparse(url)
            
            # Feature 1: URL Length (phishing URLs tend to be long)
            features['url_length'] = len(url)
            
            # Feature 2: Number of dots in URL
            features['num_dots'] = url.count('.')
            
            # Feature 3: Number of hyphens (often used in phishing)
            features['num_hyphens'] = url.count('-')
            
            # Feature 4: Number of underscores
            features['num_underscores'] = url.count('_')
            
            # Feature 5: Number of slashes
            features['num_slashes'] = url.count('/')
            
            # Feature 6: Number of question marks
            features['num_question'] = url.count('?')
            
            # Feature 7: Number of equals signs
            features['num_equal'] = url.count('=')
            
            # Feature 8: Number of at symbols (@)
            features['num_at'] = url.count('@')
            
            # Feature 9: Number of ampersands
            features['num_ampersand'] = url.count('&')
            
            # Feature 10: Number of digits
            features['num_digits'] = sum(c.isdigit() for c in url)
            
            # Feature 11: Check if HTTPS is used
            features['is_https'] = 1 if parsed.scheme == 'https' else 0
            
            # Feature 12: Check if IP address is used instead of domain
            ip_pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
            features['has_ip'] = 1 if ip_pattern.search(url) else 0
            
            # Feature 13: Check for suspicious keywords
            suspicious_words = ['login', 'secure', 'account', 'update', 
                              'verify', 'banking', 'paypal', 'signin']
            features['suspicious_keywords'] = sum(
                1 for word in suspicious_words if word in url.lower()
            )
            
            # Feature 14: Domain length
            features['domain_length'] = len(parsed.netloc)
            
            # Feature 15: Check for URL shortening services
            shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']
            features['is_shortened'] = 1 if any(s in url for s in shorteners) else 0
            
        except Exception as e:
            print(f"Error extracting features: {e}")
            # Return default features on error
            return {key: 0 for key in [
                'url_length', 'num_dots', 'num_hyphens', 'num_underscores',
                'num_slashes', 'num_question', 'num_equal', 'num_at',
                'num_ampersand', 'num_digits', 'is_https', 'has_ip',
                'suspicious_keywords', 'domain_length', 'is_shortened'
            ]}
        
        return features
    
    def train_model(self, training_data, labels):
        """
        Train the machine learning model
        
        Args:
            training_data (list): List of feature dictionaries
            labels (list): List of labels (0=legitimate, 1=phishing)
        """
        # Convert feature dictionaries to a format sklearn can use
        import pandas as pd
        df = pd.DataFrame(training_data)
        
        # Train Random Forest classifier
        self.model = RandomForestClassifier(
            n_estimators=100,  # Number of trees
            random_state=42,   # For reproducibility
            max_depth=10
        )
        self.model.fit(df, labels)
        print("Model trained successfully!")
        
    def predict(self, url):
        """
        Predict if a URL is phishing or legitimate
        
        Args:
            url (str): URL to check
            
        Returns:
            dict: Prediction result with probability
        """
        if self.model is None:
            return {"error": "Model not trained yet"}
        
        # Extract features
        features = self.extract_url_features(url)
        
        # Convert to DataFrame for prediction
        import pandas as pd
        df = pd.DataFrame([features])
        
        # Make prediction
        prediction = self.model.predict(df)[0]
        probability = self.model.predict_proba(df)[0]
        
        result = {
            'url': url,
            'is_phishing': bool(prediction),
            'confidence': float(probability[prediction] * 100),
            'risk_level': self._get_risk_level(probability[1]),
            'features': features
        }
        
        return result
    
    def _get_risk_level(self, phishing_probability):
        """Categorize risk level based on probability"""
        if phishing_probability < 0.3:
            return "Low"
        elif phishing_probability < 0.7:
            return "Medium"
        else:
            return "High"
    
    def save_model(self, filename='phishing_model.pkl'):
        """Save trained model to file"""
        with open(filename, 'wb') as f:
            pickle.dump({'model': self.model}, f)
        print(f"Model saved to {filename}")
    
    def load_model(self, filename='phishing_model.pkl'):
        """Load trained model from file"""
        try:
            with open(filename, 'rb') as f:
                data = pickle.load(f)
                self.model = data['model']
            print(f"Model loaded from {filename}")
            return True
        except FileNotFoundError:
            print(f"Model file {filename} not found")
            return False
    
    def analyze_url_report(self, url):
        """
        Generate a detailed analysis report for a URL
        
        Args:
            url (str): URL to analyze
            
        Returns:
            str: Formatted report
        """
        prediction = self.predict(url)
        
        report = f"""
{'='*60}
PHISHING DETECTION REPORT
{'='*60}

URL: {prediction['url']}

VERDICT: {'⚠️  PHISHING DETECTED' if prediction['is_phishing'] else '✓ APPEARS LEGITIMATE'}
Risk Level: {prediction['risk_level']}
Confidence: {prediction['confidence']:.2f}%

{'='*60}
DETECTED FEATURES:
{'='*60}
"""
        
        features = prediction['features']
        report += f"• URL Length: {features['url_length']} characters\n"
        report += f"• HTTPS Enabled: {'Yes' if features['is_https'] else 'No'}\n"
        report += f"• Uses IP Address: {'Yes' if features['has_ip'] else 'No'}\n"
        report += f"• URL Shortener: {'Yes' if features['is_shortened'] else 'No'}\n"
        report += f"• Suspicious Keywords: {features['suspicious_keywords']} found\n"
        report += f"• Special Characters: {features['num_dots']} dots, "
        report += f"{features['num_hyphens']} hyphens\n"
        
        report += "\n" + "="*60 + "\n"
        
        if prediction['is_phishing']:
            report += "⚠️  WARNING: This URL shows signs of phishing.\n"
            report += "   Do not enter personal information or credentials.\n"
        else:
            report += "✓ This URL appears to be legitimate.\n"
            report += "  However, always verify before entering sensitive data.\n"
        
        report += "="*60 + "\n"
        
        return report


def main():
    """Main function to demonstrate the phishing detector"""
    
    print("Phishing Detection System")
    print("=" * 60)
    
    # Initialize detector
    detector = PhishingDetector()
    
    # Create sample training data
    print("\n[1] Creating sample training data...")
    
    # Legitimate URLs (label = 0)
    legitimate_urls = [
        "https://www.google.com",
        "https://www.amazon.com/products",
        "https://github.com/user/repo",
        "https://stackoverflow.com/questions",
        "https://www.wikipedia.org/wiki/Python"
    ]
    
    # Phishing URLs (label = 1)
    phishing_urls = [
        "http://secure-paypal-login.xyz/verify?account=12345",
        "http://192.168.1.1/bank/login.php",
        "http://bit.ly/2xfh9k-secure-banking-update",
        "http://www.goog1e.com/signin/verify-account",
        "http://amazon-security-alert.com/update_payment_info.html"
    ]
    
    # Extract features and create labels
    training_data = []
    labels = []
    
    for url in legitimate_urls:
        training_data.append(detector.extract_url_features(url))
        labels.append(0)
    
    for url in phishing_urls:
        training_data.append(detector.extract_url_features(url))
        labels.append(1)
    
    # Train the model
    print("[2] Training machine learning model...")
    detector.train_model(training_data, labels)
    
    # Save the model
    print("[3] Saving model...")
    detector.save_model()
    
    # Test with example URLs
    print("\n[4] Testing with example URLs:")
    print("=" * 60)
    
    test_urls = [
        "https://www.microsoft.com",
        "http://paypal-secure-login.xyz/verify",
        "https://github.com",
        "http://192.168.1.100/admin/login.php"
    ]
    
    for url in test_urls:
        print(detector.analyze_url_report(url))
    
    # Interactive mode
    print("\n[5] Interactive Testing Mode")
    print("=" * 60)
    
    while True:
        user_input = input("\nEnter a URL to check (or 'quit' to exit): ").strip()
        
        if user_input.lower() in ['quit', 'exit', 'q']:
            print("Thank you for using Phishing Detector!")
            break
        
        if user_input:
            print(detector.analyze_url_report(user_input))


if __name__ == "__main__":
    main()