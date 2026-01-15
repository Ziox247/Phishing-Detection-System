"""
Train and save the phishing detection model
This script trains the model on a larger dataset and saves it for later use
"""

from phishing_detector import PhishingDetector
import pandas as pd

def create_extended_training_data():
    """
    Create a more comprehensive training dataset
    Returns lists of URLs and their labels
    """
    
    # Legitimate URLs (label = 0)
    legitimate_urls = [
        "https://www.google.com",
        "https://www.amazon.com/products",
        "https://github.com/user/repo",
        "https://stackoverflow.com/questions",
        "https://www.wikipedia.org/wiki/Python",
        "https://www.microsoft.com",
        "https://www.apple.com/iphone",
        "https://www.netflix.com/browse",
        "https://www.reddit.com/r/programming",
        "https://www.youtube.com/watch",
        "https://docs.python.org/3/",
        "https://www.bbc.com/news",
        "https://www.nytimes.com/section/world",
        "https://www.linkedin.com/feed",
        "https://www.facebook.com/messages",
        "https://mail.google.com/mail",
        "https://www.instagram.com/explore",
        "https://twitter.com/home",
        "https://www.ebay.com/deals",
        "https://www.walmart.com/grocery"
    ]
    
    # Phishing URLs (label = 1)
    phishing_urls = [
        "http://secure-paypal-login.xyz/verify?account=12345",
        "http://192.168.1.1/bank/login.php",
        "http://bit.ly/2xfh9k-secure-banking-update",
        "http://www.goog1e.com/signin/verify-account",
        "http://amazon-security-alert.com/update_payment_info.html",
        "http://paypal-verify-account.com/login/secure",
        "http://appleid-unlock.net/verify?id=12345",
        "http://netflix-billing-update.xyz/payment",
        "http://secure-banking-login.online/account/verify",
        "http://173.194.122.219/google/signin",
        "http://microsoft-account-verify.info/update",
        "http://chase-bank-alert.net/secure/login.php",
        "http://amazon-account-suspended.com/reactivate",
        "http://facebook-security-check.org/verify",
        "http://instagram-copyright-notice.net/appeal",
        "http://twitter-account-verify.info/confirm",
        "http://linkedin-connection-request.xyz/accept",
        "http://wellsfargo-secure-login.online/banking",
        "http://irs-tax-refund-pending.com/claim",
        "http://fedex-package-tracking.xyz/delivery"
    ]
    
    return legitimate_urls, phishing_urls


def train_and_save_model():
    """
    Main training function
    """
    print("=" * 60)
    print("PHISHING DETECTION MODEL TRAINING")
    print("=" * 60)
    
    # Initialize detector
    detector = PhishingDetector()
    
    # Get training data
    print("\n[1] Loading training data...")
    legitimate_urls, phishing_urls = create_extended_training_data()
    
    print(f"    - Legitimate URLs: {len(legitimate_urls)}")
    print(f"    - Phishing URLs: {len(phishing_urls)}")
    print(f"    - Total samples: {len(legitimate_urls) + len(phishing_urls)}")
    
    # Extract features
    print("\n[2] Extracting features from URLs...")
    training_data = []
    labels = []
    
    # Process legitimate URLs
    for url in legitimate_urls:
        features = detector.extract_url_features(url)
        training_data.append(features)
        labels.append(0)  # 0 = legitimate
    
    # Process phishing URLs
    for url in phishing_urls:
        features = detector.extract_url_features(url)
        training_data.append(features)
        labels.append(1)  # 1 = phishing
    
    print(f"    ✓ Extracted features from {len(training_data)} URLs")
    
    # Train the model
    print("\n[3] Training Random Forest model...")
    detector.train_model(training_data, labels)
    print("    ✓ Model training complete!")
    
    # Save the model
    print("\n[4] Saving model to disk...")
    detector.save_model('phishing_model.pkl')
    print("    ✓ Model saved successfully!")
    
    # Test the model
    print("\n[5] Testing model with sample URLs...")
    print("-" * 60)
    
    test_urls = [
        ("https://www.google.com", "Legitimate"),
        ("http://paypal-verify.xyz/login", "Phishing"),
        ("https://github.com", "Legitimate"),
        ("http://192.168.1.1/bank/secure", "Phishing")
    ]
    
    correct = 0
    for url, expected in test_urls:
        result = detector.predict(url)
        predicted = "Phishing" if result['is_phishing'] else "Legitimate"
        is_correct = predicted == expected
        correct += is_correct
        
        status = "✓" if is_correct else "✗"
        print(f"{status} {url}")
        print(f"  Expected: {expected} | Predicted: {predicted} | Confidence: {result['confidence']:.1f}%")
    
    accuracy = (correct / len(test_urls)) * 100
    print("-" * 60)
    print(f"\nTest Accuracy: {accuracy:.1f}% ({correct}/{len(test_urls)} correct)")
    
    print("\n" + "=" * 60)
    print("TRAINING COMPLETE!")
    print("=" * 60)
    print("\nYou can now use the trained model by running:")
    print("  python phishing_detector.py")
    print("\nOr import it in your own code:")
    print("  from phishing_detector import PhishingDetector")
    print("  detector = PhishingDetector()")
    print("  detector.load_model('phishing_model.pkl')")
    print("=" * 60)


if __name__ == "__main__":
    train_and_save_model()
```

---

## **Updated Project Structure**

Now your project will have these files:
```
phishing-detector/
│
├── phishing_detector.py    # Main detection code with PhishingDetector class
├── train_model.py          # Separate training script (optional)
├── requirements.txt        # Python dependencies
├── README.md              # Project documentation
├── .gitignore            # Git ignore rules
└── phishing_model.pkl    # Trained model (generated after running)