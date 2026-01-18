import pickle
import os
import re
from urllib.parse import urlparse


def extract_features(url):

    features = {}

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        full_url = url.lower()
    except:
        return None

    features['url_length'] = len(url)
    features['domain_length'] = len(domain)
    features['path_length'] = len(path)
    features['dot_count'] = domain.count('.')
    features['hypen_count'] = domain.count('-')
    features['slash_count'] = path.count('/')
    features['underscore_count'] = full_url.count('_')
    features['digit_count'] = sum(c.isdigit() for c in domain)

    ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    features['has_ip'] = 1 if re.search(ip_pattern, url) else 0
    features['has_at'] = 1 if '@' in full_url else 0
    features['is_https'] = 1 if url.startswith('https://') else 0
    suspicious_words = ['login', 'verify', 'secure', 'account', 'update', 
                       'confirm', 'suspend', 'bank', 'password', 'click']
    features['suspicious_word_count'] = sum(1 for word in suspicious_words if word in full_url)


    ph_brands = ['gcash', 'maya', 'paymaya', 'bpi', 'bdo', 'unionbank', 'metrobank']
    features['has_ph_brand'] = 1 if any(brand in full_url for brand in ph_brands) else 0
    features['domain_entropy'] = calculate_entropy(domain)
    features['subdomain_count'] = domain.count('.') - 1 if '.' in domain else 0

    return features

def calculate_entropy(text):
    if not text:
        return 0
    
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    
    import math
    entropy = 0
    length = len(text)
    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability) 
    return round(entropy, 2)

def features_to_list(features_dict):

    feature_order = [
        'url_length', 'domain_length', 'path_length', 'dot_count',
        'hypen_count', 'slash_count', 'underscore_count', 'digit_count',
        'has_ip', 'has_at', 'is_https', 'suspicious_word_count',
        'has_ph_brand', 'domain_entropy', 'subdomain_count'
    ]
    return [features_dict.get(feature, 0) for feature in feature_order]


def train_model(csv_path):

    import pandas as pd
    from sklearn.model_selection import train_test_split
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import accuracy_score, classification_report


    print("\n"+"="*60)
    print("Training ML model")
    print("="*60)


    print("\n Loading dataset...")
    df = pd.read_csv(csv_path)
    print(f" Loaded{len(df)} Urls ({sum(df['label']==0)} safe, {sum(df['label']==1)} phishing)")

    print("\n Extracting features...")
    features_list = []
    labels = []

    for _, row in df.iterrows():
        features = extract_features(row['url'])
        if features:
            features_list.append(features_to_list(features))
            labels.append(row['label'])
    print(f" Extracted features for {len(features_list)} urls")


    X_train, X_test, y_train, y_test = train_test_split(features_list, labels, test_size=0.2, random_state=42)

    print("\n Data split:")
    print(f" Training set: {len(X_train)} urls")
    print(f" Testing: {len(X_test)} urls")

    print("\n Training model...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)

    print(" Training Complete!")
    print(" Evaluating model...")
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f" Accuracy: {accuracy* 100:.2f}%")


    print("\n Classification report:")
    print(classification_report(y_test, y_pred, target_names=['safe', 'phishing']))

    print("\n Feature Importance (Top 5):")
    feature_names = [
        'url_length', 'domain_length', 'path_length', 'dot_count',
        'hyphen_count', 'slash_count', 'underscore_count', 'digit_count',
        'has_ip', 'has_at', 'is_https', 'suspicious_word_count',
        'has_ph_brand', 'domain_entropy', 'subdomain_count'
    ]
    importances = list(zip(feature_names, model.feature_importances_))
    importances.sort(key=lambda x: x[1], reverse=True)
    for name, importance in importances[:5]:
        print(f"   {name}: {importance:.3f}")
    
    return model

def save_model(model, path):
    with open(path, 'wb') as f:
        pickle.dump(model, f)
    print(f"Model saved to {path}")

def load_model(path):
    with open(path, 'rb') as f:
        return pickle.load(f)

def predict_url(model, url):

    features = extract_features(url)
    if not features:
        return None, None
    
    features_list = features_to_list(features)
    prediction = model.predict([features_list])[0]
    probability = model.predict_proba([features_list])[0][prediction]
    
    return prediction, probability
    
    



if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "train":
        model = train_model("data/training_urls.csv")

        os.makedirs("models", exist_ok=True)
        save_model(model, "models/ml_model.pkl")
    
        print("\n" + "=" * 60)
        print(" TESTING PREDICTIONS")
        print("=" * 60)

        test_urls = [
            "https://www.gcash.com/send-money",
            "https://gcash-verify-account.com/login/secure/update",
            "http://192.168.1.1/bank/login",
            "https://bit.ly/3xYz123",
        ]
        
        for url in test_urls:
            pred, prob = predict_url(model, url)
            label = " Phishing" if pred == 1 else " Safe"
            print(f"\n   URL: {url}")
            print(f"   Prediction: {label} ({prob * 100:.1f}% confidence)")

    else:
        print("Usage: python ml_classifier.py train")
        print("\nTesting feature extraction...")
        test_url = "https://gcash-verify-account.com/login"
        features = extract_features(test_url)
        print(f"\nFeatures for: {test_url}")
        for name, value in features.items():
            print(f"   {name}: {value}")
    
            
