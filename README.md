# 🛡️ Q-Guard: The Anti-Quishing Tool

> A cybersecurity tool that detects malicious QR codes targeting Philippine digital wallets like **GCash** and **Maya**.

![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)
![ML](https://img.shields.io/badge/ML-Scikit--Learn-orange.svg)
![OpenCV](https://img.shields.io/badge/OpenCV-Computer%20Vision-green.svg)
![Streamlit](https://img.shields.io/badge/Streamlit-Web%20App-red.svg)

---

## 🎯 What is Quishing?

**Quishing** (QR + Phishing) is a cyberattack where scammers use QR codes to redirect victims to fake websites. In the Philippines, these attacks often target:

- 💚 **GCash** users
- 💜 **Maya (PayMaya)** users  
- 🏦 **Bank customers** (BPI, BDO, UnionBank, etc.)

Q-Guard scans QR codes and analyzes the URLs to detect if they're malicious.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 📷 **Real-time QR Scanning** | Uses webcam to detect and decode QR codes |
| 🔗 **URL Shortener Detection** | Follows redirects to reveal hidden URLs |
| 🤖 **ML-Based Detection** | Random Forest model trained on PH scam patterns |
| 📋 **Rule-Based Analysis** | Checks for suspicious keywords, IP addresses, typosquatting |
| 🌐 **Web Interface** | User-friendly Streamlit GUI |

---

## 🏗️ Architecture

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│  📷 QR Scanner  │ ──► │  🔍 URL Analyzer │ ──► │  🤖 ML Model    │
│  (OpenCV)       │     │  (Rule-based)    │     │  (Scikit-learn) │
└─────────────────┘     └─────────────────┘     └─────────────────┘
                                    │
                                    ▼
                        ┌─────────────────┐
                        │  🌐 Streamlit   │
                        │  Web Interface  │
                        └─────────────────┘
```

---

## 🚀 Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/q-guard.git
cd q-guard
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Train the ML Model
```bash
python src/ml_classifier.py train
```

### 4. Run the Web App
```bash
streamlit run app/streamlit_app.py
```

### 5. Or Run the Camera Scanner
```bash
python src/qr_scanner.py
```

---

## 📁 Project Structure

```
q-guard/
├── README.md                 # This file
├── requirements.txt          # Python dependencies
├── app/
│   └── streamlit_app.py      # Web GUI
├── src/
│   ├── qr_scanner.py         # Camera-based QR scanning
│   ├── url_analyzer.py       # URL analysis & redirect following
│   └── ml_classifier.py      # ML model training & prediction
├── data/
│   └── training_urls.csv     # Training dataset
└── models/
    └── ml_model.pkl          # Trained ML model
```

---

## 🧠 How It Works

### Detection Methods

1. **Trusted Domain Whitelist**
   - Verifies if URL belongs to legitimate PH services (gcash.com, maya.ph, etc.)

2. **Suspicious Feature Detection**
   - URL length, suspicious keywords, IP addresses
   - Brand impersonation (e.g., `gcash-verify.com`)
   - URL obfuscation (@ symbols, excessive subdomains)

3. **Machine Learning Classification**
   - Random Forest classifier
   - 15 features extracted from URL structure
   - Trained on Philippine-specific scam patterns

### ML Features Used

| Feature | Description |
|---------|-------------|
| `url_length` | Total URL length |
| `domain_entropy` | Randomness measure (high = suspicious) |
| `suspicious_word_count` | Count of words like "verify", "login" |
| `has_ip` | URL uses IP instead of domain |
| `has_ph_brand` | Contains PH brand names |

---

## 🇵🇭 Philippine Context

This tool is specifically designed for the Philippine market:

- **Trusted Domains**: GCash, Maya, BPI, BDO, UnionBank, etc.
- **Local Scam Patterns**: Trained on Filipino scam URL patterns
- **Tagalog Keywords**: Can be extended for local language detection

---

## 📊 Model Performance

```
              precision    recall  f1-score   support

        safe       1.00      1.00      1.00         2
    phishing       1.00      1.00      1.00         3

    accuracy                           1.00         5
```

> ⚠️ Note: High accuracy is due to small dataset. For production, use a larger dataset.

---

## 🛠️ Tech Stack

| Technology | Purpose |
|------------|---------|
| **Python 3.10+** | Core language |
| **OpenCV** | Webcam capture & image processing |
| **Pyzbar** | QR code decoding |
| **Scikit-learn** | Machine learning |
| **Pandas** | Data manipulation |
| **Streamlit** | Web interface |
| **Requests** | HTTP requests for redirect following |

---

## 🔮 Future Improvements

- [ ] Expand training dataset (1000+ URLs)
- [ ] Add VirusTotal API integration
- [ ] Mobile app version (React Native)
- [ ] Browser extension
- [ ] Real-time threat intelligence feeds

---

## 👨‍💻 Author

**Mark Christian Anub**  
Cybersecurity enthusiast from the Philippines 🇵🇭

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).

---

## ⚠️ Disclaimer

This tool is for educational purposes. Always verify suspicious URLs through multiple sources. The author is not responsible for any misuse of this tool.
