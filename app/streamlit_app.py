import streamlit as st
import sys
import os
import cv2
import numpy as np
from PIL import Image
from pyzbar.pyzbar import decode

# Add the project root to path so we can import our modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.url_analyzer import analyze_url, is_url_shortener, follow_redirects
from src.ml_classifier import extract_features, load_model, predict_url


st.set_page_config(page_title="Q-Guard")

st.markdown("""
<style>
    .main-header {
        text-align: center;
        padding: 20px;
    }
    .safe-box {
        background-color: #d4edda;
        border: 2px solid #28a745;
        border-radius: 10px;
        padding: 20px;
        text-align: center;
    }
    .danger-box {
        background-color: #f8d7da;
        border: 2px solid #dc3545;
        border-radius: 10px;
        padding: 20px;
        text-align: center;
    }
    .warning-box {
        background-color: #fff3cd;
        border: 2px solid #ffc107;
        border-radius: 10px;
        padding: 20px;
        text-align: center;
    }
    .feature-card {
        background-color: #f8f9fa;
        border-radius: 10px;
        padding: 15px;
        margin: 10px 0;
    }
</style>
""", unsafe_allow_html=True)


# Header


st.markdown("<h1 class='main-header'>Q-Guard</h1>", unsafe_allow_html=True)
st.markdown("<p style='text-align: center; font-size: 1.2em;'>The Anti-Quishing Tool for Philippines</p>", unsafe_allow_html=True)
st.markdown("<p style='text-align: center; color: gray;'>Protecting you from malicious QR codes targeting GCash, Maya, and more.</p>", unsafe_allow_html=True)
st.divider()

@st.cache_resource
def get_model():
    model_path = os.path.join(os.path.dirname(__file__), '..', 'models', 'ml_model.pkl')
    if os.path.exists(model_path):
        return load_model(model_path)
    return None
model = get_model()

# QR Decode Function
def decode_qr_from_image(image_input):
    """Decode QR code from an image."""
    img_array = np.array(image_input)
    if len(img_array.shape) == 3:
        img_array = cv2.cvtColor(img_array, cv2.COLOR_RGB2BGR)
    qr_codes = decode(img_array)
    if qr_codes:
        return qr_codes[0].data.decode('utf-8')
    return None

# URL Analysis
st.subheader("Analyze a URL")
url_input = st.text_input(
    "Enter a URL to check:",
    placeholder="https://example.com/...",
    help="Paste the URL from a QR code to check if it's safe"
)

# Camera scanning option
st.divider()
st.subheader("Or Scan a QR Code")
camera_image = st.camera_input("Take a photo of a QR code", key="camera")

if camera_image:
    image = Image.open(camera_image)
    qr_data = decode_qr_from_image(image)
    
    if qr_data:
        st.success(f"QR Code Found: `{qr_data}`")
        # Update the URL input with the scanned data
        url_input = qr_data
    else:
        st.error("No QR code found. Please try again with a clearer image.")

st.divider()

if st.button(" Analyze URL", type="primary", use_container_width=True):
    if url_input:
        with st.spinner("Analyzing URL..."):
            # Step 1: Check for URL shorteners first
            if is_url_shortener(url_input):
                st.warning("URL Shortener Detected! Following redirects...")
                final_url, hops = follow_redirects(url_input)

                if len(hops) > 1:
                    st.info("Redirect Chain:")
                    for i, hop in enumerate(hops):
                        st.text(f"  {'└─>' if i == len(hops)-1 else '├─>'} {hop}")
                    url_input = final_url
            
            # Step 2: Extract features (runs for ALL URLs)
            features = extract_features(url_input)

            if features:
                # Step 3: ML Prediction
                if model:
                    pred, prob = predict_url(model, url_input)
                    ml_verdict = "Phishing" if pred == 1 else "Safe"
                    ml_confidence = prob * 100
                else: 
                    ml_verdict = "Unknown"
                    ml_confidence = 0
                
                # Step 4: Rule-based Analysis
                verdict, score, reasons = analyze_url(url_input)

                st.divider()

                # Step 5: Display Results
                col1, col2 = st.columns(2)

                with col1:
                    st.markdown("### ML Prediction")
                    if ml_verdict == "Safe":
                        st.success(f" **SAFE** ({ml_confidence:.1f}% confidence)")
                    else:
                        st.error(f" **PHISHING** ({ml_confidence:.1f}% confidence)")
                
                with col2:
                    st.markdown("### Rule Analysis")
                    if verdict == "Safe":
                        st.success(f" **{verdict.upper()}**")
                    elif verdict == "Suspicious":
                        st.warning(f" **{verdict.upper()}** (Score: {score})")
                    else:
                        st.error(f" **{verdict.upper()}** (Score: {score})")
                
                # Show reasons
                if reasons:
                    st.markdown("### Warning Signs Detected:")
                    for reason in reasons:
                        st.markdown(f"- {reason}")
                
                # Show features (expandable)
                with st.expander("🔬 View Technical Details"):
                    st.markdown("**Extracted Features:**")
                    col1, col2, col3 = st.columns(3)
                    
                    feature_items = list(features.items())
                    third = len(feature_items) // 3
                    
                    with col1:
                        for name, value in feature_items[:third]:
                            st.metric(name, value)
                    with col2:
                        for name, value in feature_items[third:2*third]:
                            st.metric(name, value)
                    with col3:
                        for name, value in feature_items[2*third:]:
                            st.metric(name, value)
            else:
                st.error("Could not analyze this URL. Please check the format.")
    else:
        st.warning("Please enter a URL to analyze.")

# Sidebar
with st.sidebar:
    st.markdown("## About Q-Guard")
    st.markdown("""
    Q-Guard is an anti-quishing (QR phishing) tool designed to protect 
    Filipinos from scam QR codes targeting:
    
    - **GCash**
    - **Maya (PayMaya)**
    - **Philippine Banks**
    
    ---
    
    ### How It Works
    1. Scan QR code with your phone
    2. Copy the URL
    3. Paste it here to check!
    
    ---
    
    ### Detection Methods
    - **Machine Learning** - Trained on PH scam patterns
    - **Rule-Based** - Checks for known red flags
    - **Redirect Following** - Uncovers hidden URLs
    """)
    
    st.divider()
    
    st.markdown("### Try These Test URLs:")
    st.code("https://www.gcash.com/", language=None)
    st.code("https://gcash-verify-login.com/secure", language=None)
    st.code("http://192.168.1.1/bank", language=None)

    
# footer
st.divider()
st.markdown("""
<p style='text-align: center; color: gray; font-size: 0.8em;'>
     Q-Guard | Built for Cybersecurity Portfolio | Made in Philippines
</p>
""", unsafe_allow_html=True)
