# --- Flask CTI Analysis API Backend (app.py) ---
from flask import Flask, request, jsonify
from flask_cors import CORS
import pickle
import pandas as pd
import numpy as np
import time
import re

app = Flask(__name__)
CORS(app)

# --- Global Model Assets ---
MODEL = None
FEATURE_NAMES = None
THREAT_ENCODER = None

URL_MODEL = None
URL_FEATURE_NAMES = None
URL_CLASSES = None

def load_models():
    global MODEL, FEATURE_NAMES, THREAT_ENCODER, URL_MODEL, URL_FEATURE_NAMES, URL_CLASSES
    
    try:
        with open('model.pkl', 'rb') as f: 
            MODEL = pickle.load(f)
        with open('feature_list.pkl', 'rb') as f: 
            FEATURE_NAMES = pickle.load(f)
        with open('threat_encoder.pkl', 'rb') as f: 
            THREAT_ENCODER = pickle.load(f)
        print("CTI Report Models loaded successfully!")
        print(f"   Features: {FEATURE_NAMES}")
        print(f"   Threat Classes: {THREAT_ENCODER.classes_}")
    except Exception as e:
        print(f"ERROR: Could not load CTI models: {e}")
        return False

    try:
        with open('url_model.pkl', 'rb') as f: 
            URL_MODEL = pickle.load(f)
        with open('url_feature_names.pkl', 'rb') as f: 
            URL_FEATURE_NAMES = pickle.load(f)
        
        # Get classes from model if available
        if hasattr(URL_MODEL, 'classes_'):
            URL_CLASSES = list(URL_MODEL.classes_)
        else:
            URL_CLASSES = ['Benign', 'Phishing', 'Malware']
            
        print("URL Model loaded successfully!")
        print(f"   Features: {URL_FEATURE_NAMES}")
        print(f"   Classes: {URL_CLASSES}")
    except Exception as e:
        print(f"ERROR: Could not load URL model: {e}")
        return False

    return True

def extract_url_features(url):
    """Extract features from URL for model prediction"""
    features = {}
    features['url_length'] = len(url)
    features['num_dots'] = url.count('.')
    features['has_ip'] = int(bool(re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url)))
    features['has_at_symbol'] = int('@' in url)
    features['num_hyphens'] = url.count('-')
    
    return [features.get(name, 0) for name in URL_FEATURE_NAMES]

def calculate_cti_risk_score(sentiment, severity, prediction_proba, predicted_class):
    """Calculate risk score for CTI report analysis"""
    predicted_class_str = str(predicted_class).lower()
    
    # If predicted as Benign/Safe, return low risk
    if predicted_class_str in ['benign', 'safe', 'normal']:
        return min(25, round((1 - sentiment) * 30))
    
    # For malicious predictions
    severity_weight = severity * 15
    sentiment_risk = (1.0 - sentiment) * 20
    confidence_weight = prediction_proba * 40
    
    total_score = severity_weight + sentiment_risk + confidence_weight
    return min(100, max(30, round(total_score)))

def calculate_url_risk_score(prediction_proba, predicted_class_index, features):
    """Calculate risk score for URL analysis"""
    # Convert index to class name
    predicted_class = URL_CLASSES[predicted_class_index]
    predicted_class_str = str(predicted_class).lower()
    
    # If model predicts Benign with good confidence, return low risk
    if predicted_class_str in ['benign', 'safe', 'normal']:
        if prediction_proba > 0.6:
            return min(20, round((1 - prediction_proba) * 50))
        else:
            return min(40, round((1 - prediction_proba) * 80))
    
    # For malicious predictions (Phishing, Malware, etc.)
    base_risk = prediction_proba * 70
    
    # Add risk based on suspicious URL characteristics
    url_length_risk = min(15, features[0] / 10)  # url_length
    suspicious_chars = (features[2] + features[3]) * 10  # has_ip + has_at_symbol
    
    total_risk = base_risk + url_length_risk + suspicious_chars
    return min(100, max(65, round(total_risk)))

@app.route('/analyze', methods=['POST'])
def analyze_data():
    """CTI Report Analysis Endpoint"""
    if MODEL is None or THREAT_ENCODER is None:
        return jsonify({"error": "CTI Report Model not loaded"}), 500
    
    try:
        data = request.get_json()
        sentiment = float(data.get('sentiment', 0.5))
        severity = int(data.get('severity', 3))

        # Create input dataframe
        input_data = np.array([[sentiment, severity]])
        input_df = pd.DataFrame(input_data, columns=FEATURE_NAMES)

        # Get prediction
        prediction_encoded = MODEL.predict(input_df)[0]
        prediction_proba = MODEL.predict_proba(input_df)[0]
        
        # Get threat categories
        if hasattr(THREAT_ENCODER, 'classes_'):
            categories = list(THREAT_ENCODER.classes_)
        else:
            categories = ['DDoS', 'Malware', 'Phishing', 'Ransomware']
        
        predicted_threat = THREAT_ENCODER.inverse_transform([prediction_encoded])[0]
        confidence_proba = prediction_proba[prediction_encoded]

        # Calculate risk score
        risk_score = calculate_cti_risk_score(sentiment, severity, confidence_proba, predicted_threat)
        
        # Determine if malicious (convert to string first)
        predicted_threat_str = str(predicted_threat).lower()
        is_malicious = predicted_threat_str not in ['benign', 'safe', 'normal']

        response = {
            "status": "success",
            "detection": "MALICIOUS" if is_malicious else "BENIGN",
            "classification": str(predicted_threat),
            "risk_score": int(risk_score),
            "confidence_percent": round(float(confidence_proba) * 100, 2),
            "threat_categories": categories,
            "threat_probabilities": [round(float(p) * 100, 2) for p in prediction_proba],
            "analysis_time_ms": round(time.time() * 1000, 2)
        }
        
        print(f"CTI Analysis: Sentiment={sentiment}, Severity={severity} → {predicted_threat} (Risk: {risk_score})")
        return jsonify(response)
        
    except Exception as e:
        print(f" Error in /analyze: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({"error": f"Server Error: {str(e)}"}), 500

@app.route('/analyze_url', methods=['POST'])
def analyze_url():
    """URL Threat Analysis Endpoint"""
    if URL_MODEL is None:
        return jsonify({"error": "URL Model not loaded"}), 500
    
    try:
        data = request.get_json()
        url = data.get('url', '')
        
        if not url:
            return jsonify({"error": "URL is required"}), 400

        # Extract features
        features_list = extract_url_features(url)
        input_df = pd.DataFrame([features_list], columns=URL_FEATURE_NAMES)

        # Get prediction probabilities
        prediction_proba = URL_MODEL.predict_proba(input_df)[0]
        prediction_encoded = int(np.argmax(prediction_proba))
        
        # Get the class name as string
        predicted_class = str(URL_CLASSES[prediction_encoded])
        confidence_proba = float(prediction_proba[prediction_encoded])

        # Calculate risk score (pass index instead of class name)
        risk_score = calculate_url_risk_score(confidence_proba, prediction_encoded, features_list)
        
        # Determine if malicious
        predicted_class_lower = predicted_class.lower()
        is_malicious = predicted_class_lower not in ['benign', 'safe', 'normal']

        response = {
            "status": "success",
            "detection": "MALICIOUS" if is_malicious else "BENIGN",
            "classification": predicted_class,
            "risk_score": int(risk_score),
            "confidence_percent": round(confidence_proba * 100, 2),
            "threat_categories": [str(c) for c in URL_CLASSES],
            "threat_probabilities": [round(float(p) * 100, 2) for p in prediction_proba],
            "analysis_time_ms": round(time.time() * 1000, 2)
        }
        
        print(f"URL Analysis: {url[:60]}... → {predicted_class} (Confidence: {confidence_proba:.2%}, Risk: {risk_score})")
        return jsonify(response)
        
    except Exception as e:
        print(f"Error in /analyze_url: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({"error": f"Server Error: {str(e)}"}), 500

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "cti_model_loaded": MODEL is not None,
        "url_model_loaded": URL_MODEL is not None,
        "timestamp": time.time()
    })

if __name__ == '__main__':
    print("Starting CTI-NLP Dual-Mode Threat Analyzer API...")
    print("=" * 60)
    
    if load_models():
        print("=" * 60)
        print(" All models loaded successfully!")
        print(f" Server running on http://0.0.0.0:5000/")
        print(f" CTI endpoint: POST /analyze")
        print(f"URL endpoint: POST /analyze_url")
        print(f" Health check: GET /health")
        print("=" * 60)
        app.run(host='0.0.0.0', port=5000, debug=True)
    else:
        print("=" * 60)
        print(" Failed to load models. Please check your .pkl files!")
        print("=" * 60)