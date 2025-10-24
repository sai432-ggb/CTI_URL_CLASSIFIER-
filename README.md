🛡️ CTI-NLP Dual-Mode Cyber Threat Analyzer

This project is a Cyber Threat Intelligence (CTI) platform that uses Machine Learning (ML) and Natural Language Processing (NLP) techniques to provide dual-mode analysis of security data:

CTI Report Analysis: Classifying threats based on structured data (Sentiment and Severity Scores).

URL Threat Analysis: Detecting malicious URLs based on lexical features.

The application is built using a lightweight Python Flask API for the backend and a responsive, single-file HTML/JavaScript dashboard for the frontend, making it robust and easy to deploy.

✨ Key Features

Dual-Mode Interface: Seamlessly switch between CTI Report Analysis and URL Threat Analysis.

Machine Learning Integration: Uses scikit-learn models (trained via model_training.ipynb) for fast, real-time predictions.

Threat Classification: Classifies threats into categories like DDoS, Malware, Phishing, and Ransomware.

Risk Scoring: Displays a clear Risk Score (0-100) and a Detection Status.

Real-time Visualization: Displays threat probability distributions using Chart.js graphs.

🏗️ Project Architecture

The project follows a standard three-tier architecture:

Component

File

Description

Frontend (Dashboard)

index.html

Single-file HTML/Tailwind CSS/JavaScript UI for user input and visualization. It calls the Flask API endpoints via JavaScript fetch.

Backend (API)

app.py

Python Flask application that loads the trained models and exposes two REST API endpoints for analysis.

Model/Training

model_training.ipynb

Jupyter Notebook containing all ML logic: feature engineering, training, and saving two separate models (.pkl files) for the two different tasks.

Data Storage

data/ folder

Contains the input CSV files (url_dataset.csv, cyber-threat-intelligence-all.csv, etc.).

🛠️ Setup and Installation

This project requires Python 3.x and the following libraries.

1. Prerequisites

Make sure you have Python installed. Then, run this command in your terminal to install dependencies:

pip install Flask numpy pandas scikit-learn


2. File Structure

Ensure your project folder has the following structure (you must create the data folder):

CTI_PROJECT/
├── data/
│   ├── url_dataset.csv         # Data for URL Model (must have 'url' and 'label' columns)
│   └── cyber-threat-intelligence-all.csv # Data for CTI Report Model
├── app.py                      # Flask Backend API
├── index.html                  # Frontend Dashboard
└── model_training.ipynb        # Jupyter Notebook (used for training)


unning the Application

Step 1: Train and Prepare Models

You must run the notebook to train the models and create the necessary .pkl files.

Open model_training.ipynb in a Jupyter environment (or Colab).

Run all cells.

Verify that the following files are created in your root directory:

model.pkl

feature_list.pkl

threat_encoder.pkl

url_model.pkl

url_feature_names.pkl

Step 2: Start the Backend API

Open your first terminal window, navigate to your project directory, and run the Flask app. Keep this window open.

python app.py


You should see confirmation that the API is running on http://127.0.0.1:5000/.

Step 3: Serve the Frontend

To avoid cross-origin (CORS) issues when the browser accesses the API, you must serve the HTML file using a local web server.

Open a second terminal window and navigate to the project directory.

Run the simple Python HTTP server:

python -m http.server 8000


Step 4: Access the Dashboard

Open your web browser and navigate to:

[http://127.0.0.1:8000/index.html](http://127.0.0.1:8000/index.html)


You can now use the dual-mode interface to test:

URL Threat Analysis: Enter a URL (try https://www.google.com or a simulated malicious one like http://paypal-login-secure.com).

CTI Report Analysis: Enter values for Sentiment and Severity (e.g., Sentiment: 0.2, Severity: 5) to see the classification.