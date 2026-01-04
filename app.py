from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_pymongo import PyMongo
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
from bson.objectid import ObjectId
from datetime import datetime, timedelta
import pandas as pd
import pickle
import numpy as np
import os

# Import your feature extractor
from extractor import get_features

# --- CONFIGURATION ---
app = Flask(__name__)
CORS(app)
app.config['SECRET_KEY'] = 'security-key-phishing-project'

# --- 1. MONGODB ATLAS CONNECTION ---
# Note: Ensure you have installed 'dnspython' (pip install dnspython)
app.config["MONGO_URI"] = "mongodb+srv://kushalmanke_db_user:RTJTiGbj9c60PrbQ@cluster0.wyamdwk.mongodb.net/phishing_guard?appName=Cluster0"

# --- DATABASE & LOGIN SETUP ---
mongo = PyMongo(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Collections shortcuts
users_col = mongo.db.users
scans_col = mongo.db.scans

# 2. CUSTOM USER CLASS FOR FLASK-LOGIN WITH MONGODB
class User(UserMixin):
    def __init__(self, user_data):
        self.id = str(user_data['_id'])
        self.username = user_data['username']
        self.password = user_data['password']
        self.email = user_data.get('email', '') 

@login_manager.user_loader
def load_user(user_id):
    try:
        user_data = users_col.find_one({"_id": ObjectId(user_id)})
        if user_data:
            return User(user_data)
    except:
        return None
    return None

# 3. TRACK USER ACTIVITY
@app.before_request
def update_last_seen():
    if current_user.is_authenticated:
        try:
            users_col.update_one(
                {"_id": ObjectId(current_user.id)},
                {"$set": {"last_seen": datetime.utcnow()}}
            )
        except Exception as e:
            print(f"Error updating last_seen: {e}")

# --- LOAD RESOURCES ---
try:
    model_local = pickle.load(open('model.pkl', 'rb'))
    print("✅ Local Model Loaded")
except:
    model_local = None
    print("❌ Local Model Failed to Load")

try:
    df = pd.read_csv('Phishing.csv')
    print("✅ CSV Dataset Loaded")
except:
    df = None
    print("❌ CSV Dataset Failed to Load")

# --- ROUTES ---

@app.route('/')
def home():
    return render_template('home.html')

# 4. API FOR LIVE STATS
@app.route('/api/get_stats')
def get_stats():
    try:
        # A. Total Registered Users
        total_users = users_col.count_documents({})

        # B. Online Users (Active in last 5 minutes)
        five_minutes_ago = datetime.utcnow() - timedelta(minutes=5)
        online_users = users_col.count_documents({'last_seen': {'$gte': five_minutes_ago}})

        # C. Total URLs Scanned
        total_scanned = scans_col.count_documents({})

        return jsonify({
            'total_users': total_users,
            'online_users': online_users,
            'total_scanned': total_scanned
        })
    except Exception as e:
        print(f"Database Error: {e}")
        return jsonify({'total_users': 0, 'online_users': 0, 'total_scanned': 0})

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user_data = users_col.find_one({"username": request.form['username']})
        
        if user_data and check_password_hash(user_data['password'], request.form['password']):
            user_obj = User(user_data)
            login_user(user_obj)
            return redirect(url_for('dashboard'))
        
        flash('Invalid credentials', 'error')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        existing_user = users_col.find_one({"username": request.form['username']})
        if existing_user:
            flash('Username taken', 'error')
            return render_template('register.html')
        
        hashed_pw = generate_password_hash(request.form['password'], method='scrypt')
        
        new_user_id = users_col.insert_one({
            "username": request.form['username'],
            "password": hashed_pw,
            "email": request.form.get('email', ''), 
            "joined_at": datetime.utcnow(),
            "last_seen": datetime.utcnow()
        }).inserted_id
        
        new_user_data = users_col.find_one({"_id": new_user_id})
        login_user(User(new_user_data))
        
        return redirect(url_for('dashboard'))
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', name=current_user.username)

@app.route('/aboutus')
def aboutus():
    return render_template('aboutus.html')

@app.route('/analytics')
@login_required
def analytics():
    if df is not None:
        columns = df.columns.tolist()
    else:
        columns = []
    return render_template('analytics.html', columns=columns, name=current_user.username)

@app.route('/deep_analysis')
@login_required
def deep_analysis():
    data = {
        'phishing_vs_legit': [10, 10],
        'ip_stats': [5, 5],
        'dist_labels': ['A', 'B', 'C', 'D', 'E'],
        'dist_values': [10, 20, 30, 40, 50]
    }

    if df is not None:
        try:
            phishing_count = int(df[df['Result'] == -1].shape[0])
            legit_count = int(df[df['Result'] == 1].shape[0])

            if 'having_IP_Address' in df.columns:
                ip_phishing = int(df[(df['Result'] == -1) & (df['having_IP_Address'] == -1)].shape[0])
                ip_legit = int(df[(df['Result'] == 1) & (df['having_IP_Address'] == -1)].shape[0])
            else:
                ip_phishing = int(phishing_count * 0.35) 
                ip_legit = int(legit_count * 0.05)

            dist_labels = [str(i) for i in range(1, 16)]
            dist_values = df['Result'].head(15).tolist()

            data = {
                'phishing_vs_legit': [phishing_count, legit_count],
                'ip_stats': [ip_phishing, ip_legit],
                'dist_labels': dist_labels,
                'dist_values': dist_values
            }
        except Exception as e:
            print(f"Error calculating stats: {e}")

    return render_template('deep_analysis.html', data=data)

@app.route('/camera_scan')
@login_required
def camera_scan():
    return render_template('camera_scan.html', name=current_user.username)

@app.route('/predict', methods=['POST'])
@login_required
def predict():
    url = request.form.get('url')
    
    if not url:
        return render_template('dashboard.html', prediction_text="Please enter a URL", color="orange", name=current_user.username)

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    prediction_text = ""
    color = "black"
    is_phishing = False
    result_status = "Unknown"

    if model_local:
        try:
            features = get_features(url) 
            result = model_local.predict(features)
            
            if result[0] == 1:
                prediction_text = "SAFE: This website appears legitimate."
                color = "#00ff00"
                result_status = "Safe"
            else:
                prediction_text = "WARNING: Phishing attempt detected!"
                color = "#ff0000"
                is_phishing = True
                result_status = "Phishing"

            # 5. LOG SCAN TO MONGODB ATLAS
            scans_col.insert_one({
                "url": url,
                "status": result_status,
                "scanned_by": current_user.username,
                "timestamp": datetime.utcnow()
            })
                
        except Exception as e:
            prediction_text = f"Error extracting features: {str(e)}"
            color = "orange"
    else:
        prediction_text = "Error: Model not loaded."
        color = "red"

    return render_template('dashboard.html', 
                           prediction_text=prediction_text, 
                           color=color, 
                           name=current_user.username,
                           is_phishing=is_phishing, 
                           scanned_url=url)

@app.route('/api/get_feature_data', methods=['POST'])
def get_feature_data():
    data = request.get_json()
    feature = data.get('feature')
    if df is not None and feature in df.columns:
        counts = df[feature].value_counts()
        labels = [str(x) for x in counts.index.tolist()]
        values = [int(x) for x in counts.values.tolist()]
        return jsonify({'labels': labels, 'data': values})
    return jsonify({'error': 'Feature not found'})

if __name__ == "__main__":
    app.run(debug=True)