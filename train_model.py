import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import pickle

print("--- STARTING TRAINING ---")

def train():
    # 1. Load Data (Handle Encoding issues)
    try:
        data = pd.read_csv('phishing.csv', encoding='utf-8')
    except UnicodeDecodeError:
        print("⚠️  UTF-8 encoding failed. Switching to 'latin-1'...")
        data = pd.read_csv('phishing.csv', encoding='latin-1')
    except FileNotFoundError:
        print("❌ ERROR: 'phishing.csv' not found. Please download it first.")
        return

    print(f"✅ Dataset loaded! Total rows: {len(data)}")

    # 2. Select ONLY the 4 robust features (No Web_Traffic)
    selected_features = [
        'SSLfinal_State', 
        'URL_of_Anchor', 
        'Prefix_Suffix', 
        'Domain_registeration_length'
    ]
    
    # Check for missing columns
    missing_cols = [col for col in selected_features if col not in data.columns]
    if missing_cols:
        print(f"❌ ERROR: Your CSV is missing these columns: {missing_cols}")
        return

    X = data[selected_features]
    
    # Handle Target Column
    if 'Result' in data.columns:
        y = data['Result']
    elif 'class' in data.columns:
        y = data['class']
    else:
        y = data.iloc[:, -1]

    # 3. Train the Model
    print(f"Training model on {X.shape[1]} features...")
    model = RandomForestClassifier(n_estimators=30, random_state=42)
    model.fit(X, y)

    # 4. Save the Model
    with open('model.pkl', 'wb') as file:
        pickle.dump(model, file)

    print("✅ SUCCESS: New 'model.pkl' created!")

if __name__ == "__main__":
    train()