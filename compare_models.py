import pandas as pd
import pickle
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, AdaBoostClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
import xgboost as xgb

print("--- STARTING ADVANCED TRAINING ---")

# 1. Load Data
try:
    df = pd.read_csv('phishing.csv', encoding='utf-8')
except:
    df = pd.read_csv('phishing.csv', encoding='latin-1')

# 2. Prepare Features (Using the 4 robust features)
features = ['SSLfinal_State', 'URL_of_Anchor', 'Prefix_Suffix', 'Domain_registeration_length']
X = df[features]

# Handle target column dynamically
if 'Result' in df.columns: y = df['Result']
elif 'class' in df.columns: y = df['class']
else: y = df.iloc[:, -1]

# 3. Split Data
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# 4. Define the 8 Algorithms
models = {
    "Logistic Regression": LogisticRegression(),
    "Decision Tree": DecisionTreeClassifier(),
    "Random Forest": RandomForestClassifier(n_estimators=50),
    "AdaBoost": AdaBoostClassifier(),
    "Gradient Boosting": GradientBoostingClassifier(),
    "K-Neighbors": KNeighborsClassifier(),
    "SVM": SVC(),
    "XGBoost": xgb.XGBClassifier(use_label_encoder=False, eval_metric='logloss')
}

# 5. Train & Compare
best_score = 0
best_model = None
best_name = ""

print(f"\n{'Algorithm':<25} | {'Accuracy':<10}")
print("-" * 40)

for name, model in models.items():
    try:
        model.fit(X_train, y_train)
        preds = model.predict(X_test)
        acc = accuracy_score(y_test, preds)
        
        print(f"{name:<25} | {acc:.4f}")
        
        if acc > best_score:
            best_score = acc
            best_model = model
            best_name = name
    except Exception as e:
        print(f"{name:<25} | FAILED ({str(e)})")

print("-" * 40)
print(f"🏆 Winner: {best_name} with {best_score:.4f} accuracy")

# 6. Save the Winner
with open('model.pkl', 'wb') as file:
    pickle.dump(best_model, file)
print(f"✅ Saved the best model to 'model.pkl'")