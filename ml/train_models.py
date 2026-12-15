import os
import time
import joblib
import pandas as pd
import matplotlib
matplotlib.use('Agg')  # Headless backend for Ubuntu terminals
import matplotlib.pyplot as plt

from sklearn.model_selection import StratifiedKFold, cross_validate, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import ConfusionMatrixDisplay

DATA_PATH = 'data/dataset.csv'
PLOT_PATH = 'results/confusion_matrices.png'
MODEL_OUT = 'controller/model.pkl'
SCALER_OUT = 'controller/scaler.pkl'

FEATURES = [
    'packet_rate', 'byte_rate', 'flow_count',
    'packets_per_flow', 'src_ip_entropy', 'paired_flow_ratio'
]


def main():
    df = pd.read_csv(DATA_PATH)
    X = df[FEATURES]
    y = df['label']
    print(f"Loaded {len(df)} rows from {DATA_PATH} | Class counts:\n{y.value_counts().to_dict()}\n")

    models = {
        'Random Forest': Pipeline([
            ('scaler', StandardScaler()),
            ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
        ]),
        'SVM (RBF)': Pipeline([
            ('scaler', StandardScaler()),
            ('clf', SVC(kernel='rbf', C=1.0, probability=True, random_state=42))
        ]),
        'KNN (k=5)': Pipeline([
            ('scaler', StandardScaler()),
            ('clf', KNeighborsClassifier(n_neighbors=5))
        ])
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scoring = ['accuracy', 'precision', 'recall', 'f1']

    results = []
    oof_preds = {}

    for name, pipe in models.items():
        scores = cross_validate(pipe, X, y, cv=cv, scoring=scoring)
        oof_preds[name] = cross_val_predict(pipe, X, y, cv=cv)

        # Fit on full dataset and time single-window inference
        pipe.fit(X, y)
        sample = X.iloc[[0]]
        t0 = time.perf_counter()
        for _ in range(200):
            pipe.predict(sample)
        latency_ms = ((time.perf_counter() - t0) / 200) * 1000

        results.append({
            'Model': name,
            'Accuracy':  f"{scores['test_accuracy'].mean():.4f} ± {scores['test_accuracy'].std():.4f}",
            'Precision': f"{scores['test_precision'].mean():.4f} ± {scores['test_precision'].std():.4f}",
            'Recall':    f"{scores['test_recall'].mean():.4f} ± {scores['test_recall'].std():.4f}",
            'F1-Score':  f"{scores['test_f1'].mean():.4f} ± {scores['test_f1'].std():.4f}",
            'Latency (ms)': round(latency_ms, 3),
            '_f1': scores['test_f1'].mean()
        })

    res_df = pd.DataFrame(results)
    print(res_df.drop(columns=['_f1']).to_string(index=False))

    # Save confusion matrices
    os.makedirs(os.path.dirname(PLOT_PATH), exist_ok=True)
    fig, axes = plt.subplots(1, 3, figsize=(14, 4))
    for ax, (name, preds) in zip(axes, oof_preds.items()):
        ConfusionMatrixDisplay.from_predictions(
            y, preds, display_labels=['Normal', 'DDoS'],
            cmap='Blues', ax=ax, colorbar=False
        )
        ax.set_title(name)
    plt.tight_layout()
    plt.savefig(PLOT_PATH, dpi=300)
    print(f"\nSaved confusion matrices to {PLOT_PATH}")

    # Export best classifier & scaler separately for track2_controller.py
    best_name = res_df.loc[res_df['_f1'].idxmax(), 'Model']
    best_pipe = models[best_name]
    joblib.dump(best_pipe.named_steps['clf'], MODEL_OUT)
    joblib.dump(best_pipe.named_steps['scaler'], SCALER_OUT)
    print(f"Best model: {best_name}")
    print(f"Exported -> {MODEL_OUT} and {SCALER_OUT}")


if __name__ == '__main__':
    main()
