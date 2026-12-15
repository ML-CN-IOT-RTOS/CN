import os
import time
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")  # Headless backend for Ubuntu terminals
import matplotlib.pyplot as plt

from sklearn.model_selection import StratifiedKFold, cross_validate, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import ConfusionMatrixDisplay

# Prefer the project's normal dataset name. The second path supports the
# uploaded dataset_dummy_v2.csv without requiring you to rename it.
DATA_CANDIDATES = [
    "data/dataset.csv",
    "data/dataset_dummy_v2.csv",
    "dataset_dummy_v2.csv",
]
PLOT_PATH = "results/confusion_matrices.png"
MODEL_OUT = "controller/model.pkl"
SCALER_OUT = "controller/scaler.pkl"

FEATURES = [
    "packet_rate",
    "byte_rate",
    "flow_count",
    "packets_per_flow",
    "src_ip_entropy",
    "paired_flow_ratio",
]


def find_dataset():
    for path in DATA_CANDIDATES:
        if os.path.isfile(path):
            return path
    raise FileNotFoundError(
        "Dataset not found. Put dataset.csv or dataset_dummy_v2.csv "
        "inside the data/ folder."
    )


def load_and_validate_data(path):
    df = pd.read_csv(path)

    missing_columns = [col for col in FEATURES + ["label"] if col not in df.columns]
    if missing_columns:
        raise ValueError(f"Dataset is missing required columns: {missing_columns}")

    X = df[FEATURES].copy()
    y = df["label"].copy()

    # Convert feature columns to numeric and reject invalid/missing values.
    for col in FEATURES:
        X[col] = pd.to_numeric(X[col], errors="coerce")

    if X.isna().any().any():
        bad = X.columns[X.isna().any()].tolist()
        raise ValueError(f"Missing or non-numeric feature values in: {bad}")

    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Dataset contains infinite feature values.")

    if y.isna().any():
        raise ValueError("The label column contains missing values.")

    labels = set(y.unique().tolist())
    if labels != {0, 1}:
        raise ValueError(
            f"Expected binary labels {{0, 1}}, but found {sorted(labels)}. "
            "This script assumes 0=Normal and 1=DDoS."
        )

    # This dataset includes attack_type; verify its meaning agrees with label.
    if "attack_type" in df.columns:
        normal_rows = df["label"] == 0
        attack_rows = df["label"] == 1
        if not (df.loc[normal_rows, "attack_type"] == "normal").all():
            raise ValueError("Inconsistent data: label 0 must have attack_type='normal'.")
        if (df.loc[attack_rows, "attack_type"] == "normal").any():
            raise ValueError("Inconsistent data: label 1 must represent an attack.")

    if len(df) < 5:
        raise ValueError("Dataset is too small for 5-fold cross-validation.")

    counts = y.value_counts()
    if counts.min() < 5:
        raise ValueError("Each class needs at least 5 rows for 5-fold cross-validation.")

    return X, y, df


def main():
    data_path = find_dataset()
    X, y, df = load_and_validate_data(data_path)

    print(f"Loaded {len(df)} rows from {data_path}")
    print(f"Class counts: {y.value_counts().sort_index().to_dict()}")
    print("Verified label mapping: 0 = Normal, 1 = DDoS")
    print(f"Feature order: {FEATURES}\n")

    models = {
        "Random Forest": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", RandomForestClassifier(n_estimators=100, random_state=42)),
        ]),
        "SVM (RBF)": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", SVC(kernel="rbf", C=1.0, probability=True, random_state=42)),
        ]),
        "KNN (k=5)": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", KNeighborsClassifier(n_neighbors=5)),
        ]),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scoring = ["accuracy", "precision", "recall", "f1"]

    results = []
    oof_preds = {}

    for name, pipe in models.items():
        scores = cross_validate(pipe, X, y, cv=cv, scoring=scoring)
        oof_preds[name] = cross_val_predict(pipe, X, y, cv=cv)

        # Fit on the full dataset and measure single-row inference latency.
        pipe.fit(X, y)
        sample = X.iloc[[0]]
        start = time.perf_counter()
        for _ in range(200):
            pipe.predict(sample)
        latency_ms = ((time.perf_counter() - start) / 200) * 1000

        results.append({
            "Model": name,
            "Accuracy": f"{scores['test_accuracy'].mean():.4f} ± {scores['test_accuracy'].std():.4f}",
            "Precision": f"{scores['test_precision'].mean():.4f} ± {scores['test_precision'].std():.4f}",
            "Recall": f"{scores['test_recall'].mean():.4f} ± {scores['test_recall'].std():.4f}",
            "F1-Score": f"{scores['test_f1'].mean():.4f} ± {scores['test_f1'].std():.4f}",
            "Latency (ms)": round(latency_ms, 3),
            "_f1": scores["test_f1"].mean(),
        })

    results_df = pd.DataFrame(results)
    print(results_df.drop(columns=["_f1"]).to_string(index=False))

    os.makedirs(os.path.dirname(PLOT_PATH), exist_ok=True)
    fig, axes = plt.subplots(1, 3, figsize=(14, 4))
    for ax, (name, preds) in zip(axes, oof_preds.items()):
        ConfusionMatrixDisplay.from_predictions(
            y,
            preds,
            labels=[0, 1],
            display_labels=["Normal", "DDoS"],
            cmap="Blues",
            ax=ax,
            colorbar=False,
        )
        ax.set_title(name)

    plt.tight_layout()
    plt.savefig(PLOT_PATH, dpi=300)
    plt.close(fig)
    print(f"\nSaved confusion matrices to {PLOT_PATH}")

    # Export the best model and its matching scaler separately for Ryu.
    best_name = results_df.loc[results_df["_f1"].idxmax(), "Model"]
    best_pipe = models[best_name]
    best_pipe.fit(X, y)

    model = best_pipe.named_steps["clf"]
    scaler = best_pipe.named_steps["scaler"]

    # Ensure the saved classifier uses the expected class encoding.
    if list(model.classes_) != [0, 1]:
        raise ValueError(
            f"Unexpected model class order: {model.classes_}. Expected [0, 1]."
        )

    os.makedirs(os.path.dirname(MODEL_OUT), exist_ok=True)
    os.makedirs(os.path.dirname(SCALER_OUT), exist_ok=True)
    joblib.dump(model, MODEL_OUT)
    joblib.dump(scaler, SCALER_OUT)

    print(f"Best model: {best_name}")
    print(f"Model classes: {model.classes_.tolist()} (0=Normal, 1=DDoS)")
    print(f"Exported model -> {MODEL_OUT}")
    print(f"Exported scaler -> {SCALER_OUT}")
    print("\nTraining completed successfully.")


if __name__ == "__main__":
    main()
