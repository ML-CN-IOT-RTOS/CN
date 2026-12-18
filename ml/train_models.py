"""Train and compare classifiers for the Track 2 six-feature flow dataset.

Metrics are repeated stratified-CV estimates. They are not independent-test
results: the CSV has no capture/session identifier for group-wise splitting.
"""
from pathlib import Path
import time
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from sklearn.model_selection import RepeatedStratifiedKFold, cross_validate, cross_val_predict
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import ConfusionMatrixDisplay, confusion_matrix

ROOT = Path(__file__).resolve().parents[1]
DATA_CANDIDATES = [ROOT / 'data/dataset.csv', ROOT / 'data/dataset_dummy_v2.csv', ROOT / 'dataset_dummy_v2.csv']
FEATURES = ['packet_rate', 'byte_rate', 'flow_count', 'packets_per_flow', 'src_ip_entropy', 'paired_flow_ratio']


def load_dataset():
    path = next((p for p in DATA_CANDIDATES if p.is_file()), None)
    if path is None:
        raise FileNotFoundError('Place dataset.csv in data/ (or dataset_dummy_v2.csv in data/).')
    frame = pd.read_csv(path)
    missing = [c for c in FEATURES + ['label'] if c not in frame.columns]
    if missing:
        raise ValueError(f'Missing required columns: {missing}')
    X = frame[FEATURES].apply(pd.to_numeric, errors='coerce')
    y = pd.to_numeric(frame['label'], errors='coerce')
    if X.isna().any().any() or y.isna().any() or not np.isfinite(X.to_numpy()).all():
        raise ValueError('Dataset contains missing, non-numeric, or infinite values.')
    if set(y.unique()) != {0, 1}:
        raise ValueError(f'Expected labels 0=Normal and 1=Attack; found {sorted(y.unique())}')
    if 'attack_type' in frame.columns:
        if not (frame.loc[y == 0, 'attack_type'].astype(str).str.lower() == 'normal').all():
            raise ValueError('Rows labelled 0 must have attack_type=normal.')
        if (frame.loc[y == 1, 'attack_type'].astype(str).str.lower() == 'normal').any():
            raise ValueError('Rows labelled 1 cannot have attack_type=normal.')
    if min(y.value_counts()) < 5:
        raise ValueError('At least five rows per class are required for 5-fold CV.')
    return path, X.to_numpy(dtype=float), y.to_numpy(dtype=int)


def main():
    dataset_path, X, y = load_dataset()
    models = {
        'Random Forest': RandomForestClassifier(n_estimators=150, min_samples_leaf=2,
                                                class_weight='balanced', random_state=42,
                                                n_jobs=1),
        'Extra Trees': ExtraTreesClassifier(n_estimators=150, min_samples_leaf=2,
                                            class_weight='balanced', random_state=42,
                                            n_jobs=1),
        'SVM (RBF)': SVC(kernel='rbf', C=1.0, class_weight='balanced', probability=True,
                         random_state=42),
        'KNN (k=5)': KNeighborsClassifier(n_neighbors=5),
    }
    # The scaler is kept as a separate artifact for compatibility with Ryu's
    # existing scaler.transform -> model.predict inference contract.
    cv = RepeatedStratifiedKFold(n_splits=5, n_repeats=2, random_state=42)
    scoring = ['accuracy', 'precision', 'recall', 'f1']
    rows, oof = [], {}
    for name, classifier in models.items():
        pipe = Pipeline([('scale', StandardScaler()), ('clf', classifier)])
        scores = cross_validate(pipe, X, y, cv=cv, scoring=scoring, n_jobs=1)
        preds = cross_val_predict(pipe, X, y, cv=RepeatedStratifiedKFold(
            n_splits=5, n_repeats=1, random_state=43), n_jobs=1)
        oof[name] = preds
        pipe.fit(X, y)
        sample = X[:1]
        start = time.perf_counter()
        for _ in range(200):
            pipe.predict(sample)
        latency = (time.perf_counter() - start) * 1000 / 200
        row = {'Model': name}
        for metric in scoring:
            row[f'{metric}_mean'] = float(np.mean(scores[f'test_{metric}']))
            row[f'{metric}_std'] = float(np.std(scores[f'test_{metric}']))
        tn, fp, fn, tp = confusion_matrix(y, preds, labels=[0, 1]).ravel()
        row['false_positive_rate_oof'] = float(fp / (fp + tn)) if (fp + tn) else 0.0
        row['inference_latency_ms'] = latency
        rows.append(row)
    results = pd.DataFrame(rows).sort_values(['f1_mean', 'recall_mean'], ascending=False)
    out = ROOT / 'results'; out.mkdir(exist_ok=True)
    results.to_csv(out / 'model_comparison.csv', index=False)
    print(f'Dataset: {dataset_path.relative_to(ROOT)} ({len(y)} rows; classes={dict(pd.Series(y).value_counts())})')
    print(results.to_string(index=False, float_format=lambda x: f'{x:.4f}'))
    print('\nCaution: repeated stratified CV can be optimistic when rows from the same capture/session are correlated.')

    fig, axes = plt.subplots(1, len(oof), figsize=(4 * len(oof), 4))
    for ax, (name, pred) in zip(axes, oof.items()):
        ConfusionMatrixDisplay.from_predictions(y, pred, labels=[0, 1],
            display_labels=['Normal', 'Attack'], cmap='Blues', ax=ax, colorbar=False)
        ax.set_title(name)
    fig.tight_layout(); fig.savefig(out / 'confusion_matrices.png', dpi=180); plt.close(fig)

    # The RF is preferred when within 0.02 F1 of the best candidate because
    # tree ensembles do not have the RBF kernel's far-out extrapolation decay.
    best_f1 = float(results.iloc[0]['f1_mean'])
    rf_row = results[results['Model'] == 'Random Forest'].iloc[0]
    selected = 'Random Forest' if float(rf_row['f1_mean']) >= best_f1 - 0.02 else str(results.iloc[0]['Model'])
    final = Pipeline([('scale', StandardScaler()), ('clf', models[selected])]).fit(X, y)
    joblib.dump(final.named_steps['clf'], ROOT / 'controller/model.pkl')
    joblib.dump(final.named_steps['scale'], ROOT / 'controller/scaler.pkl')
    (out / 'training_metadata.txt').write_text(
        f'Dataset: {dataset_path.name}\nRows: {len(y)}\nSelected model: {selected}\n'
        f'Selection rule: best repeated-CV F1, with Random Forest preferred if within 0.02.\n'
        'Metrics are not independent-test estimates; capture/session IDs are absent.\n', encoding='utf-8')
    print(f'\nSelected: {selected}\nExported controller/model.pkl and controller/scaler.pkl')

if __name__ == '__main__':
    main()
