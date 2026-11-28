"""
PhishGuard - model training on the PhiUSIIL Phishing URL Dataset.

    python ml/train.py --data data/PhiUSIIL_Phishing_URL_Dataset.csv

Trains Logistic Regression, Random Forest and XGBoost, tunes each with
cross-validation, compares them on a held-out test set, and saves the best
model (plus a URL-only model) to server/models/.
"""

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score, recall_score,
    roc_auc_score, roc_curve,
)
from sklearn.model_selection import RandomizedSearchCV, StratifiedKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from core.features import (
    ALL_FEATURES, EXTRA_URL_FEATURES, HOST_FEATURES, PAGE_FEATURE_COLUMNS, PAGE_FEATURES, PATH_FEATURES,
    URL_FEATURES, add_derived_features,
    url_features,
)

try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None

SEED = 42
MODEL_DIR = os.path.join(ROOT, "server", "models")
RESULTS_DIR = os.path.join(ROOT, "results")
TRANCO_VALIDATION = (20001, 10000)  # (first rank, how many) - not used by evaluate_tranco.py
URL_F1_WINDOW = 0.02
URL_RULE = ("lowest false-alarm rate on Tranco validation sites (ranks 20,001-30,000) among "
            "models whose cross-validation F1 is within 0.02 of the best")
DEMO_SAMPLES_PER_CLASS = 100


def load_dataset(path):
    print(f"Loading {path} ...")
    df = pd.read_csv(path)
    print(f"  rows: {len(df):,}")
    df = df.drop_duplicates(subset="URL").reset_index(drop=True)
    print(f"  rows after removing duplicate URLs: {len(df):,}")

    # In PhiUSIIL, label 1 = legitimate and 0 = phishing.  We flip it so that
    # 1 = phishing (the "positive" class we want to catch).
    y = (df["label"] == 0).astype(int).values
    print(f"  phishing: {y.sum():,}   legitimate: {(1 - y).sum():,}")

    print("  computing URL features ...")
    url_part = pd.DataFrame([url_features(u) for u in df["URL"].astype(str)])

    page_part = pd.DataFrame({name: df[col].astype(float) for name, col in PAGE_FEATURE_COLUMNS.items()})
    X = pd.concat([url_part, page_part], axis=1)
    X = pd.DataFrame([add_derived_features(r) for r in X.to_dict("records")])[ALL_FEATURES + EXTRA_URL_FEATURES]
    return X, y, df["URL"].astype(str).values


def load_deep_links(path):
    """Real legitimate inner pages (login pages, articles ...) - all should be 'safe'."""
    if not os.path.exists(path):
        return None
    urls = [line.strip() for line in open(path, encoding="utf-8") if line.strip() and not line.startswith("#")]
    return pd.DataFrame([url_features(u) for u in urls])


def path_bias_experiment(X_train, y_train, X_test, y_test, deep):
    """Shows why subdomain and path features are NOT used: they look great on
    PhiUSIIL but flag normal inner pages of real websites as phishing."""
    out = {}
    for name, feats in [("registered-domain features (used)", URL_FEATURES),
                        ("+ subdomain features (rejected)", URL_FEATURES + HOST_FEATURES),
                        ("+ subdomain + path features (rejected)", URL_FEATURES + EXTRA_URL_FEATURES)]:
        rf = RandomForestClassifier(n_estimators=100, random_state=SEED, n_jobs=-1).fit(X_train[feats], y_train)
        pred = rf.predict(X_test[feats])
        deep_pred = rf.predict(deep[feats]) if deep is not None else []
        out[name] = {
            "test_f1": f1_score(y_test, pred),
            "test_fpr": float(((pred == 1) & (y_test == 0)).sum() / (y_test == 0).sum()),
            "real_inner_pages_flagged": float(np.mean(deep_pred)) if deep is not None else None,
        }
        print(f"  {name:40s} test F1 {out[name]['test_f1']:.4f} | test FPR {out[name]['test_fpr']:.4f}"
              f" | real inner pages flagged: {out[name]['real_inner_pages_flagged']:.1%}")
    return out


def candidate_models():
    models = {
        "Logistic Regression": (
            Pipeline([("scale", StandardScaler()), ("clf", LogisticRegression(max_iter=2000))]),
            {"clf__C": [0.01, 0.1, 1, 10], "clf__class_weight": [None, "balanced"]},
        ),
        "Random Forest": (
            RandomForestClassifier(random_state=SEED, n_jobs=-1),
            {"n_estimators": [100, 200], "max_depth": [None, 20, 30],
             "min_samples_leaf": [1, 2, 5], "max_features": ["sqrt", 0.3]},
        ),
    }
    if XGBClassifier is not None:
        models["XGBoost"] = (
            XGBClassifier(random_state=SEED, n_jobs=-1, eval_metric="logloss", tree_method="hist"),
            {"n_estimators": [200, 400], "max_depth": [4, 6, 8], "learning_rate": [0.05, 0.1, 0.2],
             "subsample": [0.8, 1.0], "colsample_bytree": [0.7, 1.0]},
        )
    else:
        print("!! xgboost is not installed - XGBoost will be skipped (pip install xgboost)")
    return models


def evaluate(model, X, y):
    start = time.perf_counter()
    prob = model.predict_proba(X)[:, 1]
    per_sample_ms = (time.perf_counter() - start) * 1000 / len(X)

    # single-page latency (what the extension actually experiences), single thread
    if hasattr(model, "n_jobs"):
        model.set_params(n_jobs=1)
    one = X.iloc[[0]]
    t = time.perf_counter()
    for _ in range(50):
        model.predict_proba(one)
    single_ms = (time.perf_counter() - t) * 1000 / 50

    pred = (prob >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    return {
        "accuracy": accuracy_score(y, pred),
        "precision": precision_score(y, pred),
        "recall": recall_score(y, pred),
        "f1": f1_score(y, pred),
        "fpr": fp / (fp + tn),
        "roc_auc": roc_auc_score(y, prob),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
        "batch_ms_per_sample": per_sample_ms,
        "single_page_ms": single_ms,
    }, prob


def tune(name, model, grid, X, y, n_iter):
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    search = RandomizedSearchCV(model, grid, n_iter=n_iter, scoring="f1", cv=cv,
                                random_state=SEED, n_jobs=1, verbose=0)
    t = time.perf_counter()
    search.fit(X, y)
    print(f"  {name}: best CV F1 = {search.best_score_:.4f}  ({time.perf_counter() - t:.0f}s)  {search.best_params_}")
    return search.best_estimator_, search.best_params_, search.best_score_


def importances(model, features):
    clf = model.named_steps["clf"] if hasattr(model, "named_steps") else model
    if hasattr(clf, "feature_importances_"):
        vals = clf.feature_importances_
    else:
        vals = np.abs(clf.coef_[0])
    return sorted(zip(features, map(float, vals)), key=lambda x: -x[1])


def feature_stats(X, y):
    return {f: {"legit_mean": float(X.loc[y == 0, f].mean()), "phish_mean": float(X.loc[y == 1, f].mean())}
            for f in X.columns}


def save_bundle(path, name, model, features, X_train, y_train, params):
    ranked = [f for f, _ in importances(model, features)]
    if hasattr(model, "n_jobs"):
        model.set_params(n_jobs=1)  # one page at a time: a single thread is faster
    joblib.dump({
        "name": name, "model": model, "features": features, "params": params,
        "ranked_features": ranked, "stats": feature_stats(X_train[features], y_train),
    }, path, compress=3)


def plot_results(results, probs, y_test, best_name, best_model, features):
    os.makedirs(RESULTS_DIR, exist_ok=True)

    plt.figure(figsize=(6, 5))
    for name, prob in probs.items():
        fpr, tpr, _ = roc_curve(y_test, prob)
        plt.plot(fpr, tpr, label=f"{name} (AUC {results[name]['roc_auc']:.4f})")
    plt.plot([0, 1], [0, 1], "k--", lw=0.8)
    plt.xlabel("False positive rate"); plt.ylabel("True positive rate (recall)")
    plt.title("ROC curves on the test set"); plt.legend(); plt.tight_layout()
    plt.savefig(os.path.join(RESULTS_DIR, "roc_curves.png"), dpi=150); plt.close()

    n = len(results)
    fig, axes = plt.subplots(1, n, figsize=(4.2 * n, 3.8))
    axes = np.atleast_1d(axes)
    for ax, (name, r) in zip(axes, results.items()):
        cm = np.array([[r["tn"], r["fp"]], [r["fn"], r["tp"]]])
        ax.imshow(cm, cmap="Blues")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center",
                        color="white" if cm[i, j] > cm.max() / 2 else "black")
        ax.set_xticks([0, 1], ["Legit", "Phishing"]); ax.set_yticks([0, 1], ["Legit", "Phishing"])
        ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.set_title(name)
    plt.tight_layout(); plt.savefig(os.path.join(RESULTS_DIR, "confusion_matrices.png"), dpi=150); plt.close()

    top = importances(best_model, features)[:15][::-1]
    plt.figure(figsize=(7, 5))
    plt.barh([f for f, _ in top], [v for _, v in top], color="#3b6ea5")
    plt.title(f"Top 15 features - {best_name}"); plt.tight_layout()
    plt.savefig(os.path.join(RESULTS_DIR, "feature_importance.png"), dpi=150); plt.close()


def tranco_validation_set(urls):
    """Legitimate home pages from Tranco ranks 20,001-30,000 (minus domains in PhiUSIIL)."""
    path = os.path.join(ROOT, "data", "top-1m.csv")
    if not os.path.exists(path):
        return None
    start, count = TRANCO_VALIDATION
    sites = pd.read_csv(path, header=None, names=["rank", "domain"], skiprows=start - 1, nrows=count)
    seen = {u.split("://", 1)[-1].split("/", 1)[0].lower().removeprefix("www.") for u in urls}
    domains = [d for d in sites["domain"].astype(str).str.lower() if d not in seen]
    return pd.DataFrame([url_features(f"https://{d}/") for d in domains])


def url_only_candidates(params):
    """Same algorithms and tuned settings as the full models, with slightly more
    regularisation, because 13 coarse URL features make deep trees memorise rare domains."""
    out = {}
    lr = candidate_models()["Logistic Regression"][0].set_params(**params["Logistic Regression"])
    out["Logistic Regression"] = (lr, params["Logistic Regression"])
    p = dict(params["Random Forest"], min_samples_leaf=max(5, params["Random Forest"]["min_samples_leaf"]))
    out["Random Forest"] = (RandomForestClassifier(random_state=SEED, n_jobs=-1, **p), p)
    if "XGBoost" in params:
        p = dict(params["XGBoost"], min_child_weight=5)
        out["XGBoost"] = (XGBClassifier(random_state=SEED, n_jobs=-1, eval_metric="logloss", tree_method="hist", **p), p)
    return out


def select_url_model(params, X_tune, y_tune, X_train, y_train, urls):
    from sklearn.model_selection import cross_val_score
    val = tranco_validation_set(urls)
    print(f"\nChoosing the URL-only model (Tranco validation sites: {0 if val is None else len(val):,}):")
    table = {}
    for name, (model, p) in url_only_candidates(params).items():
        cv = cross_val_score(model, X_tune[URL_FEATURES], y_tune, cv=3, scoring="f1").mean()
        model.fit(X_train[URL_FEATURES], y_train)
        fpr = float((model.predict_proba(val[URL_FEATURES])[:, 1] >= 0.5).mean()) if val is not None else None
        table[name] = {"model": model, "params": p, "cv_f1": float(cv), "tranco_validation_fpr": fpr}
        print(f"  {name:22s} CV F1 {cv:.4f} | false alarms on validation sites: "
              f"{'n/a' if fpr is None else f'{fpr:.2%}'}")
    best_cv = max(v["cv_f1"] for v in table.values())
    ok = [n for n in table if table[n]["cv_f1"] >= best_cv - URL_F1_WINDOW]
    if val is not None:
        name = min(ok, key=lambda n: (table[n]["tranco_validation_fpr"], -table[n]["cv_f1"]))
    else:
        name = max(ok, key=lambda n: table[n]["cv_f1"])
    model = table[name]["model"]
    for v in table.values():
        v.pop("model")
    return name, model, table


def save_demo_samples(X_test, y_test, u_test):
    """Unseen test-set pages (URL + page features + true label) for the dashboard's
    live accuracy demo.  The pages are never opened, only their saved features are used."""
    rng = np.random.RandomState(SEED)
    samples = []
    for label in (1, 0):
        idx = np.where(y_test == label)[0]
        for i in rng.choice(idx, size=min(DEMO_SAMPLES_PER_CLASS, len(idx)), replace=False):
            page = {f: float(X_test.iloc[i][f]) for f in PAGE_FEATURES}
            samples.append({"url": u_test[i], "actual": "phishing" if label else "legitimate", "page_features": page})
    with open(os.path.join(MODEL_DIR, "demo_samples.json"), "w") as f:
        json.dump(samples, f)


def leakage_check(X_train, y_train, X_test, y_test):
    """If a single feature alone gives ~100% accuracy, the dataset may be leaking the label."""
    from sklearn.tree import DecisionTreeClassifier
    out = {}
    for f in X_train.columns:
        tree = DecisionTreeClassifier(max_depth=3, random_state=SEED).fit(X_train[[f]], y_train)
        out[f] = accuracy_score(y_test, tree.predict(X_test[[f]]))
    return dict(sorted(out.items(), key=lambda x: -x[1]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(ROOT, "data", "PhiUSIIL_Phishing_URL_Dataset.csv"))
    ap.add_argument("--n-iter", type=int, default=8, help="random-search settings tried per model")
    ap.add_argument("--tune-sample", type=int, default=60000, help="rows used for CV tuning (speed)")
    args = ap.parse_args()

    X, y, urls = load_dataset(args.data)
    X_train, X_test, y_train, y_test, u_train, u_test = train_test_split(
        X, y, urls, test_size=0.2, stratify=y, random_state=SEED)
    print(f"Train: {len(X_train):,}   Test: {len(X_test):,}")

    # Tune on a stratified sample to keep CV fast on a normal laptop (no GPU needed)
    if len(X_train) > args.tune_sample:
        X_tune, _, y_tune, _ = train_test_split(X_train, y_train, train_size=args.tune_sample,
                                                stratify=y_train, random_state=SEED)
    else:
        X_tune, y_tune = X_train, y_train

    deep = load_deep_links(os.path.join(ROOT, "data", "legit_deep_urls.txt"))
    print("\nPath-bias experiment (URL-only Random Forest):")
    bias = path_bias_experiment(X_train, y_train, X_test, y_test, deep)
    X_train, X_test, X_tune = X_train[ALL_FEATURES], X_test[ALL_FEATURES], X_tune[ALL_FEATURES]

    print("\nSingle-feature leakage check (accuracy of one feature alone):")
    leak = leakage_check(X_train, y_train, X_test, y_test)
    for f, acc in list(leak.items())[:8]:
        print(f"  {f:28s} {acc:.4f}")

    results, probs, fitted, params, cv_scores = {}, {}, {}, {}, {}
    print("\nTuning with 5-fold cross-validation ...")
    for name, (model, grid) in candidate_models().items():
        best, p, cv_f1 = tune(name, model, grid, X_tune, y_tune, args.n_iter)
        best.fit(X_train, y_train)  # refit best settings on the full training set
        fitted[name], params[name], cv_scores[name] = best, p, cv_f1
        results[name], probs[name] = evaluate(best, X_test, y_test)
        results[name]["cv_f1"] = cv_f1

    print("\nTest-set results (threshold 0.5):")
    print(f"{'Model':22s} {'Acc':>7s} {'Prec':>7s} {'Recall':>7s} {'F1':>7s} {'FPR':>7s} {'AUC':>7s} {'ms/page':>8s}")
    for name, r in results.items():
        print(f"{name:22s} {r['accuracy']:7.4f} {r['precision']:7.4f} {r['recall']:7.4f} "
              f"{r['f1']:7.4f} {r['fpr']:7.4f} {r['roc_auc']:7.4f} {r['single_page_ms']:8.2f}")

    # Selection uses ONLY cross-validation results (training data).  The test set
    # is used once, above, to report results - never to pick the model.
    best_name = max(cv_scores, key=cv_scores.get)
    best_model = fitted[best_name]
    print(f"\nSelected model (highest cross-validation F1): {best_name}")

    # URL-only model (used when page features are not available, e.g. the popup's
    # link checker).  Chosen separately, on how few false alarms it raises on real
    # legitimate sites that are NOT used for testing (Tranco ranks 20,001-30,000).
    url_name, url_model, url_table = select_url_model(params, X_tune, y_tune, X_train, y_train, urls)
    url_res, _ = evaluate(url_model, X_test[URL_FEATURES], y_test)
    print(f"Selected URL-only model: {url_name}  (test F1 {url_res['f1']:.4f}, test FPR {url_res['fpr']:.4f})")
    deep_flagged = float((url_model.predict_proba(deep[URL_FEATURES])[:, 1] >= 0.5).mean()) if deep is not None else None
    if deep is not None:
        print(f"URL-only model on {len(deep)} real inner pages: {deep_flagged:.1%} flagged (lower is better)")

    os.makedirs(MODEL_DIR, exist_ok=True)
    save_bundle(os.path.join(MODEL_DIR, "phishguard_model.joblib"), best_name, best_model,
                ALL_FEATURES, X_train, y_train, params[best_name])
    save_bundle(os.path.join(MODEL_DIR, "phishguard_url_model.joblib"), url_name + " (URL only)",
                url_model, URL_FEATURES, X_train, y_train, url_table[url_name]["params"])

    save_demo_samples(X_test, y_test, u_test)
    plot_results(results, probs, y_test, best_name, best_model, ALL_FEATURES)

    # Save some misclassified examples for the security analysis
    best_prob = probs[best_name]
    pred = (best_prob >= 0.5).astype(int)
    errors = pd.DataFrame({"url": u_test, "actual": y_test, "prob_phishing": best_prob})[pred != y_test]
    errors.sort_values("prob_phishing").to_csv(os.path.join(RESULTS_DIR, "misclassified.csv"), index=False)

    info = {
        "selected_model": best_name,
        "selection_rule": "highest 5-fold cross-validation F1 (test set used only for reporting)",
        "cv_f1": cv_scores,
        "url_only_model": url_name,
        "url_only_selection_rule": URL_RULE,
        "url_only_candidates": {k: {kk: vv for kk, vv in v.items() if kk != "params"} for k, v in url_table.items()},
        "dataset_rows": int(len(X)), "train_rows": int(len(X_train)), "test_rows": int(len(X_test)),
        "features": ALL_FEATURES, "url_features": URL_FEATURES,
        "results": results, "url_only_results": url_res, "best_params": params,
        "url_only_real_inner_pages_flagged": deep_flagged, "path_bias_experiment": bias,
        "leakage_check_top10": dict(list(leak.items())[:10]),
        "top_features": importances(best_model, ALL_FEATURES)[:15],
    }
    with open(os.path.join(MODEL_DIR, "model_info.json"), "w") as f:
        json.dump(info, f, indent=2, default=float)
    with open(os.path.join(RESULTS_DIR, "metrics.json"), "w") as f:
        json.dump(info, f, indent=2, default=float)
    print(f"\nSaved models to {MODEL_DIR} and results to {RESULTS_DIR}")


if __name__ == "__main__":
    main()
