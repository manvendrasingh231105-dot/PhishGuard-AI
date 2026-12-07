#!/usr/bin/env python3
"""
ml/train_model.py — train the on-device URL classifier for PhishGuard AI

Input : a CSV with one URL column and one label column (any public phishing-URL dataset).
Output: model/url_rf.json            -> loaded by modules/ml.js inside the extension
        ml/out/metrics.json          -> accuracy / precision / recall / F1 / FPR / AUC (for your report)
        ml/out/test_split.csv        -> HELD-OUT urls+labels; feed this to bench/run_benchmark.js
        model/url_rf.onnx (optional) -> only if `skl2onnx` is installed

Features are produced by modules/features.js (via Node) so training == inference.

Example:
    python ml/train_model.py --data data/phiusiil.csv --url-col URL --label-col label --phish-value 0
    python ml/train_model.py --data data/my_urls.csv                       # columns: url,label (1 = phishing)

Notes for your report:
  * The split is grouped by registrable domain, so the same site never appears in both
    train and test (prevents the inflated accuracy that random splits give on URL data).
  * Tranco/Alexa "top sites" lists contain only homepages; if you use them as the legitimate
    class the model can learn "has a path = phishing". Prefer a dataset with full legitimate URLs.
"""
import argparse, csv, json, os, subprocess, sys, tempfile
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                             roc_auc_score, confusion_matrix)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def group_key(url: str) -> str:
    from urllib.parse import urlparse
    try:
        host = urlparse(url if "://" in url else "http://" + url).hostname or url
    except ValueError:
        host = url
    parts = host.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def load_rows(path, url_col, label_col, phish_value):
    seen, urls, labels = set(), [], []
    with open(path, newline="", encoding="utf-8", errors="ignore") as fh:
        for row in csv.DictReader(fh):
            u = (row.get(url_col) or "").strip()
            if not u or u in seen:
                continue
            seen.add(u)
            urls.append(u)
            labels.append(1 if str(row.get(label_col)).strip() == str(phish_value) else 0)
    return urls, np.array(labels, dtype=int)


def js_features(urls):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tmp:
        tmp.write("\n".join(u.replace("\n", " ") for u in urls))
        tmp_path = tmp.name
    try:
        out = subprocess.run(["node", os.path.join(ROOT, "ml", "extract_features.js"), tmp_path],
                             capture_output=True, text=True, check=True)
    finally:
        os.unlink(tmp_path)
    payload = json.loads(out.stdout)
    return np.array(payload["rows"], dtype=np.float64), payload["feature_names"]


def export_forest(rf, feature_names, meta):
    trees = []
    for est in rf.estimators_:
        t = est.tree_
        counts = t.value[:, 0, :]
        proba = counts[:, 1] / counts.sum(axis=1)
        feat = np.where(t.children_left == -1, -1, t.feature)
        trees.append({
            "f": feat.astype(int).tolist(),
            "t": [float(x) for x in t.threshold],
            "l": t.children_left.astype(int).tolist(),
            "r": t.children_right.astype(int).tolist(),
            "v": [round(float(x), 5) for x in proba],
        })
    return {"version": 1, "feature_names": feature_names, "meta": meta, "trees": trees}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--url-col", default="url")
    ap.add_argument("--label-col", default="label")
    ap.add_argument("--phish-value", default="1", help="label value that means PHISHING")
    ap.add_argument("--trees", type=int, default=60)
    ap.add_argument("--max-depth", type=int, default=14)
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--out-model", default=os.path.join(ROOT, "model", "url_rf.json"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    urls, y = load_rows(args.data, args.url_col, args.label_col, args.phish_value)
    print(f"Loaded {len(urls)} unique URLs ({int(y.sum())} phishing / {int((1 - y).sum())} legitimate)")
    if len(urls) < 200 or y.sum() < 50 or (1 - y).sum() < 50:
        sys.exit("Need at least ~50 samples per class (ideally thousands) to train something meaningful.")

    X, feature_names = js_features(urls)
    groups = np.array([group_key(u) for u in urls])
    splitter = GroupShuffleSplit(n_splits=1, test_size=args.test_size, random_state=args.seed)
    tr, te = next(splitter.split(X, y, groups))

    rf = RandomForestClassifier(n_estimators=args.trees, max_depth=args.max_depth, min_samples_leaf=3,
                                class_weight="balanced", n_jobs=-1, random_state=args.seed)
    rf.fit(X[tr], y[tr])

    prob = rf.predict_proba(X[te])[:, 1]
    pred = (prob >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y[te], pred, labels=[0, 1]).ravel()
    metrics = {
        "n_train": int(len(tr)), "n_test": int(len(te)),
        "accuracy": accuracy_score(y[te], pred), "precision": precision_score(y[te], pred, zero_division=0),
        "recall": recall_score(y[te], pred), "f1": f1_score(y[te], pred),
        "fpr": fp / (fp + tn) if (fp + tn) else 0.0, "roc_auc": roc_auc_score(y[te], prob),
        "confusion": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
        "feature_importance": sorted(
            ({"feature": n, "importance": round(float(i), 4)} for n, i in zip(feature_names, rf.feature_importances_)),
            key=lambda d: -d["importance"]),
    }

    os.makedirs(os.path.join(ROOT, "ml", "out"), exist_ok=True)
    with open(os.path.join(ROOT, "ml", "out", "metrics.json"), "w") as fh:
        json.dump(metrics, fh, indent=2)
    with open(os.path.join(ROOT, "ml", "out", "test_split.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])
        for i in te:
            w.writerow([urls[i], int(y[i])])

    meta = {"n_train": int(len(tr)), "n_test": int(len(te)), "trees": args.trees, "max_depth": args.max_depth}
    os.makedirs(os.path.dirname(args.out_model), exist_ok=True)
    with open(args.out_model, "w") as fh:
        json.dump(export_forest(rf, feature_names, meta), fh, separators=(",", ":"))
    print(f"Model written to {args.out_model} ({os.path.getsize(args.out_model) / 1024:.0f} KB)")

    try:  # optional ONNX export (not required by the extension)
        from skl2onnx import to_onnx
        onx = to_onnx(rf, X[:1].astype(np.float32), options={id(rf): {"zipmap": False}})
        with open(os.path.join(ROOT, "model", "url_rf.onnx"), "wb") as fh:
            fh.write(onx.SerializeToString())
        print("Also wrote model/url_rf.onnx")
    except ImportError:
        print("(skl2onnx not installed - skipping optional ONNX export)")

    print(json.dumps({k: (round(v, 4) if isinstance(v, float) else v) for k, v in metrics.items()
                      if k not in ("feature_importance",)}, indent=2))


if __name__ == "__main__":
    main()
