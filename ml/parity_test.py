#!/usr/bin/env python3
"""
ml/parity_test.py — proves the in-browser JSON forest gives the same probabilities as scikit-learn.
Trains a small forest on the CSV you pass, then compares sklearn predict_proba with modules/ml.js.
Usage: python ml/parity_test.py --data data.csv [--url-col url --label-col label --phish-value 1]
"""
import argparse, json, os, subprocess, sys, tempfile
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import train_model as tm
from sklearn.ensemble import RandomForestClassifier

ap = argparse.ArgumentParser()
ap.add_argument("--data", required=True)
ap.add_argument("--url-col", default="url")
ap.add_argument("--label-col", default="label")
ap.add_argument("--phish-value", default="1")
a = ap.parse_args()

urls, y = tm.load_rows(a.data, a.url_col, a.label_col, a.phish_value)
X, names = tm.js_features(urls)
rf = RandomForestClassifier(n_estimators=25, max_depth=10, min_samples_leaf=3, class_weight="balanced",
                            random_state=1, n_jobs=-1).fit(X, y)
model = tm.export_forest(rf, names, {})
sk = rf.predict_proba(X)[:, 1]

with tempfile.TemporaryDirectory() as d:
    mp, up = os.path.join(d, "m.json"), os.path.join(d, "u.txt")
    with open(mp, "w", encoding="utf-8") as fh:
        json.dump(model, fh)
    with open(up, "w", encoding="utf-8") as fh:
        fh.write("\n".join(u.replace("\n", " ") for u in urls))
    # Windows paths contain backslashes, which JavaScript would treat as escapes -> use json.dumps
    js = f"""
    const fs=require('fs');
    global.self=global; require({json.dumps(tm.ROOT.replace(chr(92), "/") + "/modules/features.js")}); const ml=require({json.dumps(tm.ROOT.replace(chr(92), "/") + "/modules/ml.js")});
    const m=JSON.parse(fs.readFileSync({json.dumps(mp.replace(chr(92), "/"))},'utf8'));
    const urls=fs.readFileSync({json.dumps(up.replace(chr(92), "/"))},'utf8').split('\\n');
    console.log(JSON.stringify(urls.map(u=>ml.predictUrlWith(m,u))));
    """
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True, encoding="utf-8").stdout
js_probs = np.array(json.loads(out))
diff = np.abs(js_probs - sk)
print(f"samples={len(urls)}  max|diff|={diff.max():.6f}  mean|diff|={diff.mean():.8f}  "
      f"label-flips@0.5={(int(((js_probs>=.5)!=(sk>=.5)).sum()))}")
sys.exit(0 if diff.max() < 1e-3 else 1)
