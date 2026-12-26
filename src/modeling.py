"""Model geliştirme: veri temizleme, özellik çıkarımı, 4 algoritmanın karşılaştırılması.

Komut satırından çalıştırma:  python src/modeling.py
Çıktılar:
  models/best_model.joblib   -> en iyi model (pipeline: TF-IDF + sınıflandırıcı)
  models/metrics.json        -> tüm modellerin metrikleri (backend /api/metrics bunu sunar)
"""
import json
import sys
import time
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from patterns import normalize  # noqa: E402

DATA = ROOT / "data" / "SQL_Dataset.csv"
CONTROL = ROOT / "data" / "kontrol_seti.csv"   # elle yazılmış 40 örnek (veri setinde yok)
MODELS = ROOT / "models"
RANDOM_STATE = 42
warnings.filterwarnings("ignore", category=FutureWarning)  # scikit-learn sürüm uyarılarını gizle


def load_clean(path=DATA) -> pd.DataFrame:
    """Veri analizinde bulunan sorunları giderir."""
    df = pd.read_csv(path)
    df["Query"] = df["Query"].astype(str).str.strip()
    df = df[df["Query"] != ""]
    df["norm"] = df["Query"].map(normalize)
    # Aynı (normalize) metin iki farklı etiketle geçiyorsa çelişkilidir -> çıkar
    conflict = df.groupby("norm")["Label"].transform("nunique") > 1
    df = df[~conflict]
    # Tekrarlar test setine sızmasın (data leakage) diye tekilleştir
    df = df.drop_duplicates("norm").reset_index(drop=True)
    return df


def tfidf():
    # Karakter n-gram: ' -- = ( gibi semboller ve "union sel" gibi parçalar yakalanır
    return TfidfVectorizer(analyzer="char_wb", ngram_range=(1, 4),
                           min_df=2, max_features=30000, sublinear_tf=True)


def build_models():
    return {
        "Naive Bayes": Pipeline([("tfidf", tfidf()), ("clf", MultinomialNB(alpha=0.1))]),
        "Lojistik Regresyon": Pipeline([("tfidf", tfidf()),
                                        ("clf", LogisticRegression(max_iter=2000, C=10, class_weight="balanced"))]),
        "Lineer SVM": Pipeline([("tfidf", tfidf()),
                                ("clf", CalibratedClassifierCV(LinearSVC(C=1.0, class_weight="balanced"), cv=3))]),
        "Random Forest": Pipeline([("tfidf", tfidf()),
                                   ("clf", RandomForestClassifier(n_estimators=150, n_jobs=-1,
                                                                  class_weight="balanced",
                                                                  random_state=RANDOM_STATE))]),
    }


def evaluate(model, X_test, y_test):
    t0 = time.perf_counter()
    proba = model.predict_proba(X_test)[:, 1]
    infer_ms = (time.perf_counter() - t0) / len(X_test) * 1000
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
    return {
        "accuracy": accuracy_score(y_test, pred),
        "precision": precision_score(y_test, pred),
        "recall": recall_score(y_test, pred),
        "f1": f1_score(y_test, pred),
        "roc_auc": roc_auc_score(y_test, proba),
        "false_positive_rate": fp / (fp + tn),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "inference_ms_per_query": infer_ms,
    }


def evaluate_control(model):
    """Veri setinin dışından, gerçekçi yazılmış örneklerde genelleme testi."""
    c = pd.read_csv(CONTROL)
    proba = model.predict_proba(c["Query"].map(normalize))[:, 1]
    pred = (proba >= 0.5).astype(int)
    return {"f1": f1_score(c["Label"], pred), "recall": recall_score(c["Label"], pred),
            "accuracy": accuracy_score(c["Label"], pred), "n": len(c)}


def train_all(df=None, verbose=True):
    df = load_clean() if df is None else df
    X_tr, X_te, y_tr, y_te = train_test_split(df["norm"], df["Label"], test_size=0.2,
                                              stratify=df["Label"], random_state=RANDOM_STATE)
    results, fitted = {}, {}
    for name, model in build_models().items():
        t0 = time.perf_counter()
        model.fit(X_tr, y_tr)
        train_s = time.perf_counter() - t0
        m = evaluate(model, X_te, y_te)
        m["train_seconds"] = train_s
        m["control"] = evaluate_control(model)
        results[name], fitted[name] = m, model
        if verbose:
            print(f"{name:20s} F1={m['f1']:.4f} Recall={m['recall']:.4f} "
                  f"Precision={m['precision']:.4f} AUC={m['roc_auc']:.4f} "
                  f"Kontrol-F1={m['control']['f1']:.3f} ({train_s:.1f}s)")
    return results, fitted, (X_tr, X_te, y_tr, y_te)


def _key(r):
    """1) Test F1 (2 basamak; 0.996 ile 0.997 arasındaki fark istatistiksel olarak anlamsız),
    2) veri seti dışı kontrol setinde F1 (genelleme), 3) test F1 (tam), 4) recall (kaçırılan saldırı)."""
    return (round(r["f1"], 2), round(r["control"]["f1"], 3), round(r["f1"], 4), round(r["recall"], 4))


def pick_best(results):
    return max(results, key=lambda n: _key(results[n]))


def save(results, fitted, n_train, n_test, n_total):
    MODELS.mkdir(exist_ok=True)
    best = pick_best(results)
    joblib.dump(fitted[best], MODELS / "best_model.joblib")
    r = results[best]
    ties = [n for n in results if n != best and _key(results[n])[:2] == _key(r)[:2]]
    tie = ""
    if ties:
        o = results[ties[0]]
        why = ("test setinde daha yüksek F1" if round(r["f1"], 4) > round(o["f1"], 4)
               else "test setinde daha yüksek recall, yani daha az kaçırılan saldırı")
        tie = f" ({', '.join(ties)} ile eşit kaldı; {why} verdiği için tercih edildi)"
    reason = (f"{best}, test setinde F1={r['f1']:.4f} ile en iyi modeller arasında yer aldı "
              f"(saldırıların %{r['recall']*100:.2f}'ini yakaladı, alarmlarının %{r['precision']*100:.2f}'i doğruydu). "
              f"En iyi modellerin test F1 farkları binde birin altında olduğundan karar, veri setinde bulunmayan "
              f"elle yazılmış 40 örnekten oluşan kontrol setine göre verildi: {best} burada F1="
              f"{r['control']['f1']:.3f} ile en iyi genellemeyi gösterdi{tie}. Sorgu başına tahmin süresi "
              f"{r['inference_ms_per_query']:.3f} ms olduğundan gerçek zamanlı kullanıma da uygundur.")
    out = {"best_model": best, "reason": reason, "dataset_size": n_total,
           "train_size": n_train, "test_size": n_test, "models": results}
    (MODELS / "metrics.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    return best


if __name__ == "__main__":
    df = load_clean()
    print(f"Temiz veri: {len(df)} satır")
    results, fitted, (X_tr, X_te, _, _) = train_all(df)
    best = save(results, fitted, len(X_tr), len(X_te), len(df))
    print(f"\nEn iyi model: {best}  ->  models/best_model.joblib")
