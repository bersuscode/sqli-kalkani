"""SQL Injection Tespit Servisi (FastAPI)

Çalıştırma (proje klasöründe):  python -m uvicorn backend.app:app --reload
Arayüz:   http://127.0.0.1:8000
API dokümanı (otomatik):  http://127.0.0.1:8000/docs
"""
import json
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from patterns import find_suspicious, normalize, quick_score, severity  # noqa: E402

MODEL_PATH = ROOT / "models" / "best_model.joblib"
METRICS_PATH = ROOT / "models" / "metrics.json"
DB_PATH = ROOT / "backend" / "history.db"

if not MODEL_PATH.exists():
    raise SystemExit("Model bulunamadı. Önce şunu çalıştırın:  python src/modeling.py")

model = joblib.load(MODEL_PATH)
metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))

app = FastAPI(title="SQL Injection Tespit API", version="1.0")


# ---------- Veritabanı (analiz geçmişi) ----------
def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


with db() as con:
    con.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        query TEXT NOT NULL,
        is_sqli INTEGER NOT NULL,
        confidence REAL NOT NULL,
        severity TEXT NOT NULL,
        created_at TEXT NOT NULL)""")


# ---------- Modeller ----------
class QueryIn(BaseModel):
    query: str = Field(..., min_length=1, max_length=5000, examples=["admin' OR '1'='1"])


def top_model_features(text: str, k: int = 6):
    """Lineer modelde sorgunun saldırı kararına en çok katkı veren karakter parçaları."""
    try:
        tfidf = model.named_steps["tfidf"]
        clf = model.named_steps["clf"]
        if hasattr(clf, "coef_"):                       # Lojistik Regresyon
            coef = clf.coef_[0]
        else:                                           # Kalibre edilmiş Lineer SVM: alt modellerin ortalaması
            coef = np.mean([c.estimator.coef_[0] for c in clf.calibrated_classifiers_], axis=0)
    except (AttributeError, KeyError):
        return []                                       # ağaç tabanlı modellerde yalnızca kurallar gösterilir
    vec = tfidf.transform([text])
    idx = vec.nonzero()[1]
    contrib = vec.data * coef[idx]
    names = tfidf.get_feature_names_out()
    order = np.argsort(contrib)[::-1]
    out = []
    for i in order:
        if contrib[i] <= 0 or len(out) >= k:
            break
        tok = names[idx[i]]
        if tok.strip():
            out.append({"ngram": tok, "weight": round(float(contrib[i]), 3)})
    return out


# ---------- Uç noktalar ----------
@app.post("/api/analyze")
def analyze(body: QueryIn):
    """Tam analiz: ML modeli + şüpheli unsurlar + tehlike seviyesi. Sonuç geçmişe kaydedilir."""
    t0 = time.perf_counter()
    norm = normalize(body.query)
    proba = float(model.predict_proba([norm])[0, 1])
    is_sqli = proba >= 0.5
    hits = find_suspicious(body.query)
    sev = severity(proba, hits)
    confidence = proba if is_sqli else 1 - proba
    result = {
        "query": body.query,
        "is_sqli": is_sqli,
        "label": "SQL Injection" if is_sqli else "Güvenli",
        "probability": round(proba, 4),
        "confidence": round(confidence, 4),
        "severity": sev,
        "suspicious_elements": hits,
        "model_features": top_model_features(norm) if is_sqli else [],
        "model": metrics["best_model"],
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
    with db() as con:
        con.execute("INSERT INTO history (query,is_sqli,confidence,severity,created_at) VALUES (?,?,?,?,?)",
                    (body.query, int(is_sqli), confidence, sev["label"],
                     datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    return result


@app.post("/api/quick-check")
def quick_check(body: QueryIn):
    """Yazarken gerçek zamanlı ön değerlendirme. Sadece regex kuralları kullanır; geçmişe yazılmaz."""
    t0 = time.perf_counter()
    r = quick_score(body.query)
    r["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    return r


@app.get("/api/history")
def history(search: Optional[str] = None,
            result: Optional[str] = Query(None, pattern="^(sqli|safe)$"),
            limit: int = 500):
    """Geçmiş analizler. search: metinde arama, result: 'sqli' veya 'safe' filtresi."""
    sql, args = "SELECT * FROM history WHERE 1=1", []
    if search:
        sql += " AND query LIKE ?"          # parametreli sorgu -> SQLi'ye karşı güvenli
        args.append(f"%{search}%")
    if result:
        sql += " AND is_sqli = ?"
        args.append(1 if result == "sqli" else 0)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with db() as con:
        rows = [dict(r) for r in con.execute(sql, args)]
    for r in rows:
        r["is_sqli"] = bool(r["is_sqli"])
    return {"count": len(rows), "items": rows}


@app.delete("/api/history")
def clear_history():
    """Tüm geçmişi temizler."""
    with db() as con:
        n = con.execute("DELETE FROM history").rowcount
    return {"deleted": n}


@app.delete("/api/history/{item_id}")
def delete_item(item_id: int):
    with db() as con:
        n = con.execute("DELETE FROM history WHERE id = ?", (item_id,)).rowcount
    if not n:
        raise HTTPException(404, "Kayıt bulunamadı")
    return {"deleted": n}


@app.get("/api/metrics")
def get_metrics():
    """Karşılaştırılan tüm modellerin performans metrikleri ve en iyi modelin seçilme nedeni."""
    return metrics


# ---------- Web arayüzü ----------
FRONTEND = ROOT / "frontend"
app.mount("/static", StaticFiles(directory=FRONTEND), name="static")


@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")
