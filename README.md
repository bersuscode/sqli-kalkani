# 🛡️ SQLi Kalkanı: Makine Öğrenmesiyle SQL Injection Tespiti

Web uygulamasına gelen bir girdinin veya SQL sorgusunun **SQL Injection (SQLi)** içerip içermediğini makine öğrenmesiyle tespit eden bir sistem. Proje dört bileşenden oluşur:

| Bileşen | Dosya(lar) | Açıklama |
|---|---|---|
| 1. Veri analizi | `notebooks/01_veri_analizi.ipynb` | Sınıf dağılımı, uzunluklar, sık kalıplar, dengesizlik, şüpheli kayıtlar |
| 2. Model geliştirme | `notebooks/02_model_gelistirme.ipynb`, `src/modeling.py` | Karakter n-gram TF-IDF + 4 algoritma karşılaştırması, en iyi modelin kaydı |
| 3. Arka uç servis | `backend/app.py` (FastAPI) | Analiz, hızlı kontrol, geçmiş ve metrik uç noktaları |
| 4. Web arayüzü | `frontend/` (HTML + CSS + JavaScript) | Girdi analiz, sonuç, model performans ve geçmiş ekranları |

**Kullanılan veri seti:** [SQL Injection Dataset (Sajid576, Kaggle)](https://www.kaggle.com/datasets/sajid576/sql-injection-dataset). 30.919 sorgu içerir: 11.382 SQLi, 19.537 normal. `data/SQL_Dataset.csv` olarak projeye eklenmiştir.

## Sonuçlar (test seti, %20; Windows 11, Python 3.13, scikit-learn 1.10)

| Model | Precision | Recall | F1 | ROC-AUC | Kontrol seti F1 |
|---|---|---|---|---|---|
| Naive Bayes | 0.8739 | 0.9894 | 0.9281 | 0.9980 | 0.878 |
| **Lojistik Regresyon (seçilen)** | 0.9991 | 0.9938 | 0.9965 | 0.9995 | 1.000 |
| Lineer SVM | 0.9982 | 0.9938 | 0.9960 | 0.9995 | 1.000 |
| Random Forest | 0.9996 | 0.9934 | 0.9965 | 0.9998 | 0.974 |

*Kontrol seti:* veri setinde bulunmayan, elle yazılmış 40 gerçekçi örnek (`data/kontrol_seti.csv`). Modellerin genelleme gücünü ölçmek için kullanıldı. Seçim gerekçesinin tamamı arayüzdeki **Model Performans** ekranında ve `models/metrics.json` dosyasında yer alır.

## Kurulum

Gereksinim: **Python 3.10+**

```bash
git clone https://github.com/bersuscode/sqli-kalkani.git
cd sqli-kalkani
pip install -r requirements.txt
```

## Çalıştırma

**1) Modeli eğitin** (yaklaşık 30 saniye; `models/best_model.joblib` ve `models/metrics.json` üretilir):
```bash
python src/modeling.py
```

**2) Servisi başlatın:**
```bash
python -m uvicorn backend.app:app
```

**3) Tarayıcıda açın:** http://127.0.0.1:8000
API dokümantasyonu: http://127.0.0.1:8000/docs

**Notebook'lar (isteğe bağlı):**
```bash
jupyter notebook notebooks/
```

## API uç noktaları

| Yöntem | Uç nokta | Açıklama |
|---|---|---|
| `POST` | `/api/analyze` | Tam analiz: SQLi var/yok, güven düzeyi, tehlike seviyesi, şüpheli unsurlar. Sonuç geçmişe kaydedilir. |
| `POST` | `/api/quick-check` | Yazarken kullanılan hızlı ve hafif ön değerlendirme. Yalnızca kural tabanlıdır, 1 ms'nin altında yanıt verir. |
| `GET` | `/api/history?search=&result=sqli\|safe` | Geçmiş analizleri listeler; arama ve sonuç türüne göre filtreleme yapılabilir. |
| `DELETE` | `/api/history` | Tüm geçmişi temizler. |
| `DELETE` | `/api/history/{id}` | Tek bir kaydı siler. |
| `GET` | `/api/metrics` | Karşılaştırılan tüm modellerin metriklerini ve en iyi modelin seçilme nedenini döndürür. |

Örnek istek:
```bash
curl -X POST http://127.0.0.1:8000/api/analyze -H "Content-Type: application/json" -d "{\"query\": \"admin' OR '1'='1\"}"
```

## Proje yapısı

```
├── data/
│   ├── SQL_Dataset.csv        # Kaggle veri seti
│   └── kontrol_seti.csv       # Elle yazılmış 40 örnek (genelleme testi)
├── notebooks/
│   ├── 01_veri_analizi.ipynb
│   └── 02_model_gelistirme.ipynb
├── src/
│   ├── modeling.py            # Veri temizleme, eğitim, karşılaştırma, kayıt
│   └── patterns.py            # Normalizasyon + kural tabanlı şüpheli kalıp tespiti
├── models/                    # Eğitim sonrası oluşur (best_model.joblib, metrics.json)
├── backend/app.py             # FastAPI servisi (geçmiş: SQLite)
├── frontend/                  # index.html, style.css, app.js
├── reports/figures/           # Notebook'ların ürettiği grafikler
└── requirements.txt
```

## Nasıl çalışır?

1. Girdi **küçük harfe çevrilir ve boşlukları normalize edilir**. Veri analizinde saldırıların küçük harfli, normal sorguların ise büyük harfli `SELECT` ile yazıldığı görüldü; normalizasyon, modelin bu biçimsel farkı ezberlemesini önler.
2. **Karakter n-gram (1–4) TF-IDF** ile vektöre dönüştürülür.
3. **Lojistik Regresyon** SQLi olasılığını hesaplar; katsayıları sayesinde karara en çok etki eden karakter parçaları da gösterilir.
4. **Kural tabanlı kontroller** (tautoloji, `UNION SELECT`, yorum, zaman tabanlı vb.) şüpheli unsurları konumlarıyla işaretler. Tehlike seviyesi, model olasılığı ile bulunan kalıpların ağırlığı birleştirilerek belirlenir: Yok, Düşük, Orta, Yüksek veya Kritik.

## Sınırlılıklar

- Veri setindeki saldırıların büyük kısmı otomatik araçlarla üretilmiştir. Gerçek trafikte performans daha düşük olabilir.
- Sistem bir **tespit ve uyarı** aracıdır; parametreli sorgular gibi temel güvenlik önlemlerinin yerine geçmez.

---
Hazırlayan: Berfin Sude Elgün (02230224061)
