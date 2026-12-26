"""SQL Injection için kural tabanlı (regex) şüpheli kalıp tespiti.

Bu modül iki yerde kullanılır:
  1) /api/quick-check  -> yazarken hızlı ve hafif ön değerlendirme
  2) /api/analyze      -> ML sonucunu açıklamak için "hangi unsurlar şüpheli?"
"""
import re
from dataclasses import dataclass


def normalize(text: str) -> str:
    """Modelin ve kuralların gördüğü ortak biçim: küçük harf + tek boşluk.

    Veri analizinde saldırı örneklerinin çoğunun küçük harfli ve parantezlerin
    etrafında fazladan boşluklu (sqlmap çıktısı) olduğu, normal sorguların ise
    büyük harfli 'SELECT' ile yazıldığı görüldü. Modelin bu biçimsel farkı
    ezberlememesi için tüm girdiler normalize edilir.
    """
    text = (text or "").lower()
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"\s*([(),=])\s*", r"\1", text)
    return text.strip()


@dataclass(frozen=True)
class Rule:
    name: str
    regex: re.Pattern
    weight: int          # 1 = düşük, 2 = orta, 3 = yüksek tehlike
    description: str


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


RULES = [
    Rule("Tautoloji (her zaman doğru koşul)", _r(r"\b(or|and)\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\2['\"]?"), 3,
         "OR 1=1 / 'a'='a' gibi her zaman doğru koşullar kimlik doğrulamayı atlatmak için kullanılır."),
    Rule("UNION SELECT", _r(r"\bunion\b(\s+all)?\s+select\b"), 3,
         "Başka tablolardaki verileri sonuca eklemek için kullanılır."),
    Rule("Yığılmış sorgu (stacked query)", _r(r";\s*(drop|delete|insert|update|shutdown|exec|create|alter|truncate)\b"), 3,
         "Noktalı virgülden sonra ikinci bir yıkıcı komut çalıştırma girişimi."),
    Rule("Yıkıcı komut", _r(r"\b(drop\s+(table|database)|truncate\s+table|shutdown)\b"), 3,
         "Tablo/veritabanını silebilecek komutlar."),
    Rule("Komut çalıştırma", _r(r"\b(xp_cmdshell|exec\s+master|sp_executesql|load_file|into\s+(out|dump)file)\b"), 3,
         "Sunucuda komut çalıştırma veya dosya okuma/yazma girişimi."),
    Rule("Zaman tabanlı kör SQLi", _r(r"\b(sleep|benchmark|pg_sleep|waitfor\s+delay|randomblob)\s*\("), 3,
         "Yanıt süresini geciktirerek veri sızdırma tekniği."),
    Rule("Hata tabanlı SQLi", _r(r"\b(extractvalue|updatexml|convert\s*\(\s*int|cast\s*\(.*\bas\s+int)"), 2,
         "Veritabanı hata mesajları üzerinden veri sızdırma."),
    Rule("Sistem tablosu erişimi", _r(r"\b(information_schema|sysobjects|syscolumns|sysibm|pg_catalog|mysql\.user|sqlite_master|all_tables)\b"), 2,
         "Veritabanı şemasını keşfetme girişimi."),
    Rule("Yorum ile sorgu kesme", _r(r"(--|#|/\*)"), 2,
         "Sorgunun geri kalanını yorum satırına çevirerek etkisizleştirme."),
    Rule("Tırnak kaçışı", _r(r"^\s*[\w%-]*['\"]\s*(\)|or|and|\|\||;|--|#)"), 2,
         "Girdinin tırnakla kapatılıp SQL koduna geçilmesi."),
    Rule("Koşullu ifade / boolean kör SQLi", _r(r"\b(case\s+when|if\s*\(|iif\s*\(|make_set|elt\s*\()"), 2,
         "Doğru/yanlış yanıt farkı ile veri sızdırma."),
    Rule("Kodlanmış değer", _r(r"(0x[0-9a-f]{4,}|char\s*\(\s*\d+|chr\s*\(\s*\d+|concat\s*\()"), 1,
         "Filtreleri atlatmak için hex/char ile kodlanmış değerler."),
    Rule("String birleştirme", _r(r"\|\|"), 1,
         "Oracle/PostgreSQL tarzı string birleştirme ile enjeksiyon."),
]

SEVERITY_LABELS = {0: "Yok", 1: "Düşük", 2: "Orta", 3: "Yüksek", 4: "Kritik"}


def find_suspicious(text: str):
    """Sorgudaki şüpheli unsurları konumlarıyla birlikte döndürür."""
    hits = []
    for rule in RULES:
        for m in rule.regex.finditer(text or ""):
            hits.append({
                "rule": rule.name,
                "match": m.group(0),
                "start": m.start(),
                "end": m.end(),
                "weight": rule.weight,
                "description": rule.description,
            })
    hits.sort(key=lambda h: h["start"])
    return hits


def quick_score(text: str):
    """Hafif ön değerlendirme: sadece regex, model yok (< 1 ms)."""
    hits = find_suspicious(text)
    score = min(sum(h["weight"] for h in {h["rule"]: h for h in hits}.values()), 10)
    if score >= 5:
        level = "high"
    elif score >= 2:
        level = "medium"
    else:
        level = "low"
    return {"score": score, "level": level, "flags": sorted({h["rule"] for h in hits})}


def severity(probability: float, hits) -> dict:
    """Tehlike seviyesi = model olasılığı + bulunan kalıpların ağırlığı."""
    if probability < 0.5:
        lvl = 1 if hits and probability >= 0.3 else 0
    else:
        max_w = max((h["weight"] for h in hits), default=1)
        lvl = max_w
        if probability >= 0.95 and max_w >= 3:
            lvl = 4
    return {"level": lvl, "label": SEVERITY_LABELS[lvl]}
