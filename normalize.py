# URLs: strip only, keep case. Lowercasing path/query may break the indicator.
# Full downcase gave 0 dedup collisions (1813 records, 2026-12-22) -> no benefit.
# Unknown type: strip only, keep case. No right to corrupt the value of an unknown type
# No refang: 0 markers in 1813 records, 2026-12-22
def normalize(ioc: str, ioc_type: str) -> str:
    ioc = ioc.strip()
    if ioc_type in ("domain", "sha256_hash", "ip:port"):
        ioc = ioc.lower()
        
    return ioc

# Dedup by normalized ioc; first occurrence wins (feed order).
def dedup(records: list) -> list:
    seen = set()
    unique_records = []
    for item in records:
        val = item["ioc"]
        if val not in seen:
            seen.add(val)
            unique_records.append(item)
    return unique_records
