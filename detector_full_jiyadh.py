import csv, json, re, sys

# --- Regex patterns for standalone PII ---
PII_PATTERNS = {
    "phone": re.compile(r"\b\d{10}\b"),
    "aadhar": re.compile(r"\b\d{12}\b"),
    "passport": re.compile(r"\b[A-PR-WYa-pr-wy][1-9]\d{6}\b"),
    "upi_id": re.compile(r"\b[\w.-]+@[a-zA-Z]{2,}\b"),
}

def mask_value(key, value):
    """Return masked version of PII values"""
    if key == "phone" and len(value) == 10:
        return value[:2] + "XXXXXX" + value[-2:]
    if key == "aadhar" and len(value) == 12:
        return value[:4] + " " + "XXXX XXXX" + " " + value[-4:]
    if key == "passport":
        return value[0] + "XXXXXXX"
    if key == "upi_id":
        return "XXXX@upi"
    if key == "email":
        parts = value.split("@")
        if len(parts) == 2:
            name = parts[0]
            return name[:2] + "XXX@" + parts[1]
    if key == "name":
        parts = value.split()
        return " ".join(p[0] + "XXX" for p in parts)
    return "[REDACTED_PII]"

def detect_and_redact(record_json):
    """Detect PII and redact values"""
    is_pii = False
    redacted = {}
    try:
        data = json.loads(record_json)
    except Exception:
        return record_json, False

    for key, val in data.items():
        sval = str(val)
        redacted_val = sval

        # Check standalone PII
        for pk, pattern in PII_PATTERNS.items():
            if pattern.fullmatch(sval):
                redacted_val = mask_value(pk, sval)
                is_pii = True

        # Combinatorial PII (e.g. name+email, email+address etc.)
        if key in ["name", "email", "address", "ip_address"]:
            redacted_val = mask_value(key, sval)
            is_pii = True

        redacted[key] = redacted_val

    return json.dumps(redacted), is_pii

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_jiyadh.py <input.csv>")
        sys.exit(1)

    infile = sys.argv[1]
    outfile = "redacted_output_jiyadh.csv"

    with open(infile, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        # normalize headers
        fieldnames = {h.strip().lower(): h for h in reader.fieldnames}
        record_id_col = fieldnames.get("record_id") or fieldnames.get("id") or fieldnames.get("record id")
        data_json_col = fieldnames.get("data_json") or fieldnames.get("json") or fieldnames.get("data json")

        if not record_id_col or not data_json_col:
            print("ERROR: Could not find record_id and Data_json columns. Found:", reader.fieldnames)
            sys.exit(1)

        with open(outfile, "w", newline='', encoding='utf-8') as out:
            writer = csv.writer(out)
            writer.writerow(["record_id", "redacted_data_json", "is_pii"])

            for rec in reader:
                rid = rec.get(record_id_col)
                raw_json = rec.get(data_json_col) or "{}"
                redacted_json, is_pii = detect_and_redact(raw_json)
                writer.writerow([rid, redacted_json, is_pii])

    print(f"✅ Done. Output written to {outfile}")

if __name__ == "__main__":
    main()
