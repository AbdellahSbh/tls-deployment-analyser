import csv
import os
import sys


PROCESSED_RESULTS_FOLDER = "data/processed_results"
CLASSIFIED_COLUMNS = [
    "domain",
    "overall_status",
    "tls_version_status",
    "cipher_status",
    "certificate_status",
    "hsts_status",
    "redirect_status",
    "classification_reason",
]
CLASSIFICATION_CATEGORIES = ["aligned", "partly_aligned", "not_aligned", "unknown"]


def get_run_id():
    if len(sys.argv) != 2:
        print("Use: python classify_results.py pilot_run_001")
        return ""

    run_id = sys.argv[1]
    run_number_text = run_id.replace("pilot_run_", "")

    if not run_id.startswith("pilot_run_") or not run_number_text.isdigit():
        print("Run ID must look like pilot_run_001.")
        return ""

    return run_id


def get_summary_file_path(run_id):
    file_name = "{}_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


def get_classified_file_path(run_id):
    file_name = "{}_classified.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


def read_summary_rows(file_path):
    rows = []

    with open(file_path, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            rows.append(row)

    return rows


def read_true_false_null(value):
    if value == "true":
        return True

    if value == "false":
        return False

    return None


def classify_tls_versions(tls_1_2_supported, tls_1_3_supported):
    if tls_1_2_supported is None and tls_1_3_supported is None:
        return "unknown"

    if tls_1_3_supported is True:
        return "aligned"

    if tls_1_2_supported is True and tls_1_3_supported is False:
        return "partly_aligned"

    if tls_1_2_supported is False and tls_1_3_supported is False:
        return "not_aligned"

    return "unknown"


def classify_cipher(cipher_name):
    cipher_name = cipher_name.upper()

    if not cipher_name:
        return "unknown"

    weak_cipher_names = ["RC4", "3DES", "NULL", "EXPORT"]

    for weak_cipher_name in weak_cipher_names:
        if weak_cipher_name in cipher_name:
            return "not_aligned"

    if "AES" in cipher_name and "GCM" in cipher_name:
        return "aligned"

    if "CHACHA20" in cipher_name and "POLY1305" in cipher_name:
        return "aligned"

    return "unknown"


def classify_certificate(certificate_validated, hostname_validated):
    if certificate_validated is None or hostname_validated is None:
        return "unknown"

    if certificate_validated is False or hostname_validated is False:
        return "not_aligned"

    if certificate_validated is True and hostname_validated is True:
        return "aligned"

    return "unknown"


def classify_hsts(hsts_present):
    if hsts_present is None:
        return "unknown"

    if hsts_present is True:
        return "aligned"

    return "partly_aligned"


def classify_redirect(redirect_observed, redirect_location):
    if redirect_observed is None:
        return "unknown"

    if redirect_observed is True and redirect_location.startswith("https://"):
        return "aligned"

    if redirect_observed is True:
        return "partly_aligned"

    return "unknown"


def classify_overall(status, tls_status, cipher_status, certificate_status, hsts_status):
    if status != "success":
        return "unknown"

    statuses = [tls_status, cipher_status, certificate_status, hsts_status]

    if "not_aligned" in statuses:
        return "not_aligned"

    if "unknown" in statuses:
        return "unknown"

    if "partly_aligned" in statuses:
        return "partly_aligned"

    return "aligned"


def create_classification_reason(status, tls_status, cipher_status, certificate_status, hsts_status, redirect_status):
    if status != "success":
        return "The connection assessment failed, so the observed deployment is unknown."

    return (
        "TLS versions: {}. Cipher: {}. Certificate: {}. HSTS: {}. Redirect: {}."
    ).format(tls_status, cipher_status, certificate_status, hsts_status, redirect_status)


def create_classified_row(summary_row):
    tls_1_2_supported = read_true_false_null(summary_row.get("tls_1_2_supported", ""))
    tls_1_3_supported = read_true_false_null(summary_row.get("tls_1_3_supported", ""))
    certificate_validated = read_true_false_null(
        summary_row.get("certificate_validated_by_default_context", "")
    )
    hostname_validated = read_true_false_null(summary_row.get("hostname_validated", ""))
    hsts_present = read_true_false_null(summary_row.get("hsts_present", ""))
    redirect_observed = read_true_false_null(summary_row.get("redirect_observed", ""))

    tls_status = classify_tls_versions(tls_1_2_supported, tls_1_3_supported)
    cipher_status = classify_cipher(summary_row.get("negotiated_cipher_name", ""))
    certificate_status = classify_certificate(certificate_validated, hostname_validated)
    hsts_status = classify_hsts(hsts_present)
    redirect_status = classify_redirect(
        redirect_observed, summary_row.get("redirect_location", "")
    )
    overall_status = classify_overall(
        summary_row.get("status", ""),
        tls_status,
        cipher_status,
        certificate_status,
        hsts_status,
    )
    classification_reason = create_classification_reason(
        summary_row.get("status", ""),
        tls_status,
        cipher_status,
        certificate_status,
        hsts_status,
        redirect_status,
    )

    row = {
        "domain": summary_row.get("domain", ""),
        "overall_status": overall_status,
        "tls_version_status": tls_status,
        "cipher_status": cipher_status,
        "certificate_status": certificate_status,
        "hsts_status": hsts_status,
        "redirect_status": redirect_status,
        "classification_reason": classification_reason,
    }

    return row


def write_classified_rows(rows, file_path):
    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CLASSIFIED_COLUMNS)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


def count_overall_statuses(rows):
    counts = {
        "aligned": 0,
        "partly_aligned": 0,
        "not_aligned": 0,
        "unknown": 0,
    }

    for row in rows:
        overall_status = row["overall_status"]
        counts[overall_status] = counts[overall_status] + 1

    return counts


def print_status_counts(counts):
    for category in CLASSIFICATION_CATEGORIES:
        print("{}: {}".format(category, counts[category]))


def main():
    run_id = get_run_id()

    if not run_id:
        return

    summary_file_path = get_summary_file_path(run_id)

    if not os.path.isfile(summary_file_path):
        print("Summary file was not found: {}".format(summary_file_path))
        return

    summary_rows = read_summary_rows(summary_file_path)
    classified_rows = []

    for summary_row in summary_rows:
        classified_row = create_classified_row(summary_row)
        classified_rows.append(classified_row)

    classified_file_path = get_classified_file_path(run_id)
    write_classified_rows(classified_rows, classified_file_path)
    print("Created classified file: {}".format(classified_file_path))
    print_status_counts(count_overall_statuses(classified_rows))


if __name__ == "__main__":
    main()
