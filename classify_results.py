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

# columns for the new one-row-per-domain-per-profile classified csv
PROFILE_CLASSIFIED_COLUMNS = [
    "domain",
    "profile_name",
    "connection_status",
    "tls_version_status",
    "cipher_status",
    "certificate_status",
    "profile_overall_status",
    "classification_reason",
]


# read the run id from the command line, e.g. "python classify_results.py pilot_run_001"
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


# where the domain-level summary csv should already exist
def get_summary_file_path(run_id):
    file_name = "{}_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# where the domain-level classified csv should be written
def get_classified_file_path(run_id):
    file_name = "{}_classified.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# where the domain/profile summary csv should already exist
def get_profile_summary_file_path(run_id):
    file_name = "{}_profile_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# where the domain/profile classified csv should be written
def get_profile_classified_file_path(run_id):
    file_name = "{}_profile_classified.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# read any summary csv back into a list of dictionaries, one per row
def read_summary_rows(file_path):
    rows = []

    with open(file_path, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            rows.append(row)

    return rows


# turn the csv text "true"/"false"/"null" back into real python True/False/None
def read_true_false_null(value):
    if value == "true":
        return True

    if value == "false":
        return False

    return None


# judge the domain's normal baseline tls version evidence
def classify_tls_versions(tls_1_2_supported, tls_1_3_supported):
    if tls_1_2_supported is None and tls_1_3_supported is None:  # couldn't confirm either version
        return "unknown"

    if tls_1_3_supported is True:
        return "aligned"

    if tls_1_2_supported is True and tls_1_3_supported is False:
        return "partly_aligned"

    if tls_1_2_supported is False and tls_1_3_supported is False:
        return "not_aligned"

    return "unknown"


# judge the negotiated cipher suite, shared between the domain-level and profile-level checks
def classify_cipher(cipher_name):
    cipher_name = cipher_name.upper()

    if not cipher_name:  # nothing was negotiated, so we can't judge it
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


# judge the certificate/hostname validation result, shared between domain-level and profile-level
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

    return "partly_aligned"  # https works fine, just missing this extra hardening header


def classify_redirect(redirect_observed, redirect_location):
    if redirect_observed is None:
        return "unknown"

    if redirect_observed is True and redirect_location.startswith("https://"):
        return "aligned"

    if redirect_observed is True:
        return "partly_aligned"

    return "unknown"


# combine all the domain-level checks into one overall label
def classify_overall(status, tls_status, cipher_status, certificate_status, hsts_status):
    if status != "success":  # never seen properly, so we can't grade it at all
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


# build one classified row from one domain-level summary row
# this row goes into the {run_id}_classified.csv file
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


# judge one profile call's negotiated tls version, TLS 1.3 best, TLS 1.2 still fine, older is bad
def classify_profile_tls_version(negotiated_tls_version):
    if negotiated_tls_version == "TLSv1.3":
        return "aligned"

    if negotiated_tls_version == "TLSv1.2":
        return "partly_aligned"

    if negotiated_tls_version in ("TLSv1.1", "TLSv1", "SSLv3"):  # legacy protocols, once we test them
        return "not_aligned"

    return "unknown"


# combine one profile's checks into one overall label, same idea as classify_overall
def classify_profile_overall(connection_status, tls_status, cipher_status, certificate_status):
    if connection_status != "success":  # this profile's call failed, so grade it as unknown not bad
        return "unknown"

    statuses = [tls_status, cipher_status, certificate_status]

    if "not_aligned" in statuses:
        return "not_aligned"

    if "unknown" in statuses:
        return "unknown"

    if "partly_aligned" in statuses:
        return "partly_aligned"

    return "aligned"


# explain why a profile got its label, especially important for failed profiles
def create_profile_classification_reason(connection_status, error_type, tls_status, cipher_status, certificate_status):
    if connection_status != "success":
        if error_type:
            return "This profile did not complete ({}), so the result is unknown, not non-compliant.".format(error_type)

        return "This profile did not complete, so the result is unknown, not non-compliant."

    return "TLS version: {}. Cipher: {}. Certificate: {}.".format(tls_status, cipher_status, certificate_status)


# build one classified row from one domain/profile summary row
# this row goes into the {run_id}_profile_classified.csv file
def create_profile_classified_row(profile_summary_row):
    connection_status = profile_summary_row.get("connection_status", "")
    certificate_validated = read_true_false_null(
        profile_summary_row.get("certificate_validated_by_default_context", "")
    )
    hostname_validated = read_true_false_null(profile_summary_row.get("hostname_validated", ""))

    tls_status = classify_profile_tls_version(profile_summary_row.get("negotiated_tls_version", ""))
    cipher_status = classify_cipher(profile_summary_row.get("negotiated_cipher_name", ""))
    certificate_status = classify_certificate(certificate_validated, hostname_validated)
    overall_status = classify_profile_overall(connection_status, tls_status, cipher_status, certificate_status)
    classification_reason = create_profile_classification_reason(
        connection_status, profile_summary_row.get("error_type", ""), tls_status, cipher_status, certificate_status
    )

    row = {
        "domain": profile_summary_row.get("domain", ""),
        "profile_name": profile_summary_row.get("profile_name", ""),
        "connection_status": connection_status,
        "tls_version_status": tls_status,
        "cipher_status": cipher_status,
        "certificate_status": certificate_status,
        "profile_overall_status": overall_status,
        "classification_reason": classification_reason,
    }

    return row


# write any list of classified row dictionaries out to a csv file
def write_classified_rows(rows, file_path, columns):
    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


# count how many rows landed in each classification category, works for either csv
def count_overall_statuses(rows, status_column="overall_status"):
    counts = {
        "aligned": 0,
        "partly_aligned": 0,
        "not_aligned": 0,
        "unknown": 0,
    }

    for row in rows:
        overall_status = row[status_column]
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
    write_classified_rows(classified_rows, classified_file_path, CLASSIFIED_COLUMNS)
    print("Created classified file: {}".format(classified_file_path))
    print_status_counts(count_overall_statuses(classified_rows))

    # only classify profiles if milestone 2 already produced a profile summary for this run
    profile_summary_file_path = get_profile_summary_file_path(run_id)

    if os.path.isfile(profile_summary_file_path):
        profile_summary_rows = read_summary_rows(profile_summary_file_path)
        profile_classified_rows = []

        for profile_summary_row in profile_summary_rows:
            profile_classified_rows.append(create_profile_classified_row(profile_summary_row))

        profile_classified_file_path = get_profile_classified_file_path(run_id)
        write_classified_rows(profile_classified_rows, profile_classified_file_path, PROFILE_CLASSIFIED_COLUMNS)
        print("Created profile classified file: {}".format(profile_classified_file_path))
        print_status_counts(count_overall_statuses(profile_classified_rows, "profile_overall_status"))
    else:
        print("No profile summary file found, skipping profile classification.")


if __name__ == "__main__":
    main()
