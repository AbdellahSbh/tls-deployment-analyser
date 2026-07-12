# step 3: apply careful labels to the summary csv evidence
# unknown means "could not confirm", never that a website failed a rule
# usage: python classify_results.py pilot_run_001
import csv
import os
import sys


PROCESSED_RESULTS_FOLDER = "data/processed_results"

# one classified row per domain
CLASSIFIED_COLUMNS = [
    "domain",
    "baseline_overall_status",
    "legacy_tls_status",
    "aes_gcm_offer_outcome",
    "chacha20_offer_outcome",
    "tls_version_status",
    "cipher_status",
    "certificate_status",
    "hsts_status",
    "redirect_status",
    "classification_reason",
]
CLASSIFICATION_CATEGORIES = ["aligned", "partly_aligned", "not_aligned", "unknown"]
LEGACY_PROFILE_NAMES = ["tls_1_1_only", "tls_1_0_only"]
CIPHER_PROFILE_NAMES = {
    "tls_1_2_aes_gcm": "aes_gcm_offer_outcome",
    "tls_1_2_chacha20": "chacha20_offer_outcome",
}
OFFER_OUTCOME_CATEGORIES = ["accepted", "refused_at_tls_layer", "unknown"]

# one classified row per domain/profile
PROFILE_CLASSIFIED_COLUMNS = [
    "domain",
    "profile_name",
    "connection_status",
    "offer_outcome",
    "tls_version_status",
    "cipher_status",
    "certificate_status",
    "profile_overall_status",
    "classification_reason",
]


# read a run id such as pilot_run_001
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


def get_profile_summary_file_path(run_id):
    file_name = "{}_profile_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


def get_profile_classified_file_path(run_id):
    file_name = "{}_profile_classified.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# read a csv into one dictionary per row
def read_summary_rows(file_path):
    rows = []

    with open(file_path, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            rows.append(row)

    return rows


# turn csv boolean text back into True, False or None
def read_true_false_null(value):
    normalised_value = value.strip().lower()

    if normalised_value == "true":
        return True

    if normalised_value == "false":
        return False

    return None  # "null" or anything unexpected = could not confirm


# old csv files have no schema column
def read_result_schema_version(summary_row):
    try:
        return int(summary_row.get("result_schema_version", 1))
    except (TypeError, ValueError):
        return 1


# classify the normal baseline tls version evidence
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


# classify a negotiated cipher without guessing about unknown names
def classify_cipher(cipher_name):
    cipher_name = cipher_name.upper()

    if not cipher_name:
        return "unknown"

    # openssl names 3des as DES-CBC3 and export ciphers with EXP-
    weak_cipher_names = ["RC4", "3DES", "DES-CBC3", "NULL", "EXPORT", "EXP-"]

    for weak_cipher_name in weak_cipher_names:
        if weak_cipher_name in cipher_name:
            return "not_aligned"

    if "AES" in cipher_name and "GCM" in cipher_name:
        return "aligned"

    if "CHACHA20" in cipher_name and "POLY1305" in cipher_name:
        return "aligned"

    return "unknown"


# classify certificate and hostname validation evidence
def classify_certificate(certificate_validated, hostname_validated):
    if certificate_validated is None or hostname_validated is None:
        return "unknown"

    if certificate_validated is False or hostname_validated is False:
        return "not_aligned"

    if certificate_validated is True and hostname_validated is True:
        return "aligned"

    return "unknown"


# classify observed hsts header presence
def classify_hsts(hsts_present):
    if hsts_present is None:
        return "unknown"

    if hsts_present is True:
        return "aligned"

    return "partly_aligned"


# classify the old schema-1 https redirect observation
def classify_redirect(redirect_observed, redirect_location):
    if redirect_observed is None:
        return "unknown"

    if redirect_observed is True and redirect_location.startswith("https://"):
        return "aligned"

    if redirect_observed is True:
        return "partly_aligned"

    return "unknown"


# classify the schema-2 port-80 upgrade result
def classify_http_redirect(http_redirects_to_https):
    if http_redirects_to_https is None:
        return "unknown"

    if http_redirects_to_https is True:
        return "aligned"

    return "partly_aligned"


# combine baseline tls evidence; a clear failure takes priority over unknown and partial evidence
def classify_overall(status, tls_status, cipher_status, certificate_status):
    if status != "success":
        return "unknown"

    statuses = [tls_status, cipher_status, certificate_status]

    if "not_aligned" in statuses:
        return "not_aligned"

    if "unknown" in statuses:
        return "unknown"

    if "partly_aligned" in statuses:
        return "partly_aligned"

    return "aligned"


# explain the separate evidence labels in one readable sentence
def create_classification_reason(
    status,
    tls_status,
    cipher_status,
    certificate_status,
    hsts_status,
    redirect_status,
    legacy_tls_status,
    aes_gcm_offer_outcome,
    chacha20_offer_outcome,
):
    if status != "success":
        return (
            "Baseline connection failed, so baseline alignment is unknown. Legacy TLS: {}. "
            "AES-GCM offer: {}. ChaCha20 offer: {}."
        ).format(
            legacy_tls_status, aes_gcm_offer_outcome, chacha20_offer_outcome
        )

    return (
        "Baseline TLS versions: {}. Baseline cipher: {}. Baseline certificate: {}. "
        "HSTS: {}. HTTP redirect: {}. Legacy TLS: {}. AES-GCM offer: {}. ChaCha20 offer: {}."
    ).format(
        tls_status,
        cipher_status,
        certificate_status,
        hsts_status,
        redirect_status,
        legacy_tls_status,
        aes_gcm_offer_outcome,
        chacha20_offer_outcome,
    )


# build one domain-level classified row
def create_classified_row(
    summary_row,
    legacy_tls_status="unknown",
    aes_gcm_offer_outcome="unknown",
    chacha20_offer_outcome="unknown",
):
    result_schema_version = read_result_schema_version(summary_row)
    tls_1_2_supported = read_true_false_null(summary_row.get("tls_1_2_supported", ""))
    tls_1_3_supported = read_true_false_null(summary_row.get("tls_1_3_supported", ""))
    certificate_validated = read_true_false_null(
        summary_row.get("certificate_validated_by_default_context", "")
    )
    hostname_validated = read_true_false_null(summary_row.get("hostname_validated", ""))
    if result_schema_version >= 2:
        hsts_present = read_true_false_null(summary_row.get("final_https_hsts_present", ""))
    elif "initial_https_hsts_present" in summary_row:
        hsts_present = read_true_false_null(summary_row.get("initial_https_hsts_present", ""))
    else:
        hsts_present = read_true_false_null(summary_row.get("hsts_present", ""))

    tls_status = classify_tls_versions(tls_1_2_supported, tls_1_3_supported)
    cipher_status = classify_cipher(summary_row.get("negotiated_cipher_name", ""))
    certificate_status = classify_certificate(certificate_validated, hostname_validated)
    hsts_status = classify_hsts(hsts_present)
    if result_schema_version >= 2:
        http_redirects_to_https = read_true_false_null(summary_row.get("http_redirects_to_https", ""))
        redirect_status = classify_http_redirect(http_redirects_to_https)
    elif "initial_https_redirect_observed" in summary_row:
        redirect_observed = read_true_false_null(summary_row.get("initial_https_redirect_observed", ""))
        redirect_status = classify_redirect(
            redirect_observed, summary_row.get("initial_https_redirect_location", "")
        )
    else:
        redirect_observed = read_true_false_null(summary_row.get("redirect_observed", ""))
        redirect_status = classify_redirect(
            redirect_observed, summary_row.get("redirect_location", "")
        )
    baseline_overall_status = classify_overall(
        summary_row.get("status", ""),
        tls_status,
        cipher_status,
        certificate_status,
    )
    classification_reason = create_classification_reason(
        summary_row.get("status", ""),
        tls_status,
        cipher_status,
        certificate_status,
        hsts_status,
        redirect_status,
        legacy_tls_status,
        aes_gcm_offer_outcome,
        chacha20_offer_outcome,
    )

    row = {
        "domain": summary_row.get("domain", ""),
        "baseline_overall_status": baseline_overall_status,
        "legacy_tls_status": legacy_tls_status,
        "aes_gcm_offer_outcome": aes_gcm_offer_outcome,
        "chacha20_offer_outcome": chacha20_offer_outcome,
        "tls_version_status": tls_status,
        "cipher_status": cipher_status,
        "certificate_status": certificate_status,
        "hsts_status": hsts_status,
        "redirect_status": redirect_status,
        "classification_reason": classification_reason,
    }

    return row


# classify the tls version negotiated by one profile
def classify_profile_tls_version(negotiated_tls_version):
    if negotiated_tls_version == "TLSv1.3":
        return "aligned"

    if negotiated_tls_version == "TLSv1.2":
        return "partly_aligned"

    if negotiated_tls_version in ("TLSv1.1", "TLSv1", "SSLv3"):
        return "not_aligned"

    return "unknown"


def is_legacy_profile(profile_name):
    return profile_name in LEGACY_PROFILE_NAMES


# only a tls error proves refusal at the tls layer
def is_tls_refusal_error(error_type):
    return error_type.endswith("_tls_error")


# describe whether the exact offer completed, was refused or stayed inconclusive
def classify_offer_outcome(connection_status, error_type):
    if connection_status == "success":
        return "accepted"

    if connection_status == "failed" and is_tls_refusal_error(error_type):
        return "refused_at_tls_layer"

    return "unknown"


# combine both legacy offers into one domain-level label
def classify_domain_legacy_tls(profile_rows):
    legacy_rows_by_profile = {}

    for row in profile_rows:
        profile_name = row.get("profile_name", "")
        if is_legacy_profile(profile_name):
            legacy_rows_by_profile[profile_name] = row

    # one completed legacy handshake proves acceptance
    for row in legacy_rows_by_profile.values():
        if row.get("connection_status", "") == "success":
            return "not_aligned"

    # aligned needs tls-layer refusal evidence for both old versions
    for profile_name in LEGACY_PROFILE_NAMES:
        if profile_name not in legacy_rows_by_profile:
            return "unknown"

        row = legacy_rows_by_profile[profile_name]
        if row.get("connection_status", "") != "failed":
            return "unknown"

        if not is_tls_refusal_error(row.get("error_type", "")):
            return "unknown"

    return "aligned"


# calculate one legacy tls label per domain
def create_legacy_statuses_by_domain(profile_summary_rows):
    rows_by_domain = {}

    for row in profile_summary_rows:
        domain = row.get("domain", "")
        if domain not in rows_by_domain:
            rows_by_domain[domain] = []

        rows_by_domain[domain].append(row)

    statuses_by_domain = {}
    for domain, domain_rows in rows_by_domain.items():
        statuses_by_domain[domain] = classify_domain_legacy_tls(domain_rows)

    return statuses_by_domain


# keep AES-GCM and ChaCha20 offer outcomes separate from compliance labels
def create_cipher_offer_outcomes_by_domain(profile_summary_rows):
    outcomes_by_domain = {}

    for row in profile_summary_rows:
        profile_name = row.get("profile_name", "")
        if profile_name not in CIPHER_PROFILE_NAMES:
            continue

        domain = row.get("domain", "")
        if domain not in outcomes_by_domain:
            outcomes_by_domain[domain] = {}

        outcome_column = CIPHER_PROFILE_NAMES[profile_name]
        outcomes_by_domain[domain][outcome_column] = classify_offer_outcome(
            row.get("connection_status", ""), row.get("error_type", "")
        )

    return outcomes_by_domain


# combine the evidence for one profile
def classify_profile_overall(profile_name, connection_status, error_type, tls_status, cipher_status, certificate_status):
    if is_legacy_profile(profile_name):
        if connection_status == "success":
            return "not_aligned"

        if connection_status == "failed" and is_tls_refusal_error(error_type):
            return "aligned"

        return "unknown"

    if connection_status != "success":
        return "unknown"

    statuses = [tls_status, cipher_status, certificate_status]

    if "not_aligned" in statuses:
        return "not_aligned"

    if "unknown" in statuses:
        return "unknown"

    if "partly_aligned" in statuses:
        return "partly_aligned"

    return "aligned"


# explain failed profiles without blaming the website when evidence is inconclusive
def create_profile_classification_reason(profile_name, connection_status, error_type, tls_status, cipher_status, certificate_status):
    if is_legacy_profile(profile_name):
        if connection_status == "success":
            return "Legacy TLS profile completed, so the server accepted an outdated protocol offer."

        if connection_status == "failed" and is_tls_refusal_error(error_type):
            return "Legacy TLS profile was refused at the TLS layer ({}), so legacy TLS was not accepted.".format(error_type)

        if connection_status == "not_testable_locally":
            return "Legacy TLS profile could not be tested locally ({}), so the result is unknown.".format(error_type)

        if error_type:
            return "Legacy TLS profile did not complete ({}), so the result is unknown.".format(error_type)

        return "Legacy TLS profile did not complete, so the result is unknown."

    if connection_status != "success":
        if error_type:
            return "This profile did not complete ({}), so the result is unknown, not non-compliant.".format(error_type)

        return "This profile did not complete, so the result is unknown, not non-compliant."

    return "TLS version: {}. Cipher: {}. Certificate: {}.".format(tls_status, cipher_status, certificate_status)


# build one profile-level classified row
def create_profile_classified_row(profile_summary_row):
    profile_name = profile_summary_row.get("profile_name", "")
    connection_status = profile_summary_row.get("connection_status", "")
    error_type = profile_summary_row.get("error_type", "")
    offer_outcome = classify_offer_outcome(connection_status, error_type)
    certificate_validated = read_true_false_null(
        profile_summary_row.get("certificate_validated_by_default_context", "")
    )
    hostname_validated = read_true_false_null(profile_summary_row.get("hostname_validated", ""))

    tls_status = classify_profile_tls_version(profile_summary_row.get("negotiated_tls_version", ""))
    cipher_status = classify_cipher(profile_summary_row.get("negotiated_cipher_name", ""))
    certificate_status = classify_certificate(certificate_validated, hostname_validated)
    overall_status = classify_profile_overall(
        profile_name, connection_status, error_type, tls_status, cipher_status, certificate_status
    )
    classification_reason = create_profile_classification_reason(
        profile_name, connection_status, error_type, tls_status, cipher_status, certificate_status
    )

    row = {
        "domain": profile_summary_row.get("domain", ""),
        "profile_name": profile_name,
        "connection_status": connection_status,
        "offer_outcome": offer_outcome,
        "tls_version_status": tls_status,
        "cipher_status": cipher_status,
        "certificate_status": certificate_status,
        "profile_overall_status": overall_status,
        "classification_reason": classification_reason,
    }

    return row


def write_classified_rows(rows, file_path, columns):
    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


def count_overall_statuses(rows, status_column="baseline_overall_status"):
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


def count_offer_outcomes(rows, profile_name):
    counts = {category: 0 for category in OFFER_OUTCOME_CATEGORIES}

    for row in rows:
        if row.get("profile_name", "") == profile_name:
            outcome = row.get("offer_outcome", "unknown")
            counts[outcome] = counts[outcome] + 1

    return counts


def print_offer_outcome_counts(counts):
    for category in OFFER_OUTCOME_CATEGORIES:
        print("{}: {}".format(category, counts[category]))


def main():
    run_id = get_run_id()

    if not run_id:
        return

    summary_file_path = get_summary_file_path(run_id)

    if not os.path.isfile(summary_file_path):  # analyse_results.py was not run yet for this run
        print("Summary file was not found: {}".format(summary_file_path))
        return

    # profile evidence supplies the legacy and cipher-offer outcomes for each domain
    profile_summary_file_path = get_profile_summary_file_path(run_id)
    profile_summary_rows = []
    legacy_statuses_by_domain = {}
    cipher_outcomes_by_domain = {}

    if os.path.isfile(profile_summary_file_path):
        profile_summary_rows = read_summary_rows(profile_summary_file_path)
        legacy_statuses_by_domain = create_legacy_statuses_by_domain(profile_summary_rows)
        cipher_outcomes_by_domain = create_cipher_offer_outcomes_by_domain(profile_summary_rows)

    # baseline, legacy, cipher, redirect and hsts stay separate
    summary_rows = read_summary_rows(summary_file_path)
    classified_rows = []

    for summary_row in summary_rows:
        domain = summary_row.get("domain", "")
        legacy_tls_status = legacy_statuses_by_domain.get(domain, "unknown")
        cipher_outcomes = cipher_outcomes_by_domain.get(domain, {})
        classified_row = create_classified_row(
            summary_row,
            legacy_tls_status,
            cipher_outcomes.get("aes_gcm_offer_outcome", "unknown"),
            cipher_outcomes.get("chacha20_offer_outcome", "unknown"),
        )
        classified_rows.append(classified_row)

    classified_file_path = get_classified_file_path(run_id)
    write_classified_rows(classified_rows, classified_file_path, CLASSIFIED_COLUMNS)
    print("Created classified file: {}".format(classified_file_path))
    print("Baseline alignment counts:")
    print_status_counts(count_overall_statuses(classified_rows))
    print("Legacy TLS counts:")
    print_status_counts(count_overall_statuses(classified_rows, "legacy_tls_status"))

    # old runs may not have a profile summary
    if os.path.isfile(profile_summary_file_path):
        profile_classified_rows = []

        for profile_summary_row in profile_summary_rows:
            profile_classified_rows.append(create_profile_classified_row(profile_summary_row))

        profile_classified_file_path = get_profile_classified_file_path(run_id)
        write_classified_rows(profile_classified_rows, profile_classified_file_path, PROFILE_CLASSIFIED_COLUMNS)
        print("Created profile classified file: {}".format(profile_classified_file_path))
        print_status_counts(count_overall_statuses(profile_classified_rows, "profile_overall_status"))
        print("AES-GCM offer outcomes:")
        print_offer_outcome_counts(count_offer_outcomes(profile_classified_rows, "tls_1_2_aes_gcm"))
        print("ChaCha20 offer outcomes:")
        print_offer_outcome_counts(count_offer_outcomes(profile_classified_rows, "tls_1_2_chacha20"))
    else:
        print("No profile summary file found, skipping profile classification.")


if __name__ == "__main__":
    main()
