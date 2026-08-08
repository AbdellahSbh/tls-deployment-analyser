import csv
import os
import re
import sys


PROCESSED_RESULTS_FOLDER = "data/processed_results"

# one classified row per domain
CLASSIFIED_COLUMNS = [
    "domain",
    "baseline_overall_status",
    "baseline_unknown_reason",
    "baseline_unknown_detail",
    "legacy_tls_status",
    "legacy_unknown_reason",
    "legacy_unknown_detail",
    "aes_gcm_offer_outcome",
    "chacha20_offer_outcome",
    "tls_version_status",
    "cipher_status",
    "certificate_status",
    "certificate_finding",
    "hsts_status",
    "hsts_finding",
    "hsts_max_age_seconds",
    "hsts_unknown_reason",
    "hsts_unknown_detail",
    "redirect_status",
    "redirect_unknown_reason",
    "redirect_unknown_detail",
    "classification_reason",
]
CLASSIFICATION_CATEGORIES = ["aligned", "partly_aligned", "not_aligned", "unknown"]
LEGACY_PROFILE_NAMES = ["tls_1_1_only", "tls_1_0_only"]
CIPHER_PROFILE_NAMES = {
    "tls_1_2_aes_gcm": "aes_gcm_offer_outcome",
    "tls_1_2_chacha20": "chacha20_offer_outcome",
}
MODERN_TLS_PROFILE_NAMES = ["tls_1_2_only", "tls_1_3_only"]
OFFER_OUTCOME_CATEGORIES = ["accepted", "refused_at_tls_layer", "unknown"]
HSTS_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
HSTS_DIGITS_RE = re.compile(r"^[0-9]+$")

# one classified row per domain/profile
PROFILE_CLASSIFIED_COLUMNS = [
    "domain",
    "profile_name",
    "connection_status",
    "offer_outcome",
    "unknown_reason",
    "unknown_detail",
    "tls_version_status",
    "cipher_status",
    "certificate_status",
    "certificate_finding",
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


def classify_certificate_error_detail(error_message):
    message = error_message.lower()

    if "hostname mismatch" in message or "not valid for" in message:
        return "hostname_mismatch"

    if "certificate has expired" in message or "certificate expired" in message:
        return "expired_certificate"

    if "not yet valid" in message:
        return "certificate_not_yet_valid"

    if "unable to get local issuer certificate" in message:
        return "unable_to_get_local_issuer"

    if "self signed certificate in certificate chain" in message:
        return "self_signed_certificate_in_chain"

    if "self signed certificate" in message:
        return "self_signed_certificate"

    if "certificate revoked" in message:
        return "revoked_certificate"

    return "other_certificate_error"


# keep the reason for an unknown result separate from the result itself
def classify_unknown_evidence(error_type, error_message, fallback_reason="missing_evidence"):
    error_type = error_type.lower()
    error_message = error_message.lower()

    if "domain_name_error" in error_type or "dns" in error_type:
        return "dns_error", "domain_name_resolution_failed"

    if "certificate_error" in error_type or "certificate verify failed" in error_message:
        return "certificate_error", classify_certificate_error_detail(error_message)

    if "local_setup_error" in error_type or "not_testable_locally" in error_type:
        return "local_limitation", "openssl_could_not_construct_offer"

    if "timeout" in error_type:
        return "timeout", "connection_timed_out"

    if "network_error" in error_type:
        return "network_error", "network_connection_failed"

    if "tls_error" in error_type:
        return "tls_handshake_error", "tls_handshake_did_not_complete"

    if "redirect_loop_error" in error_type:
        return "http_observation_error", "redirect_loop"

    if "redirect_limit_error" in error_type:
        return "http_observation_error", "redirect_limit_reached"

    if "response_error" in error_type:
        return "http_observation_error", "invalid_or_incomplete_http_response"

    return fallback_reason, "required_evidence_was_not_recorded"


def classify_certificate_finding(
    certificate_validated,
    hostname_validated,
    error_type="",
    error_message="",
):
    if "certificate_error" in error_type.lower() or "certificate verify failed" in error_message.lower():
        return classify_certificate_error_detail(error_message)

    if hostname_validated is False:
        return "hostname_mismatch"

    if certificate_validated is False:
        return "certificate_validation_failed"

    if certificate_validated is True and hostname_validated is True:
        return "valid"

    return "not_observed"


# combine the forced-version checks with the clearer profile outcomes
def classify_tls_versions(
    tls_1_2_supported,
    tls_1_3_supported,
    tls_1_2_offer_outcome="unknown",
    tls_1_3_offer_outcome="unknown",
):
    tls_1_2_accepted = (
        tls_1_2_supported is True or tls_1_2_offer_outcome == "accepted"
    )
    tls_1_3_accepted = (
        tls_1_3_supported is True or tls_1_3_offer_outcome == "accepted"
    )
    tls_1_2_refused = (
        tls_1_2_supported is False
        or tls_1_2_offer_outcome == "refused_at_tls_layer"
    )
    tls_1_3_refused = (
        tls_1_3_supported is False
        or tls_1_3_offer_outcome == "refused_at_tls_layer"
    )

    if tls_1_2_accepted and tls_1_3_accepted:
        return "aligned"

    if (tls_1_2_accepted and tls_1_3_refused) or (
        tls_1_3_accepted and tls_1_2_refused
    ):
        return "partly_aligned"

    if tls_1_2_refused and tls_1_3_refused:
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
def classify_certificate(
    certificate_validated,
    hostname_validated,
    error_type="",
    error_message="",
):
    finding = classify_certificate_finding(
        certificate_validated,
        hostname_validated,
        error_type,
        error_message,
    )

    if finding == "valid":
        return "aligned"

    if finding != "not_observed":
        return "not_aligned"

    return "unknown"


# use the first baseline result when it contains evidence, otherwise use the repeated default profile
def get_baseline_certificate_evidence(summary_row, default_profile_row):
    summary_certificate_validated = read_true_false_null(
        summary_row.get("certificate_validated_by_default_context", "")
    )
    summary_hostname_validated = read_true_false_null(
        summary_row.get("hostname_validated", "")
    )
    summary_status = classify_certificate(
        summary_certificate_validated,
        summary_hostname_validated,
    )
    summary_finding = classify_certificate_finding(
        summary_certificate_validated,
        summary_hostname_validated,
    )

    if summary_status != "unknown":
        return summary_status, summary_finding

    if default_profile_row:
        profile_certificate_validated = read_true_false_null(
            default_profile_row.get("certificate_validated_by_default_context", "")
        )
        profile_hostname_validated = read_true_false_null(
            default_profile_row.get("hostname_validated", "")
        )
        profile_status = classify_certificate(
            profile_certificate_validated,
            profile_hostname_validated,
            default_profile_row.get("error_type", ""),
            default_profile_row.get("error_message", ""),
        )
        profile_finding = classify_certificate_finding(
            profile_certificate_validated,
            profile_hostname_validated,
            default_profile_row.get("error_type", ""),
            default_profile_row.get("error_message", ""),
        )

        if profile_status != "unknown":
            return profile_status, profile_finding

    return "unknown", "not_observed"


# split an hsts field without treating delimiters inside quoted strings as separators
def split_hsts_outside_quotes(value, delimiter):
    parts = []
    current = []
    quoted = False
    escaped = False

    for character in value:
        if escaped:
            current.append(character)
            escaped = False
        elif quoted and character == "\\":
            current.append(character)
            escaped = True
        elif character == '"':
            current.append(character)
            quoted = not quoted
        elif character == delimiter and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(character)

    if quoted or escaped:
        return None

    parts.append("".join(current))
    return parts


def parse_hsts_quoted_string(value):
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return None

    parsed = []
    index = 1
    while index < len(value) - 1:
        character = value[index]
        character_number = ord(character)

        if character == "\\":
            index += 1
            if index >= len(value) - 1:
                return None

            escaped_character = value[index]
            if ord(escaped_character) > 127:
                return None

            parsed.append(escaped_character)
        elif (
            character == '"'
            or character_number < 32
            or character_number == 127
            or character_number > 127
        ):
            return None
        else:
            parsed.append(character)

        index += 1

    return "".join(parsed)


def parse_hsts_value(value):
    value = value.strip(" \t")

    if value.startswith('"'):
        return parse_hsts_quoted_string(value)

    if HSTS_TOKEN_RE.fullmatch(value):
        return value

    return None


def read_hsts_max_age(hsts_header):
    # http.client joins repeated fields with commas. RFC 6797 uses only the
    # first STS field value, so commas inside quoted strings are not separators.
    fields = split_hsts_outside_quotes(hsts_header, ",")
    if fields is None or not fields:
        return None

    first_header = fields[0].strip(" \t")
    directives = split_hsts_outside_quotes(first_header, ";")
    if directives is None or not directives:
        return None

    parsed_directives = []
    for raw_directive in directives:
        raw_directive = raw_directive.strip(" \t")

        # RFC 6797 permits an omitted directive around a semicolon.
        if not raw_directive:
            continue

        if "=" in raw_directive:
            name, raw_value = raw_directive.split("=", 1)
            name = name.strip(" \t")
            value = parse_hsts_value(raw_value)

            if not HSTS_TOKEN_RE.fullmatch(name) or value is None:
                return None

            parsed_directives.append((name.lower(), value))
        else:
            if not HSTS_TOKEN_RE.fullmatch(raw_directive):
                return None

            parsed_directives.append((raw_directive.lower(), None))

    max_ages = [
        value for name, value in parsed_directives if name == "max-age"
    ]
    if len(max_ages) != 1:
        return None

    max_age = max_ages[0]
    if max_age is None or not HSTS_DIGITS_RE.fullmatch(max_age):
        return None

    include_subdomains = [
        value for name, value in parsed_directives if name == "includesubdomains"
    ]
    if len(include_subdomains) > 1 or any(
        value is not None for value in include_subdomains
    ):
        return None

    return int(max_age)


def classify_hsts_finding(hsts_present, hsts_header):
    if hsts_present is None:
        return "unknown", None

    if hsts_present is False:
        return "absent", None

    max_age = read_hsts_max_age(hsts_header)

    if max_age is None:
        return "invalid", None

    if max_age == 0:
        return "disabled", 0

    return "active", max_age


# only a valid positive max-age proves that the observed hsts policy is active
def classify_hsts(hsts_present, hsts_header):
    finding, _ = classify_hsts_finding(hsts_present, hsts_header)

    if finding == "unknown":
        return "unknown"

    if finding == "active":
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
    statuses = [tls_status, cipher_status, certificate_status]

    if "not_aligned" in statuses:
        return "not_aligned"

    if status != "success":
        return "unknown"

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
        if certificate_status == "not_aligned":
            return (
                "Certificate validation failed, so the certificate result is not aligned. "
                "Legacy TLS: {}. AES-GCM offer: {}. ChaCha20 offer: {}."
            ).format(
                legacy_tls_status, aes_gcm_offer_outcome, chacha20_offer_outcome
            )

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


def get_baseline_error_evidence(summary_row):
    error_types = summary_row.get("error_type", "").split(" | ")
    error_messages = summary_row.get("error_message", "").split(" | ")
    baseline_error_types = []
    baseline_error_messages = []

    for index, error_type in enumerate(error_types):
        if not error_type or error_type.lower().startswith("http_"):
            continue

        baseline_error_types.append(error_type)
        if index < len(error_messages):
            baseline_error_messages.append(error_messages[index])

    return " | ".join(baseline_error_types), " | ".join(
        baseline_error_messages
    )


def create_baseline_unknown_evidence(
    summary_row,
    default_profile_row,
    profile_rows,
    baseline_status,
    tls_status,
    cipher_status,
    certificate_status,
):
    if baseline_status != "unknown":
        return "", ""

    if tls_status == "unknown":
        modern_error_types = []
        modern_error_messages = []

        for profile_row in profile_rows:
            if profile_row.get("profile_name", "") not in MODERN_TLS_PROFILE_NAMES:
                continue

            if classify_offer_outcome(
                profile_row.get("connection_status", ""),
                profile_row.get("error_type", ""),
            ) != "unknown":
                continue

            modern_error_types.append(profile_row.get("error_type", ""))
            modern_error_messages.append(profile_row.get("error_message", ""))

        if modern_error_types:
            return classify_unknown_evidence(
                " | ".join(modern_error_types),
                " | ".join(modern_error_messages),
            )

    if cipher_status == "unknown":
        cipher_name = summary_row.get("negotiated_cipher_name", "")
        if not cipher_name:
            cipher_name = default_profile_row.get("negotiated_cipher_name", "")

        if cipher_name:
            return "unclassified_cipher", cipher_name

    if certificate_status == "unknown":
        if default_profile_row and default_profile_row.get("connection_status", "") != "success":
            return classify_unknown_evidence(
                default_profile_row.get("error_type", ""),
                default_profile_row.get("error_message", ""),
            )

    baseline_error_type, baseline_error_message = get_baseline_error_evidence(
        summary_row
    )
    return classify_unknown_evidence(
        baseline_error_type,
        baseline_error_message,
    )


def create_legacy_unknown_evidence(summary_row, legacy_profile_rows, legacy_status):
    if legacy_status != "unknown":
        return "", ""

    rows_by_profile = {}
    inconclusive_error_types = []
    inconclusive_error_messages = []

    for row in legacy_profile_rows:
        profile_name = row.get("profile_name", "")
        if not is_legacy_profile(profile_name):
            continue

        rows_by_profile[profile_name] = row
        connection_status = row.get("connection_status", "")
        error_type = row.get("error_type", "")

        if connection_status == "success" or is_tls_refusal_error(error_type):
            continue

        inconclusive_error_types.append(error_type)
        inconclusive_error_messages.append(row.get("error_message", ""))

    if inconclusive_error_types:
        return classify_unknown_evidence(
            " | ".join(inconclusive_error_types),
            " | ".join(inconclusive_error_messages),
        )

    missing_profiles = []
    for profile_name in LEGACY_PROFILE_NAMES:
        if profile_name not in rows_by_profile:
            missing_profiles.append(profile_name)

    if missing_profiles:
        reason, detail = classify_unknown_evidence(
            summary_row.get("error_type", ""),
            summary_row.get("error_message", ""),
        )
        if reason != "missing_evidence":
            return reason, detail

        return "missing_profile_evidence", "+".join(missing_profiles)

    return "missing_evidence", "legacy_profile_result_was_inconclusive"


def create_web_unknown_evidence(summary_row, web_status, observation_name):
    if web_status != "unknown":
        return "", ""

    error_type = summary_row.get("http_observation_error_type", "")
    error_message = summary_row.get("http_observation_error_message", "")

    if not error_type:
        error_type = summary_row.get("error_type", "")
        error_message = summary_row.get("error_message", "")

    reason, detail = classify_unknown_evidence(error_type, error_message)
    if reason != "missing_evidence":
        return reason, detail

    if observation_name == "hsts":
        final_url = summary_row.get("final_url", "")
        if final_url and not final_url.lower().startswith("https://"):
            return "no_final_https_response", "final_url_was_not_https"

        if read_true_false_null(summary_row.get("http_redirects_to_https", "")) is False:
            return "no_final_https_response", "http_request_did_not_reach_https"

    return "missing_evidence", "web_observation_was_not_recorded"


# build one domain-level classified row
def create_classified_row(
    summary_row,
    legacy_tls_status="unknown",
    aes_gcm_offer_outcome="unknown",
    chacha20_offer_outcome="unknown",
    default_profile_row=None,
    legacy_profile_rows=None,
    tls_1_2_offer_outcome="unknown",
    tls_1_3_offer_outcome="unknown",
):
    if default_profile_row is None:
        default_profile_row = {}

    if legacy_profile_rows is None:
        legacy_profile_rows = []

    result_schema_version = read_result_schema_version(summary_row)
    tls_1_2_supported = read_true_false_null(summary_row.get("tls_1_2_supported", ""))
    tls_1_3_supported = read_true_false_null(summary_row.get("tls_1_3_supported", ""))
    if result_schema_version >= 2:
        hsts_present = read_true_false_null(summary_row.get("final_https_hsts_present", ""))
        hsts_header = summary_row.get("final_https_hsts_header", "")
    elif "initial_https_hsts_present" in summary_row:
        hsts_present = read_true_false_null(summary_row.get("initial_https_hsts_present", ""))
        hsts_header = summary_row.get("initial_https_hsts_header", "")
    else:
        hsts_present = read_true_false_null(summary_row.get("hsts_present", ""))
        hsts_header = summary_row.get("hsts_header", "")

    tls_status = classify_tls_versions(
        tls_1_2_supported,
        tls_1_3_supported,
        tls_1_2_offer_outcome,
        tls_1_3_offer_outcome,
    )
    cipher_name = summary_row.get("negotiated_cipher_name", "")
    if (
        not cipher_name
        and default_profile_row.get("connection_status", "") == "success"
    ):
        cipher_name = default_profile_row.get("negotiated_cipher_name", "")

    cipher_status = classify_cipher(cipher_name)
    certificate_status, certificate_finding = get_baseline_certificate_evidence(
        summary_row,
        default_profile_row,
    )
    hsts_finding, hsts_max_age_seconds = classify_hsts_finding(
        hsts_present, hsts_header
    )
    hsts_status = classify_hsts(hsts_present, hsts_header)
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
    baseline_connection_status = summary_row.get("status", "")
    if default_profile_row.get("connection_status", "") == "success":
        baseline_connection_status = "success"

    baseline_overall_status = classify_overall(
        baseline_connection_status,
        tls_status,
        cipher_status,
        certificate_status,
    )
    baseline_unknown_reason, baseline_unknown_detail = create_baseline_unknown_evidence(
        summary_row,
        default_profile_row,
        legacy_profile_rows,
        baseline_overall_status,
        tls_status,
        cipher_status,
        certificate_status,
    )
    legacy_unknown_reason, legacy_unknown_detail = create_legacy_unknown_evidence(
        summary_row, legacy_profile_rows, legacy_tls_status
    )
    hsts_unknown_reason, hsts_unknown_detail = create_web_unknown_evidence(
        summary_row, hsts_status, "hsts"
    )
    redirect_unknown_reason, redirect_unknown_detail = create_web_unknown_evidence(
        summary_row, redirect_status, "redirect"
    )

    classification_reason = create_classification_reason(
        baseline_connection_status,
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
        "baseline_unknown_reason": baseline_unknown_reason,
        "baseline_unknown_detail": baseline_unknown_detail,
        "legacy_tls_status": legacy_tls_status,
        "legacy_unknown_reason": legacy_unknown_reason,
        "legacy_unknown_detail": legacy_unknown_detail,
        "aes_gcm_offer_outcome": aes_gcm_offer_outcome,
        "chacha20_offer_outcome": chacha20_offer_outcome,
        "tls_version_status": tls_status,
        "cipher_status": cipher_status,
        "certificate_status": certificate_status,
        "certificate_finding": certificate_finding,
        "hsts_status": hsts_status,
        "hsts_finding": hsts_finding,
        "hsts_max_age_seconds": (
            hsts_max_age_seconds if hsts_max_age_seconds is not None else ""
        ),
        "hsts_unknown_reason": hsts_unknown_reason,
        "hsts_unknown_detail": hsts_unknown_detail,
        "redirect_status": redirect_status,
        "redirect_unknown_reason": redirect_unknown_reason,
        "redirect_unknown_detail": redirect_unknown_detail,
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


def group_profile_rows_by_domain(profile_summary_rows):
    rows_by_domain = {}

    for row in profile_summary_rows:
        domain = row.get("domain", "")
        if domain not in rows_by_domain:
            rows_by_domain[domain] = []

        rows_by_domain[domain].append(row)

    return rows_by_domain


def create_default_profiles_by_domain(profile_summary_rows):
    rows_by_domain = {}

    for row in profile_summary_rows:
        if row.get("profile_name", "") == "default_client":
            rows_by_domain[row.get("domain", "")] = row

    return rows_by_domain


# keep the modern version offer results available for the domain-level label
def create_modern_tls_offer_outcomes_by_domain(profile_summary_rows):
    outcomes_by_domain = {}

    for row in profile_summary_rows:
        profile_name = row.get("profile_name", "")
        if profile_name not in MODERN_TLS_PROFILE_NAMES:
            continue

        domain = row.get("domain", "")
        if domain not in outcomes_by_domain:
            outcomes_by_domain[domain] = {}

        outcomes_by_domain[domain][profile_name] = classify_offer_outcome(
            row.get("connection_status", ""), row.get("error_type", "")
        )

    return outcomes_by_domain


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

    if certificate_status == "not_aligned":
        return "not_aligned"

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

    if certificate_status == "not_aligned":
        return "Certificate validation failed, so the certificate result is not aligned."

    if connection_status != "success":
        if error_type:
            return "This profile did not complete ({}), so the result is unknown, not non-compliant.".format(error_type)

        return "This profile did not complete, so the result is unknown, not non-compliant."

    return "TLS version: {}. Cipher: {}. Certificate: {}.".format(tls_status, cipher_status, certificate_status)


def create_profile_unknown_evidence(
    profile_summary_row,
    overall_status,
    tls_status,
    cipher_status,
    certificate_status,
):
    if overall_status != "unknown":
        return "", ""

    if profile_summary_row.get("connection_status", "") != "success":
        return classify_unknown_evidence(
            profile_summary_row.get("error_type", ""),
            profile_summary_row.get("error_message", ""),
        )

    if tls_status == "unknown":
        negotiated_version = profile_summary_row.get("negotiated_tls_version", "")
        if negotiated_version:
            return "unclassified_tls_version", negotiated_version

        return "missing_evidence", "negotiated_tls_version_was_not_recorded"

    if cipher_status == "unknown":
        cipher_name = profile_summary_row.get("negotiated_cipher_name", "")
        if cipher_name:
            return "unclassified_cipher", cipher_name

        return "missing_evidence", "negotiated_cipher_was_not_recorded"

    if certificate_status == "unknown":
        return "missing_evidence", "certificate_validation_evidence_was_not_recorded"

    return "missing_evidence", "required_evidence_was_not_recorded"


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
    certificate_status = classify_certificate(
        certificate_validated,
        hostname_validated,
        error_type,
        profile_summary_row.get("error_message", ""),
    )
    overall_status = classify_profile_overall(
        profile_name, connection_status, error_type, tls_status, cipher_status, certificate_status
    )
    unknown_reason, unknown_detail = create_profile_unknown_evidence(
        profile_summary_row,
        overall_status,
        tls_status,
        cipher_status,
        certificate_status,
    )

    certificate_finding = classify_certificate_finding(
        certificate_validated,
        hostname_validated,
        error_type,
        profile_summary_row.get("error_message", ""),
    )
    classification_reason = create_profile_classification_reason(
        profile_name, connection_status, error_type, tls_status, cipher_status, certificate_status
    )

    row = {
        "domain": profile_summary_row.get("domain", ""),
        "profile_name": profile_name,
        "connection_status": connection_status,
        "offer_outcome": offer_outcome,
        "unknown_reason": unknown_reason,
        "unknown_detail": unknown_detail,
        "tls_version_status": tls_status,
        "cipher_status": cipher_status,
        "certificate_status": certificate_status,
        "certificate_finding": certificate_finding,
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


def count_unknown_reasons(rows, status_column, reason_column):
    counts = {}

    for row in rows:
        if row.get(status_column, "") != "unknown":
            continue

        reason = row.get(reason_column, "") or "missing_evidence"
        counts[reason] = counts.get(reason, 0) + 1

    return counts


def print_unknown_reason_counts(counts):
    for reason, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        print("{}: {}".format(reason, count))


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
    modern_tls_outcomes_by_domain = {}
    profile_rows_by_domain = {}
    default_profiles_by_domain = {}

    if os.path.isfile(profile_summary_file_path):
        profile_summary_rows = read_summary_rows(profile_summary_file_path)
        legacy_statuses_by_domain = create_legacy_statuses_by_domain(profile_summary_rows)
        cipher_outcomes_by_domain = create_cipher_offer_outcomes_by_domain(profile_summary_rows)
        modern_tls_outcomes_by_domain = create_modern_tls_offer_outcomes_by_domain(
            profile_summary_rows
        )
        profile_rows_by_domain = group_profile_rows_by_domain(profile_summary_rows)
        default_profiles_by_domain = create_default_profiles_by_domain(profile_summary_rows)

    # baseline, legacy, cipher, redirect and hsts stay separate
    summary_rows = read_summary_rows(summary_file_path)
    classified_rows = []

    for summary_row in summary_rows:
        domain = summary_row.get("domain", "")
        legacy_tls_status = legacy_statuses_by_domain.get(domain, "unknown")
        cipher_outcomes = cipher_outcomes_by_domain.get(domain, {})
        modern_tls_outcomes = modern_tls_outcomes_by_domain.get(domain, {})
        classified_row = create_classified_row(
            summary_row,
            legacy_tls_status=legacy_tls_status,
            aes_gcm_offer_outcome=cipher_outcomes.get(
                "aes_gcm_offer_outcome", "unknown"
            ),
            chacha20_offer_outcome=cipher_outcomes.get(
                "chacha20_offer_outcome", "unknown"
            ),
            default_profile_row=default_profiles_by_domain.get(domain, {}),
            legacy_profile_rows=profile_rows_by_domain.get(domain, []),
            tls_1_2_offer_outcome=modern_tls_outcomes.get(
                "tls_1_2_only", "unknown"
            ),
            tls_1_3_offer_outcome=modern_tls_outcomes.get(
                "tls_1_3_only", "unknown"
            ),
        )
        classified_rows.append(classified_row)

    classified_file_path = get_classified_file_path(run_id)
    write_classified_rows(classified_rows, classified_file_path, CLASSIFIED_COLUMNS)
    print("Created classified file: {}".format(classified_file_path))
    print("Baseline alignment counts:")
    print_status_counts(count_overall_statuses(classified_rows))
    print("Legacy TLS counts:")
    print_status_counts(count_overall_statuses(classified_rows, "legacy_tls_status"))
    print("Baseline unknown reasons:")
    print_unknown_reason_counts(
        count_unknown_reasons(
            classified_rows, "baseline_overall_status", "baseline_unknown_reason"
        )
    )
    print("Legacy TLS unknown reasons:")
    print_unknown_reason_counts(
        count_unknown_reasons(classified_rows, "legacy_tls_status", "legacy_unknown_reason")
    )

    # old runs may not have a profile summary
    if os.path.isfile(profile_summary_file_path):
        profile_classified_rows = []

        for profile_summary_row in profile_summary_rows:
            profile_classified_rows.append(create_profile_classified_row(profile_summary_row))

        profile_classified_file_path = get_profile_classified_file_path(run_id)
        write_classified_rows(profile_classified_rows, profile_classified_file_path, PROFILE_CLASSIFIED_COLUMNS)
        print("Created profile classified file: {}".format(profile_classified_file_path))
        print_status_counts(count_overall_statuses(profile_classified_rows, "profile_overall_status"))
        print("Profile unknown reasons:")
        print_unknown_reason_counts(
            count_unknown_reasons(
                profile_classified_rows, "profile_overall_status", "unknown_reason"
            )
        )
        print("AES-GCM offer outcomes:")
        print_offer_outcome_counts(count_offer_outcomes(profile_classified_rows, "tls_1_2_aes_gcm"))
        print("ChaCha20 offer outcomes:")
        print_offer_outcome_counts(count_offer_outcomes(profile_classified_rows, "tls_1_2_chacha20"))
    else:
        print("No profile summary file found, skipping profile classification.")


if __name__ == "__main__":
    main()
