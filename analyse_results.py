# step 2: flatten one run's raw json evidence into clean csv tables
# output is one row per domain and one row per domain/profile
# usage: python analyse_results.py pilot_run_001
import csv
import json
import os
import sys


RAW_RESULTS_FOLDER = "data/raw_results"  # where the pilot_run folders with the json files are
PROCESSED_RESULTS_FOLDER = "data/processed_results"  # where my csv tables get written

# one row per domain
SUMMARY_COLUMNS = [
    "domain",
    "result_schema_version",
    "status",
    "ip_address",
    "tls_1_2_supported",
    "tls_1_3_supported",
    "negotiated_tls_version",
    "negotiated_cipher_name",
    "negotiated_cipher_bits",
    "certificate_validated_by_default_context",
    "hostname_validated",
    "initial_https_status_code",
    "initial_https_hsts_present",
    "initial_https_hsts_header",
    "initial_https_redirect_observed",
    "initial_https_redirect_location",
    "http_status_code",
    "http_redirect_observed",
    "http_redirect_location",
    "http_redirects_to_https",
    "redirect_hop_count",
    "final_url",
    "final_status_code",
    "final_https_hsts_present",
    "final_https_hsts_header",
    "http_observation_error_type",
    "http_observation_error_message",
    "error_type",
    "error_message",
]

# one row per domain/profile, with offered and negotiated values side by side
PROFILE_SUMMARY_COLUMNS = [
    "domain",
    "profile_name",
    "offered_tls_minimum",
    "offered_tls_maximum",
    "offered_cipher_group",
    "connection_status",
    "negotiated_tls_version",
    "negotiated_cipher_name",
    "negotiated_cipher_bits",
    "certificate_available",
    "certificate_validated_by_default_context",
    "hostname_validated",
    "selected_ip_address",
    "error_type",
    "error_message",
]


# sort the evidence files so repeated analysis keeps the same row order
def get_json_file_names(folder_name):
    json_file_names = []

    for file_name in os.listdir(folder_name):
        if file_name.endswith(".json"):  # only the evidence files, ignore anything else
            json_file_names.append(file_name)

    json_file_names.sort()
    return json_file_names


# read a run id such as pilot_run_001
def get_run_id():
    if len(sys.argv) != 2:
        print("Use: python analyse_results.py pilot_run_001")
        return ""

    run_id = sys.argv[1]
    run_number_text = run_id.replace("pilot_run_", "")

    if not run_id.startswith("pilot_run_") or not run_number_text.isdigit():
        print("Run ID must look like pilot_run_001.")
        return ""

    return run_id


def get_run_folder(run_id):
    return os.path.join(RAW_RESULTS_FOLDER, run_id)


def get_summary_file_path(run_id):
    file_name = "{}_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


def get_profile_summary_file_path(run_id):
    file_name = "{}_profile_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


def read_raw_result(file_path):
    with open(file_path, "r", encoding="utf-8") as json_file:
        result = json.load(json_file)

    return result


# null means "could not confirm", not false
def make_csv_value(value):
    if value is True:
        return "true"

    if value is False:
        return "false"

    if value is None:
        return "null"

    return value


# binary responses can put control characters in an error message
def make_csv_safe(value):
    if not isinstance(value, str):
        return value

    safe_characters = []

    for character in value:
        character_number = ord(character)

        if character_number < 32 or 127 <= character_number <= 159:
            safe_characters.append("\\x{:02x}".format(character_number))
        else:
            safe_characters.append(character)

    return "".join(safe_characters)


# flatten the nested error list into two csv columns
def combine_errors(errors):
    error_types = []
    error_messages = []

    for error in errors:
        error_types.append(error.get("error_type", ""))
        error_messages.append(error.get("error_message", ""))

    return " | ".join(error_types), " | ".join(error_messages)


# build one domain-level summary row
def create_summary_row(result):
    # .get defaults keep older result schemas readable
    connection = result.get("connection_observation", {})
    tls = result.get("tls_observation", {})
    certificate = result.get("certificate_observation", {})
    https = result.get("https_observation", {})
    http = result.get("http_observation", {})
    run_information = result.get("run_information", {})
    error_type, error_message = combine_errors(result.get("errors", []))

    row = {
        "domain": result.get("domain", ""),
        "result_schema_version": result.get(
            "result_schema_version", run_information.get("result_schema_version", 1)
        ),
        "status": connection.get("status", ""),
        "ip_address": connection.get("ip_address", ""),
        "tls_1_2_supported": make_csv_value(tls.get("tls_1_2_supported")),
        "tls_1_3_supported": make_csv_value(tls.get("tls_1_3_supported")),
        "negotiated_tls_version": tls.get("negotiated_tls_version", ""),
        "negotiated_cipher_name": tls.get("negotiated_cipher_name", ""),
        "negotiated_cipher_bits": tls.get("negotiated_cipher_bits", ""),
        "certificate_validated_by_default_context": make_csv_value(
            certificate.get("certificate_validated_by_default_context")
        ),
        "hostname_validated": make_csv_value(certificate.get("hostname_validated")),
        "initial_https_status_code": make_csv_value(https.get("status_code")),
        "initial_https_hsts_present": make_csv_value(https.get("hsts_present")),
        "initial_https_hsts_header": https.get("hsts_header", ""),
        "initial_https_redirect_observed": make_csv_value(https.get("redirect_observed")),
        "initial_https_redirect_location": https.get("redirect_location", ""),
        "http_status_code": make_csv_value(http.get("http_status_code")),
        "http_redirect_observed": make_csv_value(http.get("http_redirect_observed")),
        "http_redirect_location": http.get("http_redirect_location", ""),
        "http_redirects_to_https": make_csv_value(http.get("http_redirects_to_https")),
        "redirect_hop_count": make_csv_value(http.get("redirect_hop_count")),
        "final_url": http.get("final_url", ""),
        "final_status_code": make_csv_value(http.get("final_status_code")),
        "final_https_hsts_present": make_csv_value(http.get("final_https_hsts_present")),
        "final_https_hsts_header": http.get("final_https_hsts_header", ""),
        "http_observation_error_type": http.get("error_type", ""),
        "http_observation_error_message": http.get("error_message", ""),
        "error_type": error_type,
        "error_message": error_message,
    }

    return row


# turn one domain's profile observations into one row per profile
def create_profile_rows(result):
    domain = result.get("domain", "")
    profile_observations = result.get("client_profile_observations", [])
    rows = []

    for profile_observation in profile_observations:
        row = {
            "domain": domain,
            "profile_name": profile_observation.get("profile_name", ""),
            "offered_tls_minimum": profile_observation.get("offered_tls_minimum", ""),
            "offered_tls_maximum": profile_observation.get("offered_tls_maximum", ""),
            "offered_cipher_group": profile_observation.get("offered_cipher_group", ""),
            "connection_status": profile_observation.get("connection_status", ""),
            "negotiated_tls_version": profile_observation.get("negotiated_tls_version", ""),
            "negotiated_cipher_name": profile_observation.get("negotiated_cipher_name", ""),
            "negotiated_cipher_bits": profile_observation.get("negotiated_cipher_bits", ""),
            "certificate_available": make_csv_value(profile_observation.get("certificate_available")),
            "certificate_validated_by_default_context": make_csv_value(
                profile_observation.get("certificate_validated_by_default_context")
            ),
            "hostname_validated": make_csv_value(profile_observation.get("hostname_validated")),
            "selected_ip_address": profile_observation.get("selected_ip_address", ""),
            "error_type": profile_observation.get("error_type", ""),
            "error_message": profile_observation.get("error_message", ""),
        }
        rows.append(row)

    return rows


# write rows using a fixed column order
def write_summary(rows, file_path, columns):
    folder_name = os.path.dirname(file_path)
    os.makedirs(folder_name, exist_ok=True)

    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            safe_row = {}

            for column_name, value in row.items():
                safe_row[column_name] = make_csv_safe(value)

            writer.writerow(safe_row)


def main():
    run_id = get_run_id()

    if not run_id:
        return

    run_folder = get_run_folder(run_id)

    if not os.path.isdir(run_folder):
        print("Run folder was not found: {}".format(run_folder))
        return

    json_file_names = get_json_file_names(run_folder)
    summary_rows = []
    profile_rows = []

    # build both tables from the same raw evidence
    for file_name in json_file_names:
        file_path = os.path.join(run_folder, file_name)
        result = read_raw_result(file_path)
        summary_row = create_summary_row(result)
        summary_rows.append(summary_row)
        profile_rows.extend(create_profile_rows(result))

    # domain table
    summary_file_path = get_summary_file_path(run_id)
    write_summary(summary_rows, summary_file_path, SUMMARY_COLUMNS)
    print("Created summary for {} raw result files.".format(len(summary_rows)))
    print("Summary file: {}".format(summary_file_path))

    # profile table
    profile_summary_file_path = get_profile_summary_file_path(run_id)
    write_summary(profile_rows, profile_summary_file_path, PROFILE_SUMMARY_COLUMNS)
    print("Created profile summary for {} domain/profile rows.".format(len(profile_rows)))
    print("Profile summary file: {}".format(profile_summary_file_path))


if __name__ == "__main__":
    main()
