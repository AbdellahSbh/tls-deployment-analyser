import csv
import json
import os
import sys


RAW_RESULTS_FOLDER = "data/raw_results"
PROCESSED_RESULTS_FOLDER = "data/processed_results"
SUMMARY_COLUMNS = [
    "domain",
    "status",
    "ip_address",
    "tls_1_2_supported",
    "tls_1_3_supported",
    "negotiated_tls_version",
    "negotiated_cipher_name",
    "negotiated_cipher_bits",
    "certificate_validated_by_default_context",
    "hostname_validated",
    "hsts_present",
    "redirect_observed",
    "redirect_location",
    "error_type",
    "error_message",
]


def get_json_file_names(folder_name):
    json_file_names = []

    for file_name in os.listdir(folder_name):
        if file_name.endswith(".json"):
            json_file_names.append(file_name)

    json_file_names.sort()
    return json_file_names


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


def read_raw_result(file_path):
    with open(file_path, "r", encoding="utf-8") as json_file:
        result = json.load(json_file)

    return result


def make_csv_value(value):
    if value is True:
        return "true"

    if value is False:
        return "false"

    if value is None:
        return "null"

    return value


def combine_errors(errors):
    error_types = []
    error_messages = []

    for error in errors:
        error_types.append(error.get("error_type", ""))
        error_messages.append(error.get("error_message", ""))

    return " | ".join(error_types), " | ".join(error_messages)


def create_summary_row(result):
    connection = result.get("connection_observation", {})
    tls = result.get("tls_observation", {})
    certificate = result.get("certificate_observation", {})
    https = result.get("https_observation", {})
    error_type, error_message = combine_errors(result.get("errors", []))

    row = {
        "domain": result.get("domain", ""),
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
        "hsts_present": make_csv_value(https.get("hsts_present")),
        "redirect_observed": make_csv_value(https.get("redirect_observed")),
        "redirect_location": https.get("redirect_location", ""),
        "error_type": error_type,
        "error_message": error_message,
    }

    return row


def write_summary(rows, file_path):
    folder_name = os.path.dirname(file_path)
    os.makedirs(folder_name, exist_ok=True)

    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=SUMMARY_COLUMNS)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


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

    for file_name in json_file_names:
        file_path = os.path.join(run_folder, file_name)
        result = read_raw_result(file_path)
        summary_row = create_summary_row(result)
        summary_rows.append(summary_row)

    summary_file_path = get_summary_file_path(run_id)
    write_summary(summary_rows, summary_file_path)
    print("Created summary for {} raw result files.".format(len(summary_rows)))
    print("Summary file: {}".format(summary_file_path))


if __name__ == "__main__":
    main()
