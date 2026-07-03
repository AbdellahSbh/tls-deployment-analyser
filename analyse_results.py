# this file is step 2 of my pipeline, it reads the raw json evidence of one run
# and flattens it into csv tables i can open in excel / power bi
# it makes two csvs: one row per domain (the baseline) and one row per domain+profile
# usage: python analyse_results.py pilot_run_001
import csv
import json
import os
import sys


RAW_RESULTS_FOLDER = "data/raw_results"  # where the pilot_run folders with the json files are
PROCESSED_RESULTS_FOLDER = "data/processed_results"  # where my csv tables get written

# columns for the old one-row-per-domain summary (the normal baseline connection)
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

# columns for the new one-row-per-domain-per-profile summary
# this is the main table for the negotiation analysis, offered vs negotiated side by side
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


# list every raw json file inside one run's folder, sorted so the order is always the same
def get_json_file_names(folder_name):
    json_file_names = []

    for file_name in os.listdir(folder_name):
        if file_name.endswith(".json"):  # only the evidence files, ignore anything else
            json_file_names.append(file_name)

    json_file_names.sort()  # sorted so the csv rows come out in the same order every time
    return json_file_names


# read the run id from the command line, like "python analyse_results.py pilot_run_001"
def get_run_id():
    if len(sys.argv) != 2:  # user forgot the run id or typed too much
        print("Use: python analyse_results.py pilot_run_001")
        return ""

    run_id = sys.argv[1]
    run_number_text = run_id.replace("pilot_run_", "")  # keep just the number part to check it

    if not run_id.startswith("pilot_run_") or not run_number_text.isdigit():
        print("Run ID must look like pilot_run_001.")
        return ""

    return run_id


# where the raw json files for this run live
def get_run_folder(run_id):
    return os.path.join(RAW_RESULTS_FOLDER, run_id)


# where the domain-level summary csv should be written
def get_summary_file_path(run_id):
    file_name = "{}_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# where the domain/profile summary csv should be written
def get_profile_summary_file_path(run_id):
    file_name = "{}_profile_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# load one raw json evidence file back into a python dictionary
def read_raw_result(file_path):
    with open(file_path, "r", encoding="utf-8") as json_file:
        result = json.load(json_file)

    return result


# turn python's True/False/None into text so the csv is readable
# null in the csv means "could not confirm", important that it doesnt look like false
def make_csv_value(value):
    if value is True:
        return "true"

    if value is False:
        return "false"

    if value is None:
        return "null"

    return value  # anything else (text, numbers) passes through untouched


# squash the errors list into two simple text columns instead of a nested list
# csv cells cant hold lists, so i join everything with a | separator
def combine_errors(errors):
    error_types = []
    error_messages = []

    for error in errors:
        error_types.append(error.get("error_type", ""))
        error_messages.append(error.get("error_message", ""))

    return " | ".join(error_types), " | ".join(error_messages)


# build one summary row for the domain's normal baseline connection
# this row goes into the {run_id}_summary.csv file, one row per domain
def create_summary_row(result):
    # pull out each section of the evidence bag, .get with default so a missing section doesnt crash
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


# turn one domain's client_profile_observations list into several csv rows, one per profile
# these rows go into the {run_id}_profile_summary.csv file, one row per domain+profile combo
def create_profile_rows(result):
    domain = result.get("domain", "")
    profile_observations = result.get("client_profile_observations", [])  # empty list for old runs or failed domains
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
        rows.append(row)  # one website can add several rows here, one per profile

    return rows


# write any list of row dictionaries out to a csv file, columns decide the column order
def write_summary(rows, file_path, columns):
    folder_name = os.path.dirname(file_path)
    os.makedirs(folder_name, exist_ok=True)  # create processed_results folder on first ever run

    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=columns)
        writer.writeheader()  # first line = column names

        for row in rows:
            writer.writerow(row)


def main():
    run_id = get_run_id()

    if not run_id:  # bad or missing run id, message was already printed
        return

    run_folder = get_run_folder(run_id)

    if not os.path.isdir(run_folder):  # maybe a typo or the scan was never run
        print("Run folder was not found: {}".format(run_folder))
        return

    json_file_names = get_json_file_names(run_folder)
    summary_rows = []
    profile_rows = []

    # go through every evidence bag and build both kinds of rows in one pass
    for file_name in json_file_names:
        file_path = os.path.join(run_folder, file_name)
        result = read_raw_result(file_path)
        summary_row = create_summary_row(result)
        summary_rows.append(summary_row)
        profile_rows.extend(create_profile_rows(result))  # add this domain's profile rows to the big list

    # write the old domain-level summary, same as before
    summary_file_path = get_summary_file_path(run_id)
    write_summary(summary_rows, summary_file_path, SUMMARY_COLUMNS)
    print("Created summary for {} raw result files.".format(len(summary_rows)))
    print("Summary file: {}".format(summary_file_path))

    # write the new domain/profile summary, one row per website+profile combo
    profile_summary_file_path = get_profile_summary_file_path(run_id)
    write_summary(profile_rows, profile_summary_file_path, PROFILE_SUMMARY_COLUMNS)
    print("Created profile summary for {} domain/profile rows.".format(len(profile_rows)))
    print("Profile summary file: {}".format(profile_summary_file_path))


if __name__ == "__main__":
    main()
