# this file checks if the scanner gives the same results when the same scan is repeated
# it compares the profile summary csv of two runs, row by row (same domain + same profile)
# if the results match across runs on different days the method is stable and expanding
# to the bigger sample can be justified, if they don't match i need to know why
# usage: python compare_runs.py pilot_run_009 pilot_run_011
import csv
import os
import sys


PROCESSED_RESULTS_FOLDER = "data/processed_results"

# the fields that describe the negotiation outcome, these are the ones that should
# stay the same between runs if the website and the local setup didn't change
FIELDS_TO_COMPARE = [
    "connection_status",
    "negotiated_tls_version",
    "negotiated_cipher_name",
    "certificate_validated_by_default_context",
    "hostname_validated",
    "error_type",  # the failure REASON matters too, e.g. avast failing as network_error vs a real server refusing as tls_error
]

# columns for the comparison csv, this file is what i open in excel / power bi later
COMPARISON_COLUMNS = [
    "domain",
    "profile_name",
    "present_in",
    "results_match",
    "connection_status_a",
    "connection_status_b",
    "negotiated_tls_version_a",
    "negotiated_tls_version_b",
    "negotiated_cipher_name_a",
    "negotiated_cipher_name_b",
    "certificate_valid_a",
    "certificate_valid_b",
    "fields_that_changed",
]


# read the two run ids from the command line, e.g. "python compare_runs.py pilot_run_009 pilot_run_011"
def get_run_ids():
    if len(sys.argv) != 3:
        print("Use: python compare_runs.py pilot_run_001 pilot_run_002")
        return "", ""

    run_id_a = sys.argv[1]
    run_id_b = sys.argv[2]

    for run_id in (run_id_a, run_id_b):
        run_number_text = run_id.replace("pilot_run_", "")

        if not run_id.startswith("pilot_run_") or not run_number_text.isdigit():
            print("Run IDs must look like pilot_run_001.")
            return "", ""

    return run_id_a, run_id_b


# where a run's profile summary csv should already exist (analyse_results.py creates it)
def get_profile_summary_file_path(run_id):
    file_name = "{}_profile_summary.csv".format(run_id)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# where the comparison csv gets written
def get_comparison_file_path(run_id_a, run_id_b):
    file_name = "compare_{}_vs_{}.csv".format(run_id_a, run_id_b)
    return os.path.join(PROCESSED_RESULTS_FOLDER, file_name)


# read a profile summary csv into a dictionary so i can look up a row by domain + profile
# the key is a tuple like ("avg.com", "tls_1_2_only"), the value is the whole row
def read_profile_rows_by_key(file_path):
    rows_by_key = {}

    with open(file_path, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            key = (row["domain"], row["profile_name"])
            rows_by_key[key] = row

    return rows_by_key


# compare one domain+profile pair between the two runs and build one comparison row
def create_comparison_row(key, row_a, row_b):
    domain, profile_name = key

    comparison_row = {
        "domain": domain,
        "profile_name": profile_name,
        "present_in": "both",
        "results_match": "",
        "connection_status_a": "",
        "connection_status_b": "",
        "negotiated_tls_version_a": "",
        "negotiated_tls_version_b": "",
        "negotiated_cipher_name_a": "",
        "negotiated_cipher_name_b": "",
        "certificate_valid_a": "",
        "certificate_valid_b": "",
        "fields_that_changed": "",
    }

    # a row can be missing from one run, e.g. a domain that failed dns gets no profile rows at all
    if row_a is None:
        comparison_row["present_in"] = "only_run_b"
        comparison_row["results_match"] = "cannot_compare"
        return comparison_row

    if row_b is None:
        comparison_row["present_in"] = "only_run_a"
        comparison_row["results_match"] = "cannot_compare"
        return comparison_row

    # both runs have this pair, fill in the side by side values
    comparison_row["connection_status_a"] = row_a["connection_status"]
    comparison_row["connection_status_b"] = row_b["connection_status"]
    comparison_row["negotiated_tls_version_a"] = row_a["negotiated_tls_version"]
    comparison_row["negotiated_tls_version_b"] = row_b["negotiated_tls_version"]
    comparison_row["negotiated_cipher_name_a"] = row_a["negotiated_cipher_name"]
    comparison_row["negotiated_cipher_name_b"] = row_b["negotiated_cipher_name"]
    comparison_row["certificate_valid_a"] = row_a["certificate_validated_by_default_context"]
    comparison_row["certificate_valid_b"] = row_b["certificate_validated_by_default_context"]

    # check field by field and remember which ones changed
    changed_fields = []

    for field in FIELDS_TO_COMPARE:
        if row_a.get(field, "") != row_b.get(field, ""):
            changed_fields.append(field)

    if changed_fields:
        comparison_row["results_match"] = "false"
        comparison_row["fields_that_changed"] = " | ".join(changed_fields)
    else:
        comparison_row["results_match"] = "true"

    return comparison_row


# write the comparison rows to a csv, this is the file for excel / power bi
def write_comparison_rows(rows, file_path):
    with open(file_path, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=COMPARISON_COLUMNS)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


# print a small summary so i can see the stability result without opening the csv
def print_comparison_summary(rows, run_id_a, run_id_b):
    total = len(rows)
    matched = 0
    changed = 0
    not_comparable = 0

    for row in rows:
        if row["results_match"] == "true":
            matched = matched + 1
        elif row["results_match"] == "false":
            changed = changed + 1
        else:
            not_comparable = not_comparable + 1

    print("Compared {} vs {}".format(run_id_a, run_id_b))
    print("domain/profile pairs: {}".format(total))
    print("same result in both runs: {}".format(matched))
    print("different result: {}".format(changed))
    print("could not compare (missing in one run): {}".format(not_comparable))

    # list the changed pairs so i can go look at them in the raw evidence
    for row in rows:
        if row["results_match"] == "false":
            print("changed: {} {} -> {}".format(row["domain"], row["profile_name"], row["fields_that_changed"]))


def main():
    run_id_a, run_id_b = get_run_ids()

    if not run_id_a or not run_id_b:
        return

    file_path_a = get_profile_summary_file_path(run_id_a)
    file_path_b = get_profile_summary_file_path(run_id_b)

    for file_path in (file_path_a, file_path_b):
        if not os.path.isfile(file_path):
            print("Profile summary not found: {}".format(file_path))
            print("Run analyse_results.py for that run first.")
            return

    rows_a = read_profile_rows_by_key(file_path_a)
    rows_b = read_profile_rows_by_key(file_path_b)

    # collect every domain+profile pair that appears in either run, sorted so the csv is tidy
    all_keys = sorted(set(list(rows_a.keys()) + list(rows_b.keys())))

    comparison_rows = []

    for key in all_keys:
        row_a = rows_a.get(key)  # None if this pair is missing in run a
        row_b = rows_b.get(key)
        comparison_rows.append(create_comparison_row(key, row_a, row_b))

    comparison_file_path = get_comparison_file_path(run_id_a, run_id_b)
    write_comparison_rows(comparison_rows, comparison_file_path)
    print("Comparison file: {}".format(comparison_file_path))
    print()
    print_comparison_summary(comparison_rows, run_id_a, run_id_b)


if __name__ == "__main__":
    main()
