# build a reproducible study sample from a downloaded tranco list
# the fixed seed gives the same domains when the input list and settings match
# usage: python tranco_sample.py or python tranco_sample.py --study-10000
import csv
import os
import random
import sys


# downloaded tranco list: rank,domain with no header
TRANCO_FULL_LIST_FILE = "data/tranco/tranco_full.csv"

TRANCO_LIST_ID = "5JZVN"  # the id of the tranco list version i downloaded, change if i redownload
SELECTION_SEED = 20260620  # fixed seed, keep the same number to always get the same sample

PILOT_SAMPLE_SETTINGS = {
    "output_file": "data/samples/tranco-sample-200.csv",
    "start_rank": 1001,
    "end_rank": 10000,
    "sample_size": 200,
}

STUDY_SAMPLE_SETTINGS = {
    "output_file": "data/samples/tranco-sample-10000.csv",
    "start_rank": 1,
    "end_rank": 10000,
    "sample_size": 10000,
}

SAMPLE_COLUMNS = [
    "rank",
    "domain",
    "tranco_list_id",
    "selection_start_rank",
    "selection_end_rank",
    "selection_seed",
]


# keep valid rows inside the configured rank band
def read_tranco_rows_in_band(file_name, start_rank, end_rank):
    rows_in_band = []

    with open(file_name, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.reader(csv_file)

        for row in reader:
            if len(row) < 2:
                continue

            rank_text = row[0].strip()
            domain = row[1].strip()

            if not rank_text.isdigit():
                continue

            rank = int(rank_text)

            if start_rank <= rank <= end_rank:
                rows_in_band.append((rank, domain))

    return rows_in_band


# use a dedicated seeded generator for reproducibility
def select_sample_rows(rows_in_band, seed, sample_size):
    if len(rows_in_band) < sample_size:
        print("Warning: only {} rows in band, wanted {}.".format(len(rows_in_band), sample_size))
        sample_size = len(rows_in_band)

    picker = random.Random(seed)
    chosen = picker.sample(rows_in_band, sample_size)
    chosen.sort()

    return chosen


# write the selected domains and sampling metadata
def write_sample(chosen_rows, sample_settings):
    output_file = sample_settings["output_file"]
    folder_name = os.path.dirname(output_file)
    os.makedirs(folder_name, exist_ok=True)

    with open(output_file, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=SAMPLE_COLUMNS)
        writer.writeheader()

        for rank, domain in chosen_rows:
            row = {
                "rank": rank,
                "domain": domain,
                "tranco_list_id": TRANCO_LIST_ID,
                "selection_start_rank": sample_settings["start_rank"],
                "selection_end_rank": sample_settings["end_rank"],
                "selection_seed": SELECTION_SEED,
            }
            writer.writerow(row)


def get_sample_settings():
    if "--study-10000" in sys.argv:
        return STUDY_SAMPLE_SETTINGS

    return PILOT_SAMPLE_SETTINGS


def main():
    sample_settings = get_sample_settings()

    if not os.path.isfile(TRANCO_FULL_LIST_FILE):
        print("Full tranco list not found: {}".format(TRANCO_FULL_LIST_FILE))
        print("Download it from tranco-list.eu and save it there (format: rank,domain).")
        return

    rows_in_band = read_tranco_rows_in_band(
        TRANCO_FULL_LIST_FILE, sample_settings["start_rank"], sample_settings["end_rank"]
    )
    chosen_rows = select_sample_rows(rows_in_band, SELECTION_SEED, sample_settings["sample_size"])
    write_sample(chosen_rows, sample_settings)

    print("Picked {} domains from ranks {} to {}.".format(
        len(chosen_rows), sample_settings["start_rank"], sample_settings["end_rank"]
    ))
    print("Sample file: {}".format(sample_settings["output_file"]))


if __name__ == "__main__":
    main()
