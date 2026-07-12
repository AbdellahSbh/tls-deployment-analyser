# build a reproducible study sample from a downloaded tranco list
# the fixed seed gives the same domains when the input list and settings match
# usage: python tranco_sample.py
import csv
import os
import random


# downloaded tranco list: rank,domain with no header
TRANCO_FULL_LIST_FILE = "data/tranco/tranco_full.csv"

OUTPUT_SAMPLE_FILE = "data/samples/tranco-sample-200.csv"

# selection settings are written into every output row
TRANCO_LIST_ID = "5JZVN"  # the id of the tranco list version i downloaded, change if i redownload
SELECTION_START_RANK = 1001  # dont use the very top sites, they are all google/facebook etc
SELECTION_END_RANK = 10000  # pick from this rank band
SELECTION_SEED = 20260620  # fixed seed, keep the same number to always get the same sample
SAMPLE_SIZE = 200  # how many domains to pick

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
def write_sample(chosen_rows, output_file):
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
                "selection_start_rank": SELECTION_START_RANK,
                "selection_end_rank": SELECTION_END_RANK,
                "selection_seed": SELECTION_SEED,
            }
            writer.writerow(row)


def main():
    if not os.path.isfile(TRANCO_FULL_LIST_FILE):
        print("Full tranco list not found: {}".format(TRANCO_FULL_LIST_FILE))
        print("Download it from tranco-list.eu and save it there (format: rank,domain).")
        return

    rows_in_band = read_tranco_rows_in_band(
        TRANCO_FULL_LIST_FILE, SELECTION_START_RANK, SELECTION_END_RANK
    )
    chosen_rows = select_sample_rows(rows_in_band, SELECTION_SEED, SAMPLE_SIZE)
    write_sample(chosen_rows, OUTPUT_SAMPLE_FILE)

    print("Picked {} domains from ranks {} to {}.".format(
        len(chosen_rows), SELECTION_START_RANK, SELECTION_END_RANK
    ))
    print("Sample file: {}".format(OUTPUT_SAMPLE_FILE))


if __name__ == "__main__":
    main()
