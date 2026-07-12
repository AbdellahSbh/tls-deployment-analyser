# tests for the sample generator, no network and no real tranco file needed
# i build a small fake list on disk and check the selection logic
# run with: python -m pytest tests/  (from the project root)
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tranco_sample


# helper to write a fake tranco list (rank,domain, no header) into a temp file
def make_fake_list(folder, count):
    path = os.path.join(str(folder), "fake_tranco.csv")
    with open(path, "w", encoding="utf-8", newline="") as f:
        for i in range(1, count + 1):
            f.write("{},site{}.com\n".format(i, i))
    return path


# the band filter should only keep rows inside the rank range
def test_read_rows_in_band(tmp_path):
    path = make_fake_list(tmp_path, 12000)
    rows = tranco_sample.read_tranco_rows_in_band(path, 1001, 10000)
    assert len(rows) == 9000  # ranks 1001 to 10000 inclusive
    # every row must actually be inside the band
    for rank, domain in rows:
        assert 1001 <= rank <= 10000


# broken lines (empty, non number rank) should be skipped, not crash
def test_read_rows_skips_bad_lines(tmp_path):
    path = os.path.join(str(tmp_path), "messy.csv")
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("1,good.com\n")
        f.write("\n")  # empty line
        f.write("notanumber,weird.com\n")  # bad rank
        f.write("2,alsogood.com\n")
    rows = tranco_sample.read_tranco_rows_in_band(path, 1, 100)
    assert len(rows) == 2  # only the two valid rows


# same seed must always give the exact same sample (reproducibility)
def test_selection_is_reproducible(tmp_path):
    path = make_fake_list(tmp_path, 12000)
    rows = tranco_sample.read_tranco_rows_in_band(path, 1001, 10000)
    sample_a = tranco_sample.select_sample_rows(rows, 20260620, 200)
    sample_b = tranco_sample.select_sample_rows(rows, 20260620, 200)
    assert sample_a == sample_b


# a different seed should give a different sample
def test_different_seed_different_sample(tmp_path):
    path = make_fake_list(tmp_path, 12000)
    rows = tranco_sample.read_tranco_rows_in_band(path, 1001, 10000)
    sample_a = tranco_sample.select_sample_rows(rows, 20260620, 200)
    sample_c = tranco_sample.select_sample_rows(rows, 11111111, 200)
    assert sample_a != sample_c


# the sample should come out sorted by rank
def test_sample_is_sorted(tmp_path):
    path = make_fake_list(tmp_path, 12000)
    rows = tranco_sample.read_tranco_rows_in_band(path, 1001, 10000)
    sample = tranco_sample.select_sample_rows(rows, 20260620, 200)
    assert sample == sorted(sample)


# asking for more than exists should just return everything, not crash
def test_sample_bigger_than_band(tmp_path):
    path = make_fake_list(tmp_path, 50)  # only 50 rows total
    rows = tranco_sample.read_tranco_rows_in_band(path, 1, 50)
    sample = tranco_sample.select_sample_rows(rows, 20260620, 200)
    assert len(sample) == 50
