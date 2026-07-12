# validate the real scanner against servers with known tls and web settings
# disable avast https scanning before running or the evidence is invalid
# usage: python validate_scanner.py
import csv
import http.client
import os
import socket
import ssl

from scan_settings import CLIENT_PROFILES, configure_assessment
from observation_helpers import get_http_redirect_observation, request_web_headers
from profile_checks import run_client_profile_check


PROCESSED_RESULTS_FOLDER = "data/processed_results"
VALIDATION_OUTPUT_FILE = "data/processed_results/validation_results.csv"
WEB_VALIDATION_OUTPUT_FILE = "data/processed_results/web_validation_results.csv"
TIMEOUT_SECONDS = 10

# badssl endpoints provide known tls-version and certificate cases
VALIDATION_CASES = [
    # known tls 1.0 server
    {"host": "tls-v1-0.badssl.com", "port": 1010, "profile_name": "tls_1_0_only", "expect_status": "success", "expect_version": "TLSv1"},
    {"host": "tls-v1-0.badssl.com", "port": 1010, "profile_name": "tls_1_2_only", "expect_status": "failed", "expect_error_type": "tls_1_2_only_tls_error"},
    # known tls 1.1 server
    {"host": "tls-v1-1.badssl.com", "port": 1011, "profile_name": "tls_1_1_only", "expect_status": "success", "expect_version": "TLSv1.1"},
    {"host": "tls-v1-1.badssl.com", "port": 1011, "profile_name": "tls_1_2_only", "expect_status": "failed", "expect_error_type": "tls_1_2_only_tls_error"},
    # known tls 1.2 server
    {"host": "tls-v1-2.badssl.com", "port": 1012, "profile_name": "tls_1_2_only", "expect_status": "success", "expect_version": "TLSv1.2"},
    # this setup reports remote resets for these two legacy offers, not tls alerts
    {"host": "tls-v1-2.badssl.com", "port": 1012, "profile_name": "tls_1_0_only", "expect_status": "failed", "expect_error_type": "tls_1_0_only_network_error"},
    {"host": "tls-v1-2.badssl.com", "port": 1012, "profile_name": "tls_1_1_only", "expect_status": "failed", "expect_error_type": "tls_1_1_only_network_error"},
    {"host": "badssl.com", "port": 443, "profile_name": "default_client", "expect_status": "success"},
    # the main badssl site currently accepts a tls 1.0-only offer
    {"host": "badssl.com", "port": 443, "profile_name": "tls_1_0_only", "expect_status": "success", "expect_version": "TLSv1"},
    # known certificate failures
    {"host": "expired.badssl.com", "port": 443, "profile_name": "default_client", "expect_status": "failed", "expect_error_type": "default_client_certificate_error", "expect_cert_valid": False},
    {"host": "wrong.host.badssl.com", "port": 443, "profile_name": "default_client", "expect_status": "failed", "expect_error_type": "default_client_certificate_error", "expect_cert_valid": False},
]

VALIDATION_COLUMNS = [
    "host",
    "port",
    "profile_name",
    "expected_status",
    "expected_error_type",
    "actual_status",
    "actual_error_type",
    "negotiated_tls_version",
    "certificate_issuer",
    "result",
    "run_validity",
    "detail",
]

# web cases stay separate because they prove redirect and hsts behaviour, not tls negotiation
WEB_VALIDATION_CASES = [
    {
        "case_name": "github_http_upgrade_and_hsts",
        "case_type": "redirect_chain",
        "target": "github.com",
        "expect_redirects_to_https": True,
        "expect_final_hsts": True,
    },
    {
        "case_name": "badssl_http_upgrade_no_hsts",
        "case_type": "redirect_chain",
        "target": "badssl.com",
        "expect_redirects_to_https": True,
        "expect_final_hsts": False,
    },
    {
        "case_name": "hsts_badssl_header_present",
        "case_type": "direct_https",
        "target": "https://hsts.badssl.com/",
        "expect_final_hsts": True,
    },
    {
        "case_name": "badssl_header_absent",
        "case_type": "direct_https",
        "target": "https://badssl.com/",
        "expect_final_hsts": False,
    },
]

WEB_VALIDATION_COLUMNS = [
    "case_name",
    "case_type",
    "target",
    "expected_redirects_to_https",
    "actual_redirects_to_https",
    "expected_final_hsts",
    "actual_final_hsts",
    "http_status_code",
    "redirect_hop_count",
    "final_url",
    "final_status_code",
    "error_type",
    "result",
    "run_validity",
    "detail",
]


def find_profile(profile_name):
    for profile in CLIENT_PROFILES:
        if profile["profile_name"] == profile_name:
            return profile

    return None


def resolve_host(host, port):
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return records[0][4][0]
    except OSError:
        return None


def build_result_row(case, observation, result, detail):
    row = {
        "host": case["host"],
        "port": case["port"],
        "profile_name": case["profile_name"],
        "expected_status": case["expect_status"],
        "expected_error_type": case.get("expect_error_type", ""),
        "actual_status": observation.get("connection_status", "") if observation else "",
        "actual_error_type": observation.get("error_type", "") if observation else "",
        "negotiated_tls_version": observation.get("negotiated_tls_version", "") if observation else "",
        "certificate_issuer": observation.get("certificate_issuer", "") if observation else "",
        "result": result,
        "run_validity": "",
        "detail": detail,
    }

    return row


# compare the observation with every expected value
def check_validation_expectations(case, observation):
    problems = []

    if observation.get("connection_status", "") != case["expect_status"]:
        problems.append("status {} but expected {}".format(
            observation.get("connection_status", ""), case["expect_status"]
        ))

    if case.get("expect_error_type") and observation.get("error_type", "") != case["expect_error_type"]:
        problems.append("error_type {} but expected {}".format(
            observation.get("error_type", ""), case["expect_error_type"]
        ))

    if case.get("expect_version") and observation.get("negotiated_tls_version", "") != case["expect_version"]:
        problems.append("version {} but expected {}".format(
            observation.get("negotiated_tls_version", ""), case["expect_version"]
        ))

    if "expect_cert_valid" in case:
        if observation.get("certificate_validated_by_default_context") != case["expect_cert_valid"]:
            problems.append("cert_valid {} but expected {}".format(
                observation.get("certificate_validated_by_default_context"), case["expect_cert_valid"]
            ))

    return problems


# compare redirect and final hsts values with the known answer
def check_web_validation_expectations(case, observation):
    problems = []

    if "expect_redirects_to_https" in case:
        if observation.get("http_redirects_to_https") != case["expect_redirects_to_https"]:
            problems.append("redirects_to_https {} but expected {}".format(
                observation.get("http_redirects_to_https"), case["expect_redirects_to_https"]
            ))

    if "expect_final_hsts" in case:
        if observation.get("final_https_hsts_present") != case["expect_final_hsts"]:
            problems.append("final_hsts {} but expected {}".format(
                observation.get("final_https_hsts_present"), case["expect_final_hsts"]
            ))

    if observation.get("error_type", ""):
        problems.append("observation error {}".format(observation["error_type"]))

    return problems


# run one tls validation case through the real profile checker
def run_validation_case(case):
    profile = find_profile(case["profile_name"])
    settings = {"https_port": case["port"], "timeout_seconds": TIMEOUT_SECONDS}

    ip_address = resolve_host(case["host"], case["port"])
    if ip_address is None:
        return build_result_row(case, None, "SKIP", "could not resolve host (no internet?)")

    observation = run_client_profile_check(case["host"], ip_address, settings, profile)

    problems = check_validation_expectations(case, observation)

    if problems:
        return build_result_row(case, observation, "FAIL", "; ".join(problems))

    detail = observation.get("error_type", "") or "ok"
    return build_result_row(case, observation, "PASS", detail)


def build_web_result_row(case, observation, result, detail):
    return {
        "case_name": case["case_name"],
        "case_type": case["case_type"],
        "target": case["target"],
        "expected_redirects_to_https": case.get("expect_redirects_to_https", ""),
        "actual_redirects_to_https": observation.get("http_redirects_to_https"),
        "expected_final_hsts": case.get("expect_final_hsts", ""),
        "actual_final_hsts": observation.get("final_https_hsts_present"),
        "http_status_code": observation.get("http_status_code"),
        "redirect_hop_count": observation.get("redirect_hop_count"),
        "final_url": observation.get("final_url", ""),
        "final_status_code": observation.get("final_status_code"),
        "error_type": observation.get("error_type", ""),
        "result": result,
        "run_validity": "",
        "detail": detail,
    }


# run one known web case without creating a pilot run
def run_web_validation_case(case):
    settings = configure_assessment()
    settings["timeout_seconds"] = TIMEOUT_SECONDS

    if case["case_type"] == "redirect_chain":
        observation = get_http_redirect_observation(case["target"], settings)
    else:
        try:
            response = request_web_headers(case["target"], settings)
            observation = {
                "http_redirects_to_https": None,
                "final_https_hsts_present": response.get("hsts_present"),
                "http_status_code": None,
                "redirect_hop_count": 0,
                "final_url": case["target"],
                "final_status_code": response.get("status_code"),
                "error_type": "",
            }
        except socket.timeout as error:
            observation = {"error_type": "web_validation_timeout_error", "error_message": str(error)}
        except ssl.SSLError as error:
            observation = {"error_type": "web_validation_tls_error", "error_message": str(error)}
        except http.client.HTTPException as error:
            observation = {"error_type": "web_validation_response_error", "error_message": str(error)}
        except (OSError, ValueError) as error:
            observation = {"error_type": "web_validation_network_error", "error_message": str(error)}

    problems = check_web_validation_expectations(case, observation)
    if problems:
        return build_web_result_row(case, observation, "FAIL", "; ".join(problems))

    return build_web_result_row(case, observation, "PASS", "ok")


# any avast issuer makes the complete validation run invalid
def avast_intercepted(rows):
    for row in rows:
        if "avast" in row["certificate_issuer"].lower():
            return True

    return False


def write_results(rows):
    os.makedirs(PROCESSED_RESULTS_FOLDER, exist_ok=True)

    with open(VALIDATION_OUTPUT_FILE, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=VALIDATION_COLUMNS)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


def write_web_results(rows):
    os.makedirs(PROCESSED_RESULTS_FOLDER, exist_ok=True)

    with open(WEB_VALIDATION_OUTPUT_FILE, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=WEB_VALIDATION_COLUMNS)
        writer.writeheader()

        for row in rows:
            writer.writerow(row)


def main():
    print("Validating the scanner against known badssl test servers.")
    print("Make sure avast https scanning is OFF, or the results are meaningless.")
    print()

    rows = []
    for case in VALIDATION_CASES:
        row = run_validation_case(case)
        rows.append(row)
        print("{:5} {:22}:{:<5} {:16} {}".format(
            row["result"], row["host"], row["port"], row["profile_name"], row["detail"]
        ))

    print()
    print("Validating the HTTP redirect and HSTS observations.")
    web_rows = []
    for case in WEB_VALIDATION_CASES:
        row = run_web_validation_case(case)
        web_rows.append(row)
        print("{:5} {:31} {}".format(row["result"], row["case_name"], row["detail"]))

    polluted = avast_intercepted(rows)
    run_validity = "invalid_avast_interception" if polluted else "valid"
    for row in rows:
        row["run_validity"] = run_validity
    for row in web_rows:
        row["run_validity"] = run_validity

    write_results(rows)
    write_web_results(web_rows)
    print()

    if polluted:
        print("WARNING: an avast certificate was seen, the validation is polluted. disable avast and rerun.")

    passed = sum(1 for r in rows if r["result"] == "PASS")
    failed = sum(1 for r in rows if r["result"] == "FAIL")
    skipped = sum(1 for r in rows if r["result"] == "SKIP")
    web_passed = sum(1 for r in web_rows if r["result"] == "PASS")
    web_failed = sum(1 for r in web_rows if r["result"] == "FAIL")
    if polluted:
        print("Result: INVALID because avast intercepted the tls connections.")
        print("Case checks before the validity control: {} passed, {} failed, {} skipped".format(
            passed, failed, skipped
        ))
    else:
        print("TLS result: {} passed, {} failed, {} skipped".format(passed, failed, skipped))
        print("Web result: {} passed, {} failed".format(web_passed, web_failed))

    print("Saved: {}".format(VALIDATION_OUTPUT_FILE))
    print("Saved: {}".format(WEB_VALIDATION_OUTPUT_FILE))

    if polluted or failed or skipped or web_failed:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
