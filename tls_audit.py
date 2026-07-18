# main scanner: read the sample, assess each domain and save one raw json file per domain
# settings, profile checks and observation helpers stay in their own modules
# usage: python tls_audit.py --run [--resume pilot_run_014]
import csv
import json
import os
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

from scan_settings import configure_assessment
from observation_helpers import (
    create_empty_http_observation,
    get_certificate_observation,
    get_http_redirect_observation,
    get_https_observation,
)
from profile_checks import run_client_profile_checks


# use the next run number so an older scan is never overwritten
def get_next_run_id(raw_results_folder):
    os.makedirs(raw_results_folder, exist_ok=True)  # make sure the results folder actually exists
    highest_run_number = 0

    for folder_name in os.listdir(raw_results_folder):
        folder_path = os.path.join(raw_results_folder, folder_name)

        if os.path.isdir(folder_path) and folder_name.startswith("pilot_run_"):  # only look at run folders
            run_number_text = folder_name.replace("pilot_run_", "")  # keep just the number part

            if run_number_text.isdigit():  # skip weird folder names that are not numbers
                run_number = int(run_number_text)

                if run_number > highest_run_number:  # keep the highest run number seen so far
                    highest_run_number = run_number

    return "pilot_run_{:03d}".format(highest_run_number + 1)  # next run is one higher, 03d gives 001 002 etc


# record the environment and settings used for the run
def create_run_information(run_id, settings, scanner_started_at_utc):
    run_information = {
        "run_id": run_id,
        "result_schema_version": settings["result_schema_version"],
        "sample_file": settings["sample_file"],
        "pilot_limit": settings["pilot_limit"],
        "wait_seconds_between_domains": settings["wait_seconds"],
        "http_port": settings["http_port"],
        "maximum_redirects": settings["maximum_redirects"],
        "web_request_method": settings["web_request_method"],
        "scanner_started_at_utc": scanner_started_at_utc,
        # python and openssl versions can change which tls offers are locally possible
        "python_version": sys.version.split(" ")[0],  # just the number like 3.9.12, not the long build text
        "openssl_version": ssl.OPENSSL_VERSION,  # like OpenSSL 1.1.1w 11 Sep 2023
    }

    return run_information


def create_run_folder(run_id, settings):
    run_folder = os.path.join(settings["raw_results_folder"], run_id)
    os.makedirs(run_folder, exist_ok=True)

    return run_folder


# read already saved domains so a long run can continue after an interruption
def load_resume_state(run_folder):
    completed_domains = set()
    run_information = None

    for file_name in os.listdir(run_folder):
        if not file_name.endswith(".json"):
            continue

        file_path = os.path.join(run_folder, file_name)

        try:
            with open(file_path, "r", encoding="utf-8") as json_file:
                result = json.load(json_file)

        except (OSError, json.JSONDecodeError):
            print("Ignoring incomplete result during resume: {}".format(file_path))
            continue

        domain = result.get("domain", "")
        if domain:
            completed_domains.add(domain)

        if run_information is None and result.get("run_information"):
            run_information = result["run_information"]

    return completed_domains, run_information


def resume_settings_match(run_information, settings):
    if not run_information:
        return True

    same_sample = run_information.get("sample_file") == settings["sample_file"]
    same_limit = run_information.get("pilot_limit") == settings["pilot_limit"]

    return same_sample and same_limit


def get_resume_run_id():
    if "--resume" not in sys.argv:
        return ""

    resume_index = sys.argv.index("--resume")
    if resume_index + 1 >= len(sys.argv):
        raise ValueError("--resume needs a run id, for example pilot_run_014")

    return sys.argv[resume_index + 1]


# read the fixed sample up to the configured limit
def define_selected_website_sample(file_name, pilot_limit):
    domains = []

    with open(file_name, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)  # reads rows as dicts so i can use the column name

        for row in reader:
            domain = row["domain"].strip()  # clean up any stray whitespace

            if domain:  # skip empty rows just in case
                domains.append(domain)

            if len(domains) == pilot_limit:  # stop early, pilot must stay small
                break

    return domains


# dry run prints the plan without touching the network
def print_scan_plan(domains):
    for domain in domains:
        print("Would scan: {}".format(domain))


# every domain starts with the same result shape
def create_empty_result(domain, settings, run_information):
    result = {
        "result_schema_version": settings["result_schema_version"],
        "domain": domain,
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),  # exact utc time this domain was scanned
        "sample_information": {
            "source_file": settings["sample_file"],
            "pilot_limit": settings["pilot_limit"],
        },
        "run_information": run_information,  # the run label, same for all domains in one run
        "connection_observation": {
            "status": "not_scanned",  # becomes success or failed later
            "ip_address": "",
            "port": settings["https_port"],
        },
        "tls_observation": {
            "tls_1_2_supported": None,  # None = could not confirm, true = worked, false reserved for proven no
            "tls_1_3_supported": None,
            "tls_1_2_error": "",
            "tls_1_3_error": "",
            "negotiated_tls_version": "",  # what the normal baseline connection picked
            "negotiated_cipher_name": "",
            "negotiated_cipher_bits": 0,
        },
        "certificate_observation": {
            "certificate_validated_by_default_context": None,
            "hostname_validated": None,
            "subject": "",
            "issuer": "",
            "not_before": "",
            "not_after": "",
        },
        "https_observation": {
            "status_code": None,
            "hsts_present": None,
            "hsts_header": "",
            "redirect_observed": None,
            "redirect_location": "",
        },
        "http_observation": create_empty_http_observation(),
        "client_profile_observations": [],  # filled in later, one entry per client profile call
        "errors": [],  # list of everything that went wrong for this domain
    }

    return result


# errors are evidence for one domain and must not stop the run
def add_error(result, error_type, error_message):
    error = {
        "error_type": error_type,
        "error_message": error_message,
    }

    result["errors"].append(error)


def resolve_endpoint(domain, port):
    address_records = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    ip_address = address_records[0][4][0]  # just take the first address we got back

    return ip_address


# force one exact tls version and record whether the handshake completes
def check_tls_version(domain, ip_address, settings, tls_version, version_name):
    version_result = {
        "supported": None,  # stays None if i could not find out
        "error_type": "",
        "error_message": "",
    }

    try:
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = tls_version  # lock the version range down to just this one
        ssl_context.maximum_version = tls_version

        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain):
                version_result["supported"] = True  # handshake worked, this version is usable

    except socket.timeout:
        version_result["error_type"] = "{}_timeout".format(version_name)
        version_result["error_message"] = "{} connection took longer than 10 seconds.".format(version_name)

    except ssl.SSLError:
        version_result["error_type"] = "{}_tls_error".format(version_name)
        version_result["error_message"] = "{} could not complete a secure connection.".format(version_name)

    except OSError:
        version_result["error_type"] = "{}_network_error".format(version_name)
        version_result["error_message"] = "{} network connection could not be opened.".format(version_name)

    return version_result


def save_tls_version_check(result, supported_key, error_key, version_result):
    result["tls_observation"][supported_key] = version_result["supported"]
    result["tls_observation"][error_key] = version_result["error_message"]

    if version_result["error_type"]:  # only add to the errors list if something actually went wrong
        add_error(result, version_result["error_type"], version_result["error_message"])


# an unreachable baseline leaves both version checks unknown
def save_unknown_tls_version_checks(result, error_message):
    result["tls_observation"]["tls_1_2_supported"] = None
    result["tls_observation"]["tls_1_3_supported"] = None
    result["tls_observation"]["tls_1_2_error"] = error_message
    result["tls_observation"]["tls_1_3_error"] = error_message


# one domain: dns, http redirect/hsts, baseline tls, forced versions, then client profiles
def run_tls_deployment_assessment(domain, settings, run_information):
    result = create_empty_result(domain, settings, run_information)

    # step 1: dns
    try:
        ip_address = resolve_endpoint(domain, settings["https_port"])
        result["connection_observation"]["ip_address"] = ip_address

    except socket.gaierror:  # dns lookup failed, domain probably doesn't exist or typo'd
        result["connection_observation"]["status"] = "failed"
        error_message = "The website name could not be found."
        add_error(result, "domain_name_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result

    # step 2: independent port-80 redirect and final hsts evidence
    http_observation = get_http_redirect_observation(domain, settings)
    result["http_observation"] = http_observation

    if http_observation["error_type"]:
        add_error(result, http_observation["error_type"], http_observation["error_message"])

    # step 3: normal tls baseline
    try:
        ssl_context = ssl.create_default_context()

        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain) as tls_socket:  # sni
                cipher_details = tls_socket.cipher()
                certificate_observation = get_certificate_observation(tls_socket)

                result["connection_observation"]["status"] = "success"
                result["tls_observation"]["negotiated_tls_version"] = tls_socket.version()
                result["tls_observation"]["negotiated_cipher_name"] = cipher_details[0]
                result["tls_observation"]["negotiated_cipher_bits"] = cipher_details[2]
                result["certificate_observation"]["certificate_validated_by_default_context"] = True
                result["certificate_observation"]["hostname_validated"] = True
                result["certificate_observation"]["subject"] = certificate_observation["subject"]
                result["certificate_observation"]["issuer"] = certificate_observation["issuer"]
                result["certificate_observation"]["not_before"] = certificate_observation["not_before"]
                result["certificate_observation"]["not_after"] = certificate_observation["not_after"]

                # a failed header request must not erase the completed tls handshake
                try:
                    https_observation = get_https_observation(tls_socket, domain)
                    result["https_observation"] = https_observation

                except socket.timeout:
                    add_error(result, "https_timeout_error", "The HTTPS header check took longer than 10 seconds.")

                except ssl.SSLError:
                    add_error(result, "https_tls_error", "The HTTPS header check could not complete securely.")

                except OSError:
                    add_error(result, "https_network_error", "The HTTPS header check could not be completed.")

    except socket.timeout:
        result["connection_observation"]["status"] = "failed"
        error_message = "The website took longer than 10 seconds to respond."
        add_error(result, "timeout_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result

    except ssl.SSLError:
        result["connection_observation"]["status"] = "failed"
        error_message = "A secure TLS connection could not be completed."
        add_error(result, "tls_error", error_message)

    except OSError:
        result["connection_observation"]["status"] = "failed"
        error_message = "The network connection could not be opened."
        add_error(result, "network_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result

    # keep testing because this server might accept only tls 1.0 or tls 1.1
    tls_1_2_result = check_tls_version(
        domain, ip_address, settings, ssl.TLSVersion.TLSv1_2, "tls_1_2"
    )
    tls_1_3_result = check_tls_version(
        domain, ip_address, settings, ssl.TLSVersion.TLSv1_3, "tls_1_3"
    )

    save_tls_version_check(result, "tls_1_2_supported", "tls_1_2_error", tls_1_2_result)
    save_tls_version_check(result, "tls_1_3_supported", "tls_1_3_error", tls_1_3_result)

    # step 5: each client profile gets a fresh connection
    result["client_profile_observations"] = run_client_profile_checks(domain, ip_address, settings)

    return result


# save one raw json evidence file for the domain
def export_raw_result(domain, result, run_folder):
    file_name = domain.replace(".", "_") + ".json"  # avg.com becomes avg_com.json
    file_path = os.path.join(run_folder, file_name)

    with open(file_path, "w", encoding="utf-8") as json_file:
        json.dump(result, json_file, indent=2)  # indent=2 so the json is readable by a human

    return file_path


# save each domain immediately, then wait before the next one
def run_pilot_scan(domains, settings, run_information, run_folder, completed_domains=None):
    if completed_domains is None:
        completed_domains = set()

    selected_domains = set(domains)
    completed_domains = completed_domains.intersection(selected_domains)
    remaining_domains = [domain for domain in domains if domain not in completed_domains]

    print("Progress: {} already saved, {} remaining.".format(
        len(completed_domains), len(remaining_domains)
    ))

    for remaining_number in range(len(remaining_domains)):
        domain = remaining_domains[remaining_number]
        completed_count = len(completed_domains) + remaining_number + 1
        print("Assessing {}/{}: {}".format(completed_count, len(domains), domain))

        result = run_tls_deployment_assessment(domain, settings, run_information)
        file_path = export_raw_result(domain, result, run_folder)
        print("Saved raw result: {}".format(file_path))

        is_last_domain = remaining_number == len(remaining_domains) - 1

        if not is_last_domain:
            print("Waiting {} seconds...".format(settings["wait_seconds"]))
            time.sleep(settings["wait_seconds"])


# a real scan only starts when --run is explicit
def should_run_scan():
    if "--run" in sys.argv:
        return True

    return False


def main():
    settings = configure_assessment()
    domains = define_selected_website_sample(settings["sample_file"], settings["pilot_limit"])

    if should_run_scan():
        try:
            resume_run_id = get_resume_run_id()
        except ValueError as error:
            print(error)
            return

        completed_domains = set()

        if resume_run_id:
            run_id = resume_run_id
            run_folder = os.path.join(settings["raw_results_folder"], run_id)

            if not os.path.isdir(run_folder):
                print("Resume folder was not found: {}".format(run_folder))
                return

            completed_domains, run_information = load_resume_state(run_folder)

            if not resume_settings_match(run_information, settings):
                print("Resume stopped because the saved sample settings do not match the current settings.")
                return

            if run_information is None:
                scanner_started_at_utc = datetime.now(timezone.utc).isoformat()
                run_information = create_run_information(run_id, settings, scanner_started_at_utc)

            print("Resuming run: {}".format(run_id))

        else:
            run_id = get_next_run_id(settings["raw_results_folder"])
            scanner_started_at_utc = datetime.now(timezone.utc).isoformat()
            run_information = create_run_information(run_id, settings, scanner_started_at_utc)
            run_folder = create_run_folder(run_id, settings)
            print("Starting run: {}".format(run_id))

        run_pilot_scan(
            domains, settings, run_information, run_folder, completed_domains=completed_domains
        )
    else:
        print_scan_plan(domains)


if __name__ == "__main__":
    main()
