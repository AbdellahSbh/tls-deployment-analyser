# this is the main scanner file
# settings and the profile menu live in scan_settings.py
# the client profile machinery lives in profile_checks.py
# the certificate/hsts reading helpers live in observation_helpers.py
# this file does: read the sample, run the baseline scan per domain, add the profile checks,
# and save one raw json evidence file per domain into data/raw_results/pilot_run_001/ etc
import csv
import json
import os
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

from scan_settings import configure_assessment
from observation_helpers import get_certificate_observation, get_https_observation
from profile_checks import run_client_profile_checks


# work out the next pilot_run number so a new scan never overwrites an older one
# it looks at the existing folders, finds the biggest number, and adds 1
def get_next_run_id(raw_results_folder):
    os.makedirs(raw_results_folder, exist_ok=True)  # make sure the results folder actually exists
    highest_run_number = 0

    for folder_name in os.listdir(raw_results_folder):
        folder_path = os.path.join(raw_results_folder, folder_name)

        if os.path.isdir(folder_path) and folder_name.startswith("pilot_run_"):  # only look at my run folders
            run_number_text = folder_name.replace("pilot_run_", "")  # keep just the number part

            if run_number_text.isdigit():  # skip weird folder names that are not numbers
                run_number = int(run_number_text)

                if run_number > highest_run_number:  # keep the highest run number seen so far
                    highest_run_number = run_number

    return "pilot_run_{:03d}".format(highest_run_number + 1)  # next run is one higher, 03d gives 001 002 etc


# save the settings used for this whole run so every domain's json can point back to it
# like a label on the evidence box saying when and how this experiment was done
def create_run_information(run_id, settings, scanner_started_at_utc):
    run_information = {
        "run_id": run_id,
        "sample_file": settings["sample_file"],
        "pilot_limit": settings["pilot_limit"],
        "wait_seconds_between_domains": settings["wait_seconds"],
        "scanner_started_at_utc": scanner_started_at_utc,
        # record which "instrument" took the measurement, results can differ between
        # python/openssl versions (like newer openssl refusing to even offer tls 1.0/1.1)
        # so future me can tell if a change came from the websites or from my own machine
        "python_version": sys.version.split(" ")[0],  # just the number like 3.9.12, not the long build text
        "openssl_version": ssl.OPENSSL_VERSION,  # like OpenSSL 1.1.1w 11 Sep 2023
    }

    return run_information


# make a fresh folder for this run's raw json files
def create_run_folder(run_id, settings):
    run_folder = os.path.join(settings["raw_results_folder"], run_id)
    os.makedirs(run_folder, exist_ok=True)

    return run_folder


# read domain names from the sample csv and stop once we hit the pilot limit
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


# dry-run mode, just print what would be scanned without touching the network
# this is rehearsal before a real experiment
def print_scan_plan(domains):
    for domain in domains:
        print("Would scan: {}".format(domain))


# build one empty evidence bag with every section ready to be filled in
# every website result has the exact same shape, makes the csv step much easier later
def create_empty_result(domain, settings, run_information):
    result = {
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
            "hsts_present": None,
            "hsts_header": "",
            "redirect_observed": None,
            "redirect_location": "",
        },
        "client_profile_observations": [],  # filled in later, one entry per client profile call
        "errors": [],  # list of everything that went wrong for this domain
    }

    return result


# add one error entry instead of letting one bad domain crash the whole pilot
def add_error(result, error_type, error_message):
    error = {
        "error_type": error_type,
        "error_message": error_message,
    }

    result["errors"].append(error)


# turn the domain name into an ip address, same as a browser doing a dns lookup
def resolve_endpoint(domain, port):
    address_records = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    ip_address = address_records[0][4][0]  # just take the first address we got back

    return ip_address


# force one exact tls version and see if the server can still complete a handshake with it
# this is the old simple version check, the client profiles do the deeper version of this now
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


# copy one version check's result into the main result dictionary
def save_tls_version_check(result, supported_key, error_key, version_result):
    result["tls_observation"][supported_key] = version_result["supported"]
    result["tls_observation"][error_key] = version_result["error_message"]

    if version_result["error_type"]:  # only add to the errors list if something actually went wrong
        add_error(result, version_result["error_type"], version_result["error_message"])


# mark both tls version checks as unknown, used when we couldn't even reach the site normally
# if the site is unreachable it would be unfair to test versions, so everything stays None
def save_unknown_tls_version_checks(result, error_message):
    result["tls_observation"]["tls_1_2_supported"] = None
    result["tls_observation"]["tls_1_3_supported"] = None
    result["tls_observation"]["tls_1_2_error"] = error_message
    result["tls_observation"]["tls_1_3_error"] = error_message


# the main per-domain function, this is the whole checkup for one website
# step 1: dns lookup, step 2: normal baseline connection + cert + hsts,
# step 3: the two forced version checks, step 4: all the client profiles
# the result dict built here is what run_pilot_scan hands to export_raw_result to save as json
def run_tls_deployment_assessment(domain, settings, run_information):
    result = create_empty_result(domain, settings, run_information)

    # step 1: turn the name into an ip address
    # try except so one broken domain (dns failure, timeout, etc) doesn't stop the whole 5 domain loop
    try:
        ip_address = resolve_endpoint(domain, settings["https_port"])
        result["connection_observation"]["ip_address"] = ip_address

    except socket.gaierror:  # dns lookup failed, domain probably doesn't exist or typo'd
        result["connection_observation"]["status"] = "failed"
        error_message = "The website name could not be found."
        add_error(result, "domain_name_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result  # no ip = nothing else can be tested, stop here for this domain

    # step 2: the normal baseline connection, default settings like a normal client
    try:
        ssl_context = ssl.create_default_context()

        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain) as tls_socket:  # server_hostname = sni
                cipher_details = tls_socket.cipher()  # (cipher name, protocol, bits)
                certificate_observation = get_certificate_observation(tls_socket)

                # handshake worked, record everything the baseline connection can see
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

                # the hsts/redirect check rides on the same open connection, own try except
                # because a failed header check should not delete the tls evidence above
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
        return result  # baseline failed, cant fairly test anything else

    except ssl.SSLError:
        result["connection_observation"]["status"] = "failed"
        error_message = "A secure TLS connection could not be completed."
        add_error(result, "tls_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result

    except OSError:
        result["connection_observation"]["status"] = "failed"
        error_message = "The network connection could not be opened."
        add_error(result, "network_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result

    # step 3: the two forced version checks, one connection each
    tls_1_2_result = check_tls_version(
        domain, ip_address, settings, ssl.TLSVersion.TLSv1_2, "tls_1_2"
    )
    tls_1_3_result = check_tls_version(
        domain, ip_address, settings, ssl.TLSVersion.TLSv1_3, "tls_1_3"
    )

    save_tls_version_check(result, "tls_1_2_supported", "tls_1_2_error", tls_1_2_result)
    save_tls_version_check(result, "tls_1_3_supported", "tls_1_3_error", tls_1_3_result)

    # step 4: now that we know the domain is reachable, run every client profile as its own fresh connection
    # this lives in profile_checks.py, it returns the list that becomes client_profile_observations
    result["client_profile_observations"] = run_client_profile_checks(domain, ip_address, settings)

    return result


# save the result dictionary as one json file, this is our raw evidence for this domain
# it goes into run_folder, like data/raw_results/pilot_run_006/avg_com.json
def export_raw_result(domain, result, run_folder):
    file_name = domain.replace(".", "_") + ".json"  # avg.com becomes avg_com.json
    file_path = os.path.join(run_folder, file_name)

    with open(file_path, "w", encoding="utf-8") as json_file:
        json.dump(result, json_file, indent=2)  # indent=2 so the json is readable by a human

    return file_path


# go through every domain one at a time, save its json, then wait before moving to the next one
def run_pilot_scan(domains, settings, run_information, run_folder):
    for domain_number in range(len(domains)):
        domain = domains[domain_number]
        print("Assessing: {}".format(domain))

        result = run_tls_deployment_assessment(domain, settings, run_information)  # the full checkup for this one website
        file_path = export_raw_result(domain, result, run_folder)  # save the evidence bag right away
        print("Saved raw result: {}".format(file_path))

        is_last_domain = domain_number == len(domains) - 1

        if not is_last_domain:  # don't bother waiting after the very last domain
            print("Waiting {} seconds...".format(settings["wait_seconds"]))
            time.sleep(settings["wait_seconds"])  # be polite, dont hammer websites back to back


# only do a real scan if --run was actually typed, otherwise stay in safe dry-run mode
# forgetting --run means no scan, which is the safe direction to fail
def should_run_scan():
    if "--run" in sys.argv:
        return True

    return False


# the main function, gets everything ready then picks dry-run or a real pilot scan
def main():
    settings = configure_assessment()
    domains = define_selected_website_sample(settings["sample_file"], settings["pilot_limit"])

    if should_run_scan():
        run_id = get_next_run_id(settings["raw_results_folder"])  # like pilot_run_012
        scanner_started_at_utc = datetime.now(timezone.utc).isoformat()
        run_information = create_run_information(run_id, settings, scanner_started_at_utc)
        run_folder = create_run_folder(run_id, settings)

        print("Starting run: {}".format(run_id))
        run_pilot_scan(domains, settings, run_information, run_folder)
    else:
        print_scan_plan(domains)  # rehearsal only, no internet


if __name__ == "__main__":
    main()
