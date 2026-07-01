import csv
import json
import os
import socket
import ssl
import sys
import time
from datetime import datetime, timezone


SAMPLE_FILE = "data/samples/tranco-practice-5.csv"
RAW_RESULTS_FOLDER = "data/raw_results"
MAXIMUM_DOMAINS = 5
WAIT_SECONDS = 5
HTTPS_PORT = 443
TIMEOUT_SECONDS = 10

# the menu of client profiles, each one is a separate fresh connection with a different offer
CLIENT_PROFILES = [
    {
        "profile_name": "default_client",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.3",
        "offered_cipher_group": "default",
    },
    {
        "profile_name": "tls_1_3_only",
        "offered_tls_minimum": "TLSv1.3",
        "offered_tls_maximum": "TLSv1.3",
        "offered_cipher_group": "default",
    },
    {
        "profile_name": "tls_1_2_only",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "default",
    },
    {
        "profile_name": "tls_1_2_aes_gcm",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "aes_gcm",
    },
    {
        "profile_name": "tls_1_2_chacha20",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "chacha20",
    },
]

# turns the text version name from a profile into the real ssl.TLSVersion value
TLS_VERSION_NAME_MAP = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

# turns a cipher group name into the openssl filter string, default means don't restrict anything
CIPHER_GROUP_FILTER_MAP = {
    "default": None,
    "aes_gcm": "AESGCM",
    "chacha20": "CHACHA20",
}


# put all the basic scan settings into one dictionary so every function reads from the same place
def configure_assessment():
    settings = {
        "sample_file": SAMPLE_FILE,
        "raw_results_folder": RAW_RESULTS_FOLDER,
        "pilot_limit": MAXIMUM_DOMAINS,
        "wait_seconds": WAIT_SECONDS,
        "https_port": HTTPS_PORT,
        "timeout_seconds": TIMEOUT_SECONDS,
    }

    return settings


# work out the next pilot_run number so a new scan never overwrites an older one
def get_next_run_id(raw_results_folder):
    os.makedirs(raw_results_folder, exist_ok=True)  # make sure the results folder actually exists
    highest_run_number = 0

    for folder_name in os.listdir(raw_results_folder):
        folder_path = os.path.join(raw_results_folder, folder_name)

        if os.path.isdir(folder_path) and folder_name.startswith("pilot_run_"):
            run_number_text = folder_name.replace("pilot_run_", "")

            if run_number_text.isdigit():
                run_number = int(run_number_text)

                if run_number > highest_run_number:  # keep the highest run number seen so far
                    highest_run_number = run_number

    return "pilot_run_{:03d}".format(highest_run_number + 1)  # next run is one higher


# save the settings used for this whole run so every domain's json can point back to it
def create_run_information(run_id, settings, scanner_started_at_utc):
    run_information = {
        "run_id": run_id,
        "sample_file": settings["sample_file"],
        "pilot_limit": settings["pilot_limit"],
        "wait_seconds_between_domains": settings["wait_seconds"],
        "scanner_started_at_utc": scanner_started_at_utc,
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
        reader = csv.DictReader(csv_file)

        for row in reader:
            domain = row["domain"].strip()  # clean up any stray whitespace

            if domain:
                domains.append(domain)

            if len(domains) == pilot_limit:  # stop early, pilot must stay small
                break

    return domains


# dry-run mode, just print what would be scanned without touching the network
def print_scan_plan(domains):
    for domain in domains:
        print("Would scan: {}".format(domain))


# build one empty evidence bag with every section ready to be filled in
def create_empty_result(domain, settings, run_information):
    result = {
        "domain": domain,
        "scanned_at_utc": datetime.now(timezone.utc).isoformat(),
        "sample_information": {
            "source_file": settings["sample_file"],
            "pilot_limit": settings["pilot_limit"],
        },
        "run_information": run_information,
        "connection_observation": {
            "status": "not_scanned",
            "ip_address": "",
            "port": settings["https_port"],
        },
        "tls_observation": {
            "tls_1_2_supported": None,
            "tls_1_3_supported": None,
            "tls_1_2_error": "",
            "tls_1_3_error": "",
            "negotiated_tls_version": "",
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
        "errors": [],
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


# turn the certificate's subject/issuer tuples into one readable string
def format_certificate_name(certificate_name):
    name_parts = []

    for name_group in certificate_name:
        for name_key, name_value in name_group:
            name_parts.append("{}={}".format(name_key, name_value))

    return ", ".join(name_parts)


# grab the certificate details from an already-open tls connection
def get_certificate_observation(tls_socket):
    certificate = tls_socket.getpeercert()
    observation = {
        "subject": format_certificate_name(certificate.get("subject", ())),
        "issuer": format_certificate_name(certificate.get("issuer", ())),
        "not_before": certificate.get("notBefore", ""),
        "not_after": certificate.get("notAfter", ""),
    }

    return observation


# send one HEAD request over the open tls connection and check hsts/redirect from the reply
def get_https_observation(tls_socket, domain):
    request = "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n".format(domain)
    tls_socket.sendall(request.encode("utf-8"))  # ask for just the headers, not the whole page
    response_bytes = tls_socket.recv(8192)

    observation = {
        "hsts_present": None,
        "hsts_header": "",
        "redirect_observed": None,
        "redirect_location": "",
    }

    if not response_bytes:  # server closed the connection without replying
        return observation

    response = response_bytes.decode("utf-8", errors="ignore")
    response_lines = response.split("\r\n")
    status_line = response_lines[0]
    status_parts = status_line.split(" ")

    if len(status_parts) <= 1 or not status_parts[1].isdigit():  # not a normal http status line
        return observation

    status_code = int(status_parts[1])
    observation["hsts_present"] = False
    observation["redirect_observed"] = False

    if 300 <= status_code < 400:  # 3xx codes mean the server wants us to go somewhere else
        observation["redirect_observed"] = True

    for header_line in response_lines:
        header_name = header_line.lower()

        if header_name.startswith("strict-transport-security:"):
            observation["hsts_present"] = True
            observation["hsts_header"] = header_line.split(":", 1)[1].strip()

        if header_name.startswith("location:"):
            observation["redirect_location"] = header_line.split(":", 1)[1].strip()

    return observation


# force one exact tls version and see if the server can still complete a handshake with it
def check_tls_version(domain, ip_address, settings, tls_version, version_name):
    version_result = {
        "supported": None,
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

    if version_result["error_type"]:
        add_error(result, version_result["error_type"], version_result["error_message"])


# mark both tls version checks as unknown, used when we couldn't even reach the site normally
def save_unknown_tls_version_checks(result, error_message):
    result["tls_observation"]["tls_1_2_supported"] = None
    result["tls_observation"]["tls_1_3_supported"] = None
    result["tls_observation"]["tls_1_2_error"] = error_message
    result["tls_observation"]["tls_1_3_error"] = error_message


# build one empty evidence bag for a single client profile call, before we've dialed anything
def create_empty_client_profile_observation(profile_definition):
    observation = {
        "profile_name": profile_definition["profile_name"],
        "offered_tls_minimum": profile_definition["offered_tls_minimum"],
        "offered_tls_maximum": profile_definition["offered_tls_maximum"],
        "offered_cipher_group": profile_definition["offered_cipher_group"],
        "connection_status": "not_scanned",
        "negotiated_tls_version": "",
        "negotiated_cipher_name": "",
        "negotiated_cipher_bits": 0,
        "certificate_available": None,
        "certificate_validated_by_default_context": None,
        "hostname_validated": None,
        "certificate_subject": "",
        "certificate_issuer": "",
        "certificate_not_before": "",
        "certificate_not_after": "",
        "selected_ip_address": "",
        "error_type": "",
        "error_message": "",
    }

    return observation


# open one brand new connection using this profile's rules and record what actually happened
def run_client_profile_check(domain, ip_address, settings, profile_definition):
    observation = create_empty_client_profile_observation(profile_definition)
    observation["selected_ip_address"] = ip_address
    profile_name = profile_definition["profile_name"]

    # try except here so one profile failing (say tls_1_3_only) doesn't crash the other profiles
    # or the rest of the domain's scan, the observation dict just records the failure and moves on
    try:
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = TLS_VERSION_NAME_MAP[profile_definition["offered_tls_minimum"]]
        ssl_context.maximum_version = TLS_VERSION_NAME_MAP[profile_definition["offered_tls_maximum"]]

        cipher_filter = CIPHER_GROUP_FILTER_MAP[profile_definition["offered_cipher_group"]]

        if cipher_filter:  # only restrict ciphers if this profile actually asks for it
            ssl_context.set_ciphers(cipher_filter)

        # brand new tcp connection and brand new handshake, never reuse a socket between profiles
        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain) as tls_socket:
                cipher_details = tls_socket.cipher()
                certificate_observation = get_certificate_observation(tls_socket)

                observation["connection_status"] = "success"
                observation["negotiated_tls_version"] = tls_socket.version()  # what the server actually picked
                observation["negotiated_cipher_name"] = cipher_details[0]
                observation["negotiated_cipher_bits"] = cipher_details[2]
                observation["certificate_available"] = True
                observation["certificate_validated_by_default_context"] = True
                observation["hostname_validated"] = True
                observation["certificate_subject"] = certificate_observation["subject"]
                observation["certificate_issuer"] = certificate_observation["issuer"]
                observation["certificate_not_before"] = certificate_observation["not_before"]
                observation["certificate_not_after"] = certificate_observation["not_after"]

    except socket.timeout:
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_timeout".format(profile_name)
        observation["error_message"] = "{} connection took longer than {} seconds.".format(
            profile_name, settings["timeout_seconds"]
        )

    except ssl.SSLCertVerificationError as error:  # handshake worked but the certificate was rejected
        observation["connection_status"] = "failed"
        observation["certificate_validated_by_default_context"] = False
        observation["error_type"] = "{}_certificate_error".format(profile_name)
        observation["error_message"] = str(error)

    except ssl.SSLError as error:  # covers stuff like the server refusing this tls version or cipher group
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_tls_error".format(profile_name)
        observation["error_message"] = str(error)

    except OSError as error:
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_network_error".format(profile_name)
        observation["error_message"] = str(error)

    return observation


# go through every profile in the menu, one fresh connection at a time, and collect the results
def run_client_profile_checks(domain, ip_address, settings):
    observations = []

    for profile_definition in CLIENT_PROFILES:
        observation = run_client_profile_check(domain, ip_address, settings, profile_definition)
        observations.append(observation)

    return observations


# the main per-domain function, does the normal baseline connection plus all the profile checks
# the result dict built here is what run_pilot_scan hands to export_raw_result to save as json
def run_tls_deployment_assessment(domain, settings, run_information):
    result = create_empty_result(domain, settings, run_information)

    # try except so one broken domain (dns failure, timeout, etc) doesn't stop the whole 5 domain loop
    try:
        ip_address = resolve_endpoint(domain, settings["https_port"])
        result["connection_observation"]["ip_address"] = ip_address

    except socket.gaierror:  # dns lookup failed, domain probably doesn't exist or typo'd
        result["connection_observation"]["status"] = "failed"
        error_message = "The website name could not be found."
        add_error(result, "domain_name_error", error_message)
        save_unknown_tls_version_checks(result, error_message)
        return result

    try:
        ssl_context = ssl.create_default_context()

        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain) as tls_socket:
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
        return result  # bail out early, can't fairly test profiles if we can't even connect normally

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

    tls_1_2_result = check_tls_version(
        domain, ip_address, settings, ssl.TLSVersion.TLSv1_2, "tls_1_2"
    )
    tls_1_3_result = check_tls_version(
        domain, ip_address, settings, ssl.TLSVersion.TLSv1_3, "tls_1_3"
    )

    save_tls_version_check(result, "tls_1_2_supported", "tls_1_2_error", tls_1_2_result)
    save_tls_version_check(result, "tls_1_3_supported", "tls_1_3_error", tls_1_3_result)

    # now that we know the domain is reachable, run every client profile as its own fresh connection
    result["client_profile_observations"] = run_client_profile_checks(domain, ip_address, settings)

    return result


# save the result dictionary as one json file, this is our raw evidence for this domain
# it goes into run_folder, e.g. data/raw_results/pilot_run_006/avg_com.json
def export_raw_result(domain, result, run_folder):
    file_name = domain.replace(".", "_") + ".json"
    file_path = os.path.join(run_folder, file_name)

    with open(file_path, "w", encoding="utf-8") as json_file:
        json.dump(result, json_file, indent=2)

    return file_path


# go through every domain one at a time, save its json, then wait before moving to the next one
def run_pilot_scan(domains, settings, run_information, run_folder):
    for domain_number in range(len(domains)):
        domain = domains[domain_number]
        print("Assessing: {}".format(domain))

        result = run_tls_deployment_assessment(domain, settings, run_information)
        file_path = export_raw_result(domain, result, run_folder)
        print("Saved raw result: {}".format(file_path))

        is_last_domain = domain_number == len(domains) - 1

        if not is_last_domain:  # don't bother waiting after the very last domain
            print("Waiting {} seconds...".format(settings["wait_seconds"]))
            time.sleep(settings["wait_seconds"])


# only do a real scan if --run was actually typed, otherwise stay in safe dry-run mode
def should_run_scan():
    if "--run" in sys.argv:
        return True

    return False


# the boss function, picks dry-run or a real pilot scan and kicks things off
def main():
    settings = configure_assessment()
    domains = define_selected_website_sample(settings["sample_file"], settings["pilot_limit"])

    if should_run_scan():
        run_id = get_next_run_id(settings["raw_results_folder"])
        scanner_started_at_utc = datetime.now(timezone.utc).isoformat()
        run_information = create_run_information(run_id, settings, scanner_started_at_utc)
        run_folder = create_run_folder(run_id, settings)

        print("Starting run: {}".format(run_id))
        run_pilot_scan(domains, settings, run_information, run_folder)
    else:
        print_scan_plan(domains)


if __name__ == "__main__":
    main()
