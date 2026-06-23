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


def get_next_run_id(raw_results_folder):
    os.makedirs(raw_results_folder, exist_ok=True)
    highest_run_number = 0

    for folder_name in os.listdir(raw_results_folder):
        folder_path = os.path.join(raw_results_folder, folder_name)

        if os.path.isdir(folder_path) and folder_name.startswith("pilot_run_"):
            run_number_text = folder_name.replace("pilot_run_", "")

            if run_number_text.isdigit():
                run_number = int(run_number_text)

                if run_number > highest_run_number:
                    highest_run_number = run_number

    return "pilot_run_{:03d}".format(highest_run_number + 1)


def create_run_information(run_id, settings, scanner_started_at_utc):
    run_information = {
        "run_id": run_id,
        "sample_file": settings["sample_file"],
        "pilot_limit": settings["pilot_limit"],
        "wait_seconds_between_domains": settings["wait_seconds"],
        "scanner_started_at_utc": scanner_started_at_utc,
    }

    return run_information


def create_run_folder(run_id, settings):
    run_folder = os.path.join(settings["raw_results_folder"], run_id)
    os.makedirs(run_folder, exist_ok=True)

    return run_folder


def define_selected_website_sample(file_name, pilot_limit):
    domains = []

    with open(file_name, "r", encoding="utf-8", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        for row in reader:
            domain = row["domain"].strip()

            if domain:
                domains.append(domain)

            if len(domains) == pilot_limit:
                break

    return domains


def print_scan_plan(domains):
    for domain in domains:
        print("Would scan: {}".format(domain))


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
        "errors": [],
    }

    return result


def add_error(result, error_type, error_message):
    error = {
        "error_type": error_type,
        "error_message": error_message,
    }

    result["errors"].append(error)


def resolve_endpoint(domain, port):
    address_records = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    ip_address = address_records[0][4][0]

    return ip_address


def format_certificate_name(certificate_name):
    name_parts = []

    for name_group in certificate_name:
        for name_key, name_value in name_group:
            name_parts.append("{}={}".format(name_key, name_value))

    return ", ".join(name_parts)


def get_certificate_observation(tls_socket):
    certificate = tls_socket.getpeercert()
    observation = {
        "subject": format_certificate_name(certificate.get("subject", ())),
        "issuer": format_certificate_name(certificate.get("issuer", ())),
        "not_before": certificate.get("notBefore", ""),
        "not_after": certificate.get("notAfter", ""),
    }

    return observation


def get_https_observation(tls_socket, domain):
    request = "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n".format(domain)
    tls_socket.sendall(request.encode("utf-8"))
    response_bytes = tls_socket.recv(8192)

    observation = {
        "hsts_present": None,
        "hsts_header": "",
        "redirect_observed": None,
        "redirect_location": "",
    }

    if not response_bytes:
        return observation

    response = response_bytes.decode("utf-8", errors="ignore")
    response_lines = response.split("\r\n")
    status_line = response_lines[0]
    status_parts = status_line.split(" ")

    if len(status_parts) <= 1 or not status_parts[1].isdigit():
        return observation

    status_code = int(status_parts[1])
    observation["hsts_present"] = False
    observation["redirect_observed"] = False

    if 300 <= status_code < 400:
        observation["redirect_observed"] = True

    for header_line in response_lines:
        header_name = header_line.lower()

        if header_name.startswith("strict-transport-security:"):
            observation["hsts_present"] = True
            observation["hsts_header"] = header_line.split(":", 1)[1].strip()

        if header_name.startswith("location:"):
            observation["redirect_location"] = header_line.split(":", 1)[1].strip()

    return observation


def check_tls_version(domain, ip_address, settings, tls_version, version_name):
    version_result = {
        "supported": None,
        "error_type": "",
        "error_message": "",
    }

    try:
        ssl_context = ssl.create_default_context()
        ssl_context.minimum_version = tls_version
        ssl_context.maximum_version = tls_version

        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain):
                version_result["supported"] = True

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

    if version_result["error_type"]:
        add_error(result, version_result["error_type"], version_result["error_message"])


def save_unknown_tls_version_checks(result, error_message):
    result["tls_observation"]["tls_1_2_supported"] = None
    result["tls_observation"]["tls_1_3_supported"] = None
    result["tls_observation"]["tls_1_2_error"] = error_message
    result["tls_observation"]["tls_1_3_error"] = error_message


def run_tls_deployment_assessment(domain, settings, run_information):
    result = create_empty_result(domain, settings, run_information)

    try:
        ip_address = resolve_endpoint(domain, settings["https_port"])
        result["connection_observation"]["ip_address"] = ip_address

    except socket.gaierror:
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
        return result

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

    return result


def export_raw_result(domain, result, run_folder):
    file_name = domain.replace(".", "_") + ".json"
    file_path = os.path.join(run_folder, file_name)

    with open(file_path, "w", encoding="utf-8") as json_file:
        json.dump(result, json_file, indent=2)

    return file_path


def run_pilot_scan(domains, settings, run_information, run_folder):
    for domain_number in range(len(domains)):
        domain = domains[domain_number]
        print("Assessing: {}".format(domain))

        result = run_tls_deployment_assessment(domain, settings, run_information)
        file_path = export_raw_result(domain, result, run_folder)
        print("Saved raw result: {}".format(file_path))

        is_last_domain = domain_number == len(domains) - 1

        if not is_last_domain:
            print("Waiting {} seconds...".format(settings["wait_seconds"]))
            time.sleep(settings["wait_seconds"])


def should_run_scan():
    if "--run" in sys.argv:
        return True

    return False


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
