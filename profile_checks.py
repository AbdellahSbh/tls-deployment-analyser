# client profiles make restricted tls offers and record the server response
# every profile uses a fresh tcp/tls connection
import socket
import ssl

from scan_settings import CLIENT_PROFILES, TLS_VERSION_NAME_MAP, CIPHER_GROUP_FILTER_MAP
from observation_helpers import get_certificate_observation


# None means the field could not be confirmed, not that it failed
def create_empty_client_profile_observation(profile_definition):
    observation = {
        # offered values
        "profile_name": profile_definition["profile_name"],
        "offered_tls_minimum": profile_definition["offered_tls_minimum"],
        "offered_tls_maximum": profile_definition["offered_tls_maximum"],
        "offered_cipher_group": profile_definition["offered_cipher_group"],
        # observed values
        "connection_status": "not_scanned",
        "negotiated_tls_version": "",
        "negotiated_cipher_name": "",
        "negotiated_cipher_bits": 0,
        "certificate_available": None,  # None = could not confirm, not the same as False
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


# build the tls version and cipher restrictions for one profile
def build_profile_ssl_context(profile_definition):
    ssl_context = ssl.create_default_context()
    ssl_context.minimum_version = TLS_VERSION_NAME_MAP[profile_definition["offered_tls_minimum"]]
    ssl_context.maximum_version = TLS_VERSION_NAME_MAP[profile_definition["offered_tls_maximum"]]

    cipher_filter = CIPHER_GROUP_FILTER_MAP[profile_definition["offered_cipher_group"]]

    if cipher_filter:
        ssl_context.set_ciphers(cipher_filter)

    return ssl_context


# open one fresh connection and record the negotiated result
def run_client_profile_check(domain, ip_address, settings, profile_definition):
    observation = create_empty_client_profile_observation(profile_definition)
    observation["selected_ip_address"] = ip_address
    profile_name = profile_definition["profile_name"]

    # a a local openssl failure happens before network contact and must not be blamed on the server
    try:
        ssl_context = build_profile_ssl_context(profile_definition)

    except (ssl.SSLError, ValueError) as error:
        observation["connection_status"] = "not_testable_locally"
        observation["error_type"] = "{}_local_setup_error".format(profile_name)
        observation["error_message"] = "local openssl could not offer this profile: {}".format(error)
        return observation

    # one failed profile must not stop the remaining profile checks
    try:
        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain) as tls_socket:
                cipher_details = tls_socket.cipher()
                certificate_observation = get_certificate_observation(tls_socket)

                observation["connection_status"] = "success"
                observation["negotiated_tls_version"] = tls_socket.version()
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

    except ssl.SSLCertVerificationError as error:
        observation["connection_status"] = "failed"
        observation["certificate_validated_by_default_context"] = False
        observation["error_type"] = "{}_certificate_error".format(profile_name)
        observation["error_message"] = str(error)

    except ssl.SSLError as error:
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_tls_error".format(profile_name)
        observation["error_message"] = str(error)

    except OSError as error:
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_network_error".format(profile_name)
        observation["error_message"] = str(error)

    return observation


# run every profile as its own connection
def run_client_profile_checks(domain, ip_address, settings):
    observations = []

    for profile_definition in CLIENT_PROFILES:
        observation = run_client_profile_check(domain, ip_address, settings, profile_definition)
        observations.append(observation)

    return observations
