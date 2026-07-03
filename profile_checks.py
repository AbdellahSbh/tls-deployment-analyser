# this file is the heart of the negotiation testing, all the client profile logic lives here
# each profile = one fresh tcp/tls connection with a restricted offer, the server's answer
# gets recorded in an observation dict that ends up in client_profile_observations in the json
# important rule: never reuse a socket between profiles, every profile call is a brand new handshake
import socket
import ssl

from scan_settings import CLIENT_PROFILES, TLS_VERSION_NAME_MAP, CIPHER_GROUP_FILTER_MAP
from observation_helpers import get_certificate_observation


# build one empty evidence bag for a single client profile call, before we've dialed anything
# every field starts empty or None so i can always tell "not filled" from "actually observed"
def create_empty_client_profile_observation(profile_definition):
    observation = {
        # first the offer side, what my client is going to put on the table
        "profile_name": profile_definition["profile_name"],
        "offered_tls_minimum": profile_definition["offered_tls_minimum"],
        "offered_tls_maximum": profile_definition["offered_tls_maximum"],
        "offered_cipher_group": profile_definition["offered_cipher_group"],
        # then the answer side, what actually happened, all unknown until the call is made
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


# build the ssl context for one profile, the context is basically my client's identity card
# it decides what tls versions and ciphers my client will put on the table before dialing
def build_profile_ssl_context(profile_definition):
    ssl_context = ssl.create_default_context()  # start from normal secure browser-like settings
    ssl_context.minimum_version = TLS_VERSION_NAME_MAP[profile_definition["offered_tls_minimum"]]  # lowest version i offer
    ssl_context.maximum_version = TLS_VERSION_NAME_MAP[profile_definition["offered_tls_maximum"]]  # highest version i offer, min == max means i force exactly one version

    cipher_filter = CIPHER_GROUP_FILTER_MAP[profile_definition["offered_cipher_group"]]  # None for default, or an openssl keyword like "AESGCM"

    if cipher_filter:  # only restrict ciphers if this profile actually asks for it, default profiles skip this
        ssl_context.set_ciphers(cipher_filter)  # now my client only offers this cipher family in the handshake

    return ssl_context  # goes to run_client_profile_check which uses it to wrap the tcp socket


# open one brand new connection using this profile's rules and record what actually happened
# this is where the actual negotiation test happens, one call = one row in the profile csv later
def run_client_profile_check(domain, ip_address, settings, profile_definition):
    observation = create_empty_client_profile_observation(profile_definition)
    observation["selected_ip_address"] = ip_address  # remember which ip this call went to
    profile_name = profile_definition["profile_name"]  # used to build the error type names below

    # build the context in its own try except, separate from the connection try below
    # reason: if my own openssl refuses to even offer an old version (legacy profiles),
    # the failure happens HERE before any network contact, so it must be recorded as
    # a local limit and never blamed on the website
    try:
        ssl_context = build_profile_ssl_context(profile_definition)

    except (ssl.SSLError, ValueError) as error:  # openssl says "i cannot even build this offer"
        observation["connection_status"] = "not_testable_locally"  # third status, not success and not failed
        observation["error_type"] = "{}_local_setup_error".format(profile_name)
        observation["error_message"] = "my local openssl could not offer this profile: {}".format(error)
        return observation  # never even dialed, so nothing can be said about the server, bail out here

    # try except here so one profile failing (say tls_1_3_only) doesn't crash the other profiles
    # or the rest of the domain's scan, the observation dict just records the failure and moves on
    try:
        # brand new tcp connection and brand new handshake, never reuse a socket between profiles
        with socket.create_connection(
            (ip_address, settings["https_port"]), timeout=settings["timeout_seconds"]
        ) as tcp_socket:
            with ssl_context.wrap_socket(tcp_socket, server_hostname=domain) as tls_socket:  # server_hostname = sni, telling the server which site i want
                cipher_details = tls_socket.cipher()  # tuple like (cipher name, protocol, bits)
                certificate_observation = get_certificate_observation(tls_socket)  # read the id card

                # if we reached this line the handshake fully worked, fill in the answer side
                observation["connection_status"] = "success"
                observation["negotiated_tls_version"] = tls_socket.version()  # what the server actually picked from my offer
                observation["negotiated_cipher_name"] = cipher_details[0]  # the recipe the server chose
                observation["negotiated_cipher_bits"] = cipher_details[2]  # key size of that recipe
                observation["certificate_available"] = True
                observation["certificate_validated_by_default_context"] = True  # wrap_socket would have thrown if the cert was bad
                observation["hostname_validated"] = True  # same, python checks the name matches during the handshake
                observation["certificate_subject"] = certificate_observation["subject"]
                observation["certificate_issuer"] = certificate_observation["issuer"]
                observation["certificate_not_before"] = certificate_observation["not_before"]
                observation["certificate_not_after"] = certificate_observation["not_after"]

    except socket.timeout:  # server too slow or not answering at all
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_timeout".format(profile_name)
        observation["error_message"] = "{} connection took longer than {} seconds.".format(
            profile_name, settings["timeout_seconds"]
        )

    except ssl.SSLCertVerificationError as error:  # handshake worked but the certificate was rejected
        observation["connection_status"] = "failed"
        observation["certificate_validated_by_default_context"] = False  # here i KNOW validation failed, so False not None
        observation["error_type"] = "{}_certificate_error".format(profile_name)
        observation["error_message"] = str(error)

    except ssl.SSLError as error:  # tls level refusal, like the server rejecting my version or cipher offer
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_tls_error".format(profile_name)
        observation["error_message"] = str(error)  # keep the real openssl message, it says WHO refused and why

    except OSError as error:  # network level problem, connection refused, no route, etc
        observation["connection_status"] = "failed"
        observation["error_type"] = "{}_network_error".format(profile_name)
        observation["error_message"] = str(error)

    return observation


# go through every profile in the menu, one fresh connection at a time, and collect the results
# this list becomes client_profile_observations in the raw json for this domain
def run_client_profile_checks(domain, ip_address, settings):
    observations = []

    for profile_definition in CLIENT_PROFILES:  # the menu lives in scan_settings.py
        observation = run_client_profile_check(domain, ip_address, settings, profile_definition)
        observations.append(observation)  # one entry per profile, failed ones included

    return observations
