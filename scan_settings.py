# control panel for the fixed scan settings and client profile definitions
# the other scanner files import from here so the settings stay consistent
import ssl


SAMPLE_FILE = "data/samples/tranco-sample-10000.csv"  # final study sample, tranco ranks 1 to 10000
RAW_RESULTS_FOLDER = "data/raw_results"  # every pilot_run_XXX folder gets created inside here
MAXIMUM_DOMAINS = 10000  # hard limit, matches the final study sample
WAIT_SECONDS = 5  # small pause between websites so i dont hammer anyone
RESULT_SCHEMA_VERSION = 2  # version 2 adds real http redirect + final hsts evidence
HTTP_PORT = 80  # the normal unencrypted web port, used only to observe https upgrading
HTTPS_PORT = 443  # the normal secure front door of every website
TIMEOUT_SECONDS = 10  # dont wait forever on a dead website
MAXIMUM_REDIRECTS = 5  # stop redirect loops and unexpectedly long chains
WEB_REQUEST_METHOD = "HEAD"  # headers are enough, no need to download page bodies

# each client profile uses a fresh connection with a different tls offer
CLIENT_PROFILES = [
    {
        # normal modern client
        "profile_name": "default_client",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.3",
        "offered_cipher_group": "default",
    },
    {
        # newest version offered by itself
        "profile_name": "tls_1_3_only",
        "offered_tls_minimum": "TLSv1.3",
        "offered_tls_maximum": "TLSv1.3",
        "offered_cipher_group": "default",
    },
    {
        # tls 1.2 offered by itself
        "profile_name": "tls_1_2_only",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "default",
    },
    {
        # tls 1.2 restricted to aes-gcm
        "profile_name": "tls_1_2_aes_gcm",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "aes_gcm",
    },
    {
        # tls 1.2 restricted to chacha20
        "profile_name": "tls_1_2_chacha20",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "chacha20",
    },
    # legacy-only offers: success proves old tls is accepted
    {
        "profile_name": "tls_1_1_only",
        "offered_tls_minimum": "TLSv1.1",  # oldest willing to connect
        "offered_tls_maximum": "TLSv1.1",  # newest willing to connect, same = only this version
        "offered_cipher_group": "default",
    },
    {
        "profile_name": "tls_1_0_only",
        "offered_tls_minimum": "TLSv1.0",
        "offered_tls_maximum": "TLSv1.0",
        "offered_cipher_group": "default",
    },
]

# translate the readable profile names into python ssl values
TLS_VERSION_NAME_MAP = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,  # careful, python calls tls 1.0 just "TLSv1" with no number
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

# None keeps the default offer; the other values restrict the tls 1.2 profiles
CIPHER_GROUP_FILTER_MAP = {
    "default": None,
    "aes_gcm": "AESGCM",
    "chacha20": "CHACHA20",
}


# return one settings dictionary for the rest of the scanner
def configure_assessment():
    settings = {
        "sample_file": SAMPLE_FILE,
        "raw_results_folder": RAW_RESULTS_FOLDER,
        "pilot_limit": MAXIMUM_DOMAINS,
        "wait_seconds": WAIT_SECONDS,
        "result_schema_version": RESULT_SCHEMA_VERSION,
        "http_port": HTTP_PORT,
        "https_port": HTTPS_PORT,
        "timeout_seconds": TIMEOUT_SECONDS,
        "maximum_redirects": MAXIMUM_REDIRECTS,
        "web_request_method": WEB_REQUEST_METHOD,
    }

    return settings
