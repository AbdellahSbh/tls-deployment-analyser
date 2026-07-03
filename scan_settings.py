# this file is my control panel, all the fixed settings and the client profile menu live here
# every other file imports from here so there is only ONE place to change a setting
# if i want to add a new profile later i just add a new dict to CLIENT_PROFILES and thats it
import ssl


SAMPLE_FILE = "data/samples/tranco-practice-5.csv"  # my 5 practice websites from tranco
RAW_RESULTS_FOLDER = "data/raw_results"  # every pilot_run_XXX folder gets created inside here
MAXIMUM_DOMAINS = 5  # hard limit, even if the csv had 500 rows i still stop at 5
WAIT_SECONDS = 5  # small pause between websites so i dont hammer anyone
HTTPS_PORT = 443  # the normal secure front door of every website
TIMEOUT_SECONDS = 10  # dont wait forever on a dead website

# the menu of client profiles, each one is a separate fresh connection with a different offer
# the scanner pretends to be a different kind of client each time and records what the server does
CLIENT_PROFILES = [
    {
        # normal modern client, closest to what a real browser offers
        "profile_name": "default_client",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.3",
        "offered_cipher_group": "default",
    },
    {
        # can the server speak the newest version if i give it no other choice
        "profile_name": "tls_1_3_only",
        "offered_tls_minimum": "TLSv1.3",
        "offered_tls_maximum": "TLSv1.3",
        "offered_cipher_group": "default",
    },
    {
        # does the server still accept an older 1.2 client, most sites should say yes
        "profile_name": "tls_1_2_only",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "default",
    },
    {
        # same as tls_1_2_only but i also restrict the encryption recipe to aes-gcm only
        "profile_name": "tls_1_2_aes_gcm",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "aes_gcm",
    },
    {
        # same but chacha20 recipes only, some servers dont support this family at all
        "profile_name": "tls_1_2_chacha20",
        "offered_tls_minimum": "TLSv1.2",
        "offered_tls_maximum": "TLSv1.2",
        "offered_cipher_group": "chacha20",
    },
    # these last two are the downgrade check 
    # pretend to be an old client that can ONLY speak an outdated version
    # if the server accepts me = it still allows legacy tls (bad, rfc 8996 banned these)
    # if the server refuses me = it does not downgrade (good)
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

# turns the text version name from a profile into the real ssl.TLSVersion value python understands
# keep readable names like "TLSv1.0" in profiles and json, this map translates them for the ssl module
TLS_VERSION_NAME_MAP = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,  # careful, python calls tls 1.0 just "TLSv1" with no number
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}

# turns a cipher group name into the openssl filter string
# None means dont restrict anything, the other two are openssl keywords for whole cipher families
CIPHER_GROUP_FILTER_MAP = {
    "default": None,
    "aes_gcm": "AESGCM",
    "chacha20": "CHACHA20",
}


# put all the basic scan settings into one dictionary so every function reads from the same place
# if change a constant on top of this file, every part of the scanner sees the new value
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
