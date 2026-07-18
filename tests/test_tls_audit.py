# small tests for the pure functions, no network needed
# these check the logic that turns evidence into labels, and a few helpers
# run with: python -m pytest tests/  (from the project root)
import json
import os
import socket
import sys

# add the project root to the path so i can import my files from inside the tests folder
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tls_audit
import analyse_results
import classify_results
import observation_helpers
import profile_checks
import scan_settings
import validate_scanner


# --- analyse_results helpers ---

# true/false/None should become the text i want in the csv
def test_make_csv_value_turns_none_into_null():
    assert analyse_results.make_csv_value(None) == "null"
    assert analyse_results.make_csv_value(True) == "true"
    assert analyse_results.make_csv_value(False) == "false"
    assert analyse_results.make_csv_value("TLSv1.2") == "TLSv1.2"


# control characters from a binary server response must not break the csv reader
def test_make_csv_safe_turns_control_characters_into_visible_text():
    assert analyse_results.make_csv_safe("before\x00\x12after") == "before\\x00\\x12after"
    assert analyse_results.make_csv_safe(200) == 200


# the errors list should get squashed into two joined strings
def test_combine_errors_joins_with_pipe():
    errors = [
        {"error_type": "timeout_error", "error_message": "too slow"},
        {"error_type": "tls_error", "error_message": "bad handshake"},
    ]
    types, messages = analyse_results.combine_errors(errors)
    assert types == "timeout_error | tls_error"
    assert messages == "too slow | bad handshake"


# no errors should give two empty strings, not crash
def test_combine_errors_empty_list():
    types, messages = analyse_results.combine_errors([])
    assert types == ""
    assert messages == ""


# schema version 1 raw files still become a usable row with the new columns left unknown
def test_create_summary_row_keeps_old_raw_results_readable():
    row = analyse_results.create_summary_row({
        "domain": "old.example",
        "connection_observation": {"status": "success", "ip_address": "192.0.2.1"},
        "tls_observation": {},
        "certificate_observation": {},
        "https_observation": {
            "hsts_present": True,
            "hsts_header": "max-age=100",
            "redirect_observed": False,
            "redirect_location": "",
        },
        "errors": [],
    })
    assert row["result_schema_version"] == 1
    assert row["initial_https_hsts_present"] == "true"
    assert row["http_redirects_to_https"] == "null"
    assert row["final_https_hsts_present"] == "null"
    classified_row = classify_results.create_classified_row(row)
    assert classified_row["hsts_status"] == "aligned"


# --- observation_helpers: real http redirect + final hsts logic ---

def make_web_test_settings(maximum_redirects=5):
    return {
        "http_port": 80,
        "maximum_redirects": maximum_redirects,
        "timeout_seconds": 10,
        "web_request_method": "HEAD",
    }


# follow http -> https -> relative https, then use hsts from the final reply only
def test_http_redirect_observation_follows_chain_and_finds_final_hsts():
    responses = {
        "http://example.com/": {
            "status_code": 301,
            "location": "https://example.com/start",
            "hsts_present": None,
            "hsts_header": "",
        },
        "https://example.com/start": {
            "status_code": 302,
            "location": "/home",
            "hsts_present": False,
            "hsts_header": "",
        },
        "https://example.com/home": {
            "status_code": 200,
            "location": "",
            "hsts_present": True,
            "hsts_header": "max-age=31536000",
        },
    }

    def fake_request(url, settings):
        return responses[url]

    observation = observation_helpers.get_http_redirect_observation(
        "example.com", make_web_test_settings(), fake_request
    )
    assert observation["http_status_code"] == 301
    assert observation["http_redirect_observed"] is True
    assert observation["http_redirects_to_https"] is True
    assert observation["redirect_hop_count"] == 2
    assert observation["final_url"] == "https://example.com/home"
    assert observation["final_status_code"] == 200
    assert observation["final_https_hsts_present"] is True
    assert observation["final_https_hsts_header"] == "max-age=31536000"
    assert len(observation["redirect_chain"]) == 3


# a valid port-80 reply with no redirect is a confirmed no-upgrade result
def test_http_redirect_observation_records_no_redirect():
    def fake_request(url, settings):
        return {"status_code": 200, "location": "", "hsts_present": None, "hsts_header": ""}

    observation = observation_helpers.get_http_redirect_observation(
        "example.com", make_web_test_settings(), fake_request
    )
    assert observation["http_redirect_observed"] is False
    assert observation["http_redirects_to_https"] is False
    assert observation["redirect_hop_count"] == 0
    assert observation["final_https_hsts_present"] is None


# an https final reply without the header is a real false hsts result, not unknown
def test_http_redirect_observation_records_missing_final_hsts():
    responses = {
        "http://example.com/": {
            "status_code": 301,
            "location": "https://example.com/",
            "hsts_present": None,
            "hsts_header": "",
        },
        "https://example.com/": {
            "status_code": 200,
            "location": "",
            "hsts_present": False,
            "hsts_header": "",
        },
    }

    def fake_request(url, settings):
        return responses[url]

    observation = observation_helpers.get_http_redirect_observation(
        "example.com", make_web_test_settings(), fake_request
    )
    assert observation["http_redirects_to_https"] is True
    assert observation["final_https_hsts_present"] is False


# timeout gives unknown evidence and keeps the exact reason
def test_http_redirect_observation_keeps_timeout_unknown():
    def fake_request(url, settings):
        raise socket.timeout("too slow")

    observation = observation_helpers.get_http_redirect_observation(
        "example.com", make_web_test_settings(), fake_request
    )
    assert observation["http_redirect_observed"] is None
    assert observation["http_redirects_to_https"] is None
    assert observation["error_type"] == "http_redirect_timeout_error"


# loops stop safely instead of running forever
def test_http_redirect_observation_stops_loop():
    responses = {
        "http://example.com/": {
            "status_code": 301,
            "location": "/again",
            "hsts_present": None,
            "hsts_header": "",
        },
        "http://example.com/again": {
            "status_code": 301,
            "location": "/",
            "hsts_present": None,
            "hsts_header": "",
        },
    }

    def fake_request(url, settings):
        return responses[url]

    observation = observation_helpers.get_http_redirect_observation(
        "example.com", make_web_test_settings(), fake_request
    )
    assert observation["http_redirects_to_https"] is None
    assert observation["error_type"] == "http_redirect_loop_error"


# the fixed redirect limit also returns unknown instead of guessing the final destination
def test_http_redirect_observation_stops_at_limit():
    responses = {
        "http://example.com/": {
            "status_code": 301,
            "location": "/one",
            "hsts_present": None,
            "hsts_header": "",
        },
        "http://example.com/one": {
            "status_code": 301,
            "location": "/two",
            "hsts_present": None,
            "hsts_header": "",
        },
    }

    def fake_request(url, settings):
        return responses[url]

    observation = observation_helpers.get_http_redirect_observation(
        "example.com", make_web_test_settings(maximum_redirects=1), fake_request
    )
    assert observation["http_redirects_to_https"] is None
    assert observation["redirect_hop_count"] == 1
    assert observation["error_type"] == "http_redirect_limit_error"


# --- validate_scanner: known-answer checks ---

# an expected failure only passes when the exact failure reason also matches
def test_validation_accepts_the_expected_tls_error():
    case = {
        "expect_status": "failed",
        "expect_error_type": "tls_1_2_only_tls_error",
    }
    observation = {
        "connection_status": "failed",
        "error_type": "tls_1_2_only_tls_error",
    }
    assert validate_scanner.check_validation_expectations(case, observation) == []


# a network failure must not accidentally pass a case that expects a tls refusal
def test_validation_rejects_network_error_when_tls_error_is_expected():
    case = {
        "expect_status": "failed",
        "expect_error_type": "tls_1_2_only_tls_error",
    }
    observation = {
        "connection_status": "failed",
        "error_type": "tls_1_2_only_network_error",
    }
    problems = validate_scanner.check_validation_expectations(case, observation)
    assert len(problems) == 1
    assert "error_type" in problems[0]


# a timeout must not pass a case that is meant to prove certificate checking works
def test_validation_rejects_timeout_when_certificate_error_is_expected():
    case = {
        "expect_status": "failed",
        "expect_error_type": "default_client_certificate_error",
        "expect_cert_valid": False,
    }
    observation = {
        "connection_status": "failed",
        "error_type": "default_client_timeout_error",
        "certificate_validated_by_default_context": False,
    }
    problems = validate_scanner.check_validation_expectations(case, observation)
    assert len(problems) == 1
    assert "error_type" in problems[0]


# the whole validation run is invalid if avast appears in any certificate issuer
def test_validation_detects_avast_interception():
    rows = [
        {"certificate_issuer": "organizationName=Avast Web/Mail Shield"},
        {"certificate_issuer": "organizationName=Example CA"},
    ]
    assert validate_scanner.avast_intercepted(rows) is True


def test_validation_allows_a_run_without_avast_interception():
    rows = [
        {"certificate_issuer": "organizationName=Example CA"},
        {"certificate_issuer": ""},
    ]
    assert validate_scanner.avast_intercepted(rows) is False


# web validation also checks exact booleans instead of accepting any completed request
def test_web_validation_checks_redirect_and_hsts_values():
    case = {
        "expect_redirects_to_https": True,
        "expect_final_hsts": True,
    }
    observation = {
        "http_redirects_to_https": True,
        "final_https_hsts_present": False,
        "error_type": "",
    }
    problems = validate_scanner.check_web_validation_expectations(case, observation)
    assert len(problems) == 1
    assert "final_hsts" in problems[0]


# --- classify_results: reading text back into booleans ---

def test_read_true_false_null():
    assert classify_results.read_true_false_null("true") is True
    assert classify_results.read_true_false_null("false") is False
    assert classify_results.read_true_false_null("TRUE") is True  # excel may change the capital letters
    assert classify_results.read_true_false_null("FALSE") is False
    assert classify_results.read_true_false_null("null") is None
    assert classify_results.read_true_false_null("") is None  # anything weird = unknown


# --- classify_results: cipher rule ---

# famous broken ciphers must be flagged not_aligned
def test_classify_cipher_flags_weak():
    assert classify_results.classify_cipher("ECDHE-RSA-RC4-SHA") == "not_aligned"
    assert classify_results.classify_cipher("DES-CBC3-SHA") == "not_aligned"  # 3DES


# modern ciphers should be aligned
def test_classify_cipher_accepts_modern():
    assert classify_results.classify_cipher("ECDHE-RSA-AES128-GCM-SHA256") == "aligned"
    assert classify_results.classify_cipher("ECDHE-RSA-CHACHA20-POLY1305") == "aligned"


# empty cipher = unknown, not a fail
def test_classify_cipher_empty_is_unknown():
    assert classify_results.classify_cipher("") == "unknown"


# cipher profiles describe acceptance, refusal, or unknown without calling support a compliance rule
def test_classify_offer_outcome():
    assert classify_results.classify_offer_outcome("success", "") == "accepted"
    assert classify_results.classify_offer_outcome(
        "failed", "tls_1_2_chacha20_tls_error"
    ) == "refused_at_tls_layer"
    assert classify_results.classify_offer_outcome(
        "failed", "tls_1_2_chacha20_network_error"
    ) == "unknown"


def test_create_cipher_offer_outcomes_by_domain():
    outcomes = classify_results.create_cipher_offer_outcomes_by_domain([
        {
            "domain": "example.com",
            "profile_name": "tls_1_2_aes_gcm",
            "connection_status": "success",
            "error_type": "",
        },
        {
            "domain": "example.com",
            "profile_name": "tls_1_2_chacha20",
            "connection_status": "failed",
            "error_type": "tls_1_2_chacha20_tls_error",
        },
    ])
    assert outcomes["example.com"]["aes_gcm_offer_outcome"] == "accepted"
    assert outcomes["example.com"]["chacha20_offer_outcome"] == "refused_at_tls_layer"


# --- classify_results: tls version rule ---

def test_classify_tls_versions():
    # both unknown -> unknown
    assert classify_results.classify_tls_versions(None, None) == "unknown"
    # 1.3 works -> aligned
    assert classify_results.classify_tls_versions(True, True) == "aligned"
    # only 1.2 works -> partly
    assert classify_results.classify_tls_versions(True, False) == "partly_aligned"
    # neither works -> not aligned
    assert classify_results.classify_tls_versions(False, False) == "not_aligned"


# --- classify_results: profile version rule (used for the downgrade check) ---

def test_classify_profile_tls_version():
    assert classify_results.classify_profile_tls_version("TLSv1.3") == "aligned"
    assert classify_results.classify_profile_tls_version("TLSv1.2") == "partly_aligned"
    assert classify_results.classify_profile_tls_version("TLSv1") == "not_aligned"  # legacy tls 1.0
    assert classify_results.classify_profile_tls_version("") == "unknown"


# a normal failed profile must NOT be graded as bad, it should be unknown
def test_failed_normal_profile_is_unknown_not_bad():
    status = classify_results.classify_profile_overall(
        "tls_1_3_only", "failed", "tls_1_3_only_timeout", "unknown", "unknown", "unknown"
    )
    assert status == "unknown"


# if a legacy-only profile completes, the server accepted outdated TLS
def test_legacy_profile_success_is_not_aligned():
    status = classify_results.classify_profile_overall(
        "tls_1_0_only", "success", "", "not_aligned", "aligned", "aligned"
    )
    assert status == "not_aligned"


# if the server refuses legacy TLS during TLS negotiation, that is the desired outcome
def test_legacy_profile_tls_refusal_is_aligned():
    status = classify_results.classify_profile_overall(
        "tls_1_1_only", "failed", "tls_1_1_only_tls_error", "unknown", "unknown", "unknown"
    )
    assert status == "aligned"


# if my local OpenSSL cannot offer old TLS, it says nothing about the server
def test_legacy_profile_local_setup_error_is_unknown():
    status = classify_results.classify_profile_overall(
        "tls_1_0_only", "not_testable_locally", "tls_1_0_only_local_setup_error", "unknown", "unknown", "unknown"
    )
    assert status == "unknown"


# network/timeout/certificate failures are not proof that legacy TLS was refused
def test_legacy_profile_timeout_is_unknown():
    status = classify_results.classify_profile_overall(
        "tls_1_1_only", "failed", "tls_1_1_only_timeout", "unknown", "unknown", "unknown"
    )
    assert status == "unknown"


def test_create_profile_classified_row_marks_legacy_tls_refusal_aligned():
    row = classify_results.create_profile_classified_row({
        "domain": "example.com",
        "profile_name": "tls_1_0_only",
        "connection_status": "failed",
        "negotiated_tls_version": "",
        "negotiated_cipher_name": "",
        "certificate_validated_by_default_context": "null",
        "hostname_validated": "null",
        "error_type": "tls_1_0_only_tls_error",
    })
    assert row["profile_overall_status"] == "aligned"


# --- classify_results: one legacy tls label per domain ---

# even one completed legacy handshake proves the domain accepts old tls
def test_domain_legacy_status_marks_any_success_not_aligned():
    rows = [
        {"profile_name": "tls_1_0_only", "connection_status": "success", "error_type": ""},
        {"profile_name": "tls_1_1_only", "connection_status": "failed", "error_type": "tls_1_1_only_tls_error"},
    ]
    assert classify_results.classify_domain_legacy_tls(rows) == "not_aligned"


# tls 1.1 acceptance also proves legacy support even when tls 1.0 is refused
def test_domain_legacy_status_marks_tls_1_1_success_not_aligned():
    rows = [
        {"profile_name": "tls_1_0_only", "connection_status": "failed", "error_type": "tls_1_0_only_tls_error"},
        {"profile_name": "tls_1_1_only", "connection_status": "success", "error_type": ""},
    ]
    assert classify_results.classify_domain_legacy_tls(rows) == "not_aligned"


# both old versions must have a clear tls-layer refusal before the domain is aligned
def test_domain_legacy_status_needs_both_tls_refusals_for_aligned():
    rows = [
        {"profile_name": "tls_1_0_only", "connection_status": "failed", "error_type": "tls_1_0_only_tls_error"},
        {"profile_name": "tls_1_1_only", "connection_status": "failed", "error_type": "tls_1_1_only_tls_error"},
    ]
    assert classify_results.classify_domain_legacy_tls(rows) == "aligned"


# a network failure does not prove that the server refused old tls
def test_domain_legacy_status_keeps_network_failure_unknown():
    rows = [
        {"profile_name": "tls_1_0_only", "connection_status": "failed", "error_type": "tls_1_0_only_tls_error"},
        {"profile_name": "tls_1_1_only", "connection_status": "failed", "error_type": "tls_1_1_only_network_error"},
    ]
    assert classify_results.classify_domain_legacy_tls(rows) == "unknown"


# missing one old-version test also stays unknown rather than guessing
def test_domain_legacy_status_is_unknown_when_one_profile_is_missing():
    rows = [
        {"profile_name": "tls_1_0_only", "connection_status": "failed", "error_type": "tls_1_0_only_tls_error"},
    ]
    assert classify_results.classify_domain_legacy_tls(rows) == "unknown"


# the domain row must show baseline and legacy results in separate columns
def test_domain_classified_row_keeps_baseline_and_legacy_separate():
    summary_row = {
        "domain": "example.com",
        "status": "success",
        "tls_1_2_supported": "true",
        "tls_1_3_supported": "true",
        "negotiated_cipher_name": "TLS_AES_256_GCM_SHA384",
        "certificate_validated_by_default_context": "true",
        "hostname_validated": "true",
        "hsts_present": "true",
        "redirect_observed": "null",
        "redirect_location": "",
    }
    row = classify_results.create_classified_row(summary_row, "not_aligned")
    assert row["baseline_overall_status"] == "aligned"
    assert row["legacy_tls_status"] == "not_aligned"


# hsts and port-80 redirect stay separate from the baseline tls result
def test_domain_classified_row_uses_new_web_fields_separately():
    summary_row = {
        "domain": "example.com",
        "result_schema_version": "2",
        "status": "success",
        "tls_1_2_supported": "true",
        "tls_1_3_supported": "true",
        "negotiated_cipher_name": "TLS_AES_256_GCM_SHA384",
        "certificate_validated_by_default_context": "true",
        "hostname_validated": "true",
        "final_https_hsts_present": "null",
        "http_redirects_to_https": "false",
    }
    row = classify_results.create_classified_row(
        summary_row, "aligned", "accepted", "refused_at_tls_layer"
    )
    assert row["baseline_overall_status"] == "aligned"
    assert row["hsts_status"] == "unknown"
    assert row["redirect_status"] == "partly_aligned"
    assert row["aes_gcm_offer_outcome"] == "accepted"
    assert row["chacha20_offer_outcome"] == "refused_at_tls_layer"


# --- profile_checks: the empty observation shape ---

# every field my csv step expects must exist in the empty observation
def test_empty_profile_observation_has_all_fields():
    profile = scan_settings.CLIENT_PROFILES[0]
    obs = profile_checks.create_empty_client_profile_observation(profile)
    expected_fields = [
        "profile_name", "offered_tls_minimum", "offered_tls_maximum", "offered_cipher_group",
        "connection_status", "negotiated_tls_version", "negotiated_cipher_name",
        "negotiated_cipher_bits", "certificate_available", "error_type", "error_message",
    ]
    for field in expected_fields:
        assert field in obs


# the new raw result shape is present before any network request happens
def test_empty_result_has_schema_two_http_observation():
    settings = scan_settings.configure_assessment()
    result = tls_audit.create_empty_result("example.com", settings, {})
    assert result["result_schema_version"] == 2
    assert result["http_observation"]["http_redirects_to_https"] is None
    assert result["http_observation"]["final_https_hsts_present"] is None


# a modern baseline failure must not hide a server that only accepts tls 1.0 or tls 1.1
def test_baseline_tls_error_still_runs_legacy_profiles(monkeypatch):
    settings = scan_settings.configure_assessment()
    version_checks = []
    profile_checks_called = []

    class FakeTcpSocket:
        def __enter__(self):
            return self

        def __exit__(self, exception_type, exception_value, traceback):
            return False

    class FailingBaselineContext:
        def wrap_socket(self, tcp_socket, server_hostname):
            raise tls_audit.ssl.SSLError("modern baseline refused")

    profile_observations = [
        {"profile_name": "tls_1_1_only", "connection_status": "success"},
        {"profile_name": "tls_1_0_only", "connection_status": "success"},
    ]

    def fake_version_check(domain, ip_address, settings, tls_version, version_name):
        version_checks.append(version_name)
        return {
            "supported": None,
            "error_type": "{}_tls_error".format(version_name),
            "error_message": "version refused",
        }

    def fake_profile_checks(domain, ip_address, settings):
        profile_checks_called.append(domain)
        return profile_observations

    monkeypatch.setattr(tls_audit, "resolve_endpoint", lambda domain, port: "192.0.2.1")
    monkeypatch.setattr(
        tls_audit,
        "get_http_redirect_observation",
        lambda domain, settings: observation_helpers.create_empty_http_observation(),
    )
    monkeypatch.setattr(tls_audit.socket, "create_connection", lambda *args, **kwargs: FakeTcpSocket())
    monkeypatch.setattr(tls_audit.ssl, "create_default_context", lambda: FailingBaselineContext())
    monkeypatch.setattr(tls_audit, "check_tls_version", fake_version_check)
    monkeypatch.setattr(tls_audit, "run_client_profile_checks", fake_profile_checks)

    result = tls_audit.run_tls_deployment_assessment("legacy.example", settings, {})

    assert result["connection_observation"]["status"] == "failed"
    assert version_checks == ["tls_1_2", "tls_1_3"]
    assert profile_checks_called == ["legacy.example"]
    assert result["client_profile_observations"] == profile_observations


# --- tls_audit: long run resume ---

# saved json files tell the scanner which domains are already finished
def test_load_resume_state_reads_completed_domains(tmp_path):
    run_information = {
        "sample_file": "data/samples/tranco-sample-10000.csv",
        "pilot_limit": 10000,
    }

    for domain in ("one.example", "two.example"):
        file_path = os.path.join(str(tmp_path), domain + ".json")
        with open(file_path, "w", encoding="utf-8") as json_file:
            json.dump({"domain": domain, "run_information": run_information}, json_file)

    with open(os.path.join(str(tmp_path), "unfinished.json"), "w", encoding="utf-8") as json_file:
        json_file.write("{")

    completed_domains, saved_run_information = tls_audit.load_resume_state(str(tmp_path))

    assert completed_domains == {"one.example", "two.example"}
    assert saved_run_information == run_information


# dont mix results if the sample or domain limit changed between runs
def test_resume_settings_must_match_saved_run():
    settings = scan_settings.configure_assessment()
    saved_run_information = {
        "sample_file": settings["sample_file"],
        "pilot_limit": settings["pilot_limit"],
    }
    assert tls_audit.resume_settings_match(saved_run_information, settings) is True

    saved_run_information["pilot_limit"] = 200
    assert tls_audit.resume_settings_match(saved_run_information, settings) is False


# a resumed run scans only domains that do not already have a saved result
def test_run_pilot_scan_skips_completed_domains(monkeypatch, tmp_path):
    assessed_domains = []

    def fake_assessment(domain, settings, run_information):
        assessed_domains.append(domain)
        return {"domain": domain}

    monkeypatch.setattr(tls_audit, "run_tls_deployment_assessment", fake_assessment)
    monkeypatch.setattr(
        tls_audit,
        "export_raw_result",
        lambda domain, result, run_folder: os.path.join(run_folder, domain + ".json"),
    )
    monkeypatch.setattr(tls_audit.time, "sleep", lambda seconds: None)

    settings = scan_settings.configure_assessment()
    domains = ["one.example", "two.example", "three.example"]
    tls_audit.run_pilot_scan(
        domains,
        settings,
        {},
        str(tmp_path),
        completed_domains={"two.example"},
    )

    assert assessed_domains == ["one.example", "three.example"]


# --- tls_audit: run id counting ---

# next run id should be one higher than the highest existing folder
def test_get_next_run_id(tmp_path):
    os.makedirs(os.path.join(str(tmp_path), "pilot_run_001"))
    os.makedirs(os.path.join(str(tmp_path), "pilot_run_002"))
    assert tls_audit.get_next_run_id(str(tmp_path)) == "pilot_run_003"


# empty folder should start at 001
def test_get_next_run_id_empty(tmp_path):
    assert tls_audit.get_next_run_id(str(tmp_path)) == "pilot_run_001"


# --- tls_audit: the sample reader stops at the limit ---

def test_sample_reader_stops_at_limit(tmp_path):
    csv_path = os.path.join(str(tmp_path), "sample.csv")
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        f.write("rank,domain\n")
        for i in range(10):
            f.write("{},site{}.com\n".format(i, i))
    domains = tls_audit.define_selected_website_sample(csv_path, 5)
    assert len(domains) == 5  # even though the file has 10 rows
