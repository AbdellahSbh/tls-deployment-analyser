# shared certificate, redirect and hsts observation helpers
import http.client
import socket
import ssl
from urllib.parse import urljoin, urlsplit


# flatten python's nested certificate names into readable text
def format_certificate_name(certificate_name):
    name_parts = []

    for name_group in certificate_name:  # each group is one part of the name
        for name_key, name_value in name_group:
            name_parts.append("{}={}".format(name_key, name_value))

    return ", ".join(name_parts)


# read certificate details from an open tls connection
def get_certificate_observation(tls_socket):
    certificate = tls_socket.getpeercert()
    observation = {
        "subject": format_certificate_name(certificate.get("subject", ())),
        "issuer": format_certificate_name(certificate.get("issuer", ())),
        "not_before": certificate.get("notBefore", ""),
        "not_after": certificate.get("notAfter", ""),
    }

    return observation


# inspect the first https response without downloading the page body
def get_https_observation(tls_socket, domain):
    request = "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n".format(domain)
    tls_socket.sendall(request.encode("utf-8"))
    response_bytes = tls_socket.recv(8192)

    # start with everything unknown, only fill in what i can actually prove
    observation = {
        "status_code": None,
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
    observation["status_code"] = status_code
    observation["hsts_present"] = False  # from here i got a real reply, so false means really not there
    observation["redirect_observed"] = False

    if 300 <= status_code < 400:  # 3xx codes mean the server wants to send me somewhere else
        observation["redirect_observed"] = True

    for header_line in response_lines:
        header_name = header_line.lower()

        if header_name.startswith("strict-transport-security:"):
            observation["hsts_present"] = True
            observation["hsts_header"] = header_line.split(":", 1)[1].strip()

        if header_name.startswith("location:"):
            observation["redirect_location"] = header_line.split(":", 1)[1].strip()

    return observation


# missing evidence stays different from a confirmed false result
def create_empty_http_observation():
    return {
        "http_status_code": None,
        "http_redirect_observed": None,
        "http_redirect_location": "",
        "http_redirects_to_https": None,
        "redirect_hop_count": None,
        "final_url": "",
        "final_status_code": None,
        "final_https_hsts_present": None,
        "final_https_hsts_header": "",
        "redirect_chain": [],
        "error_type": "",
        "error_message": "",
    }


def build_initial_http_url(domain, http_port):
    if http_port == 80:
        return "http://{}/".format(domain)

    return "http://{}:{}/".format(domain, http_port)


# request headers for one url; redirect handling stays in the caller
def request_web_headers(url, settings):
    parsed_url = urlsplit(url)
    scheme = parsed_url.scheme.lower()

    if scheme not in ("http", "https"):
        raise ValueError("unsupported url scheme: {}".format(scheme))

    if not parsed_url.hostname:
        raise ValueError("url does not contain a hostname")

    path = parsed_url.path or "/"
    if parsed_url.query:
        path = "{}?{}".format(path, parsed_url.query)

    if scheme == "https":
        connection = http.client.HTTPSConnection(
            parsed_url.hostname,
            port=parsed_url.port,
            timeout=settings["timeout_seconds"],
            context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(
            parsed_url.hostname,
            port=parsed_url.port,
            timeout=settings["timeout_seconds"],
        )

    try:
        connection.request(
            settings["web_request_method"],
            path,
            headers={"Connection": "close"},
        )
        response = connection.getresponse()
        location = response.getheader("Location", "").strip()
        hsts_header = response.getheader("Strict-Transport-Security", "").strip()

        return {
            "status_code": response.status,
            "location": location,
            # browsers only use hsts received over https, ignore the header if an http server sends it
            "hsts_present": bool(hsts_header) if scheme == "https" else None,
            "hsts_header": hsts_header if scheme == "https" else "",
        }
    finally:
        connection.close()


def save_http_observation_error(observation, error_type, error):
    observation["error_type"] = error_type
    observation["error_message"] = str(error)


# begin on port 80 and inspect hsts on the final https reply
# tests replace request_function so this logic can be checked without network access
def get_http_redirect_observation(domain, settings, request_function=None):
    observation = create_empty_http_observation()
    current_url = build_initial_http_url(domain, settings["http_port"])
    visited_urls = set()
    redirects_followed = 0

    if request_function is None:
        request_function = request_web_headers

    while True:
        if current_url in visited_urls:
            observation["http_redirects_to_https"] = None
            save_http_observation_error(
                observation, "http_redirect_loop_error", "redirect chain returned to {}".format(current_url)
            )
            return observation

        visited_urls.add(current_url)
        observation["final_url"] = current_url

        try:
            response = request_function(current_url, settings)
        except socket.timeout as error:
            save_http_observation_error(observation, "http_redirect_timeout_error", error)
            return observation
        except ssl.SSLCertVerificationError as error:
            save_http_observation_error(observation, "http_redirect_certificate_error", error)
            return observation
        except ssl.SSLError as error:
            save_http_observation_error(observation, "http_redirect_tls_error", error)
            return observation
        except http.client.HTTPException as error:
            save_http_observation_error(observation, "http_redirect_response_error", error)
            return observation
        except (OSError, ValueError) as error:
            save_http_observation_error(observation, "http_redirect_network_error", error)
            return observation

        status_code = response["status_code"]
        location = response.get("location", "")
        current_scheme = urlsplit(current_url).scheme.lower()
        is_redirect = 300 <= status_code < 400

        observation["final_status_code"] = status_code
        observation["redirect_chain"].append({
            "url": current_url,
            "status_code": status_code,
            "location": location,
            "hsts_present": response.get("hsts_present"),
            "hsts_header": response.get("hsts_header", ""),
        })

        if len(observation["redirect_chain"]) == 1:
            observation["http_status_code"] = status_code
            observation["http_redirect_observed"] = is_redirect
            observation["http_redirect_location"] = location
            observation["redirect_hop_count"] = 0

        if not is_redirect or not location:
            observation["http_redirects_to_https"] = current_scheme == "https"

            if current_scheme == "https":
                observation["final_https_hsts_present"] = response.get("hsts_present")
                observation["final_https_hsts_header"] = response.get("hsts_header", "")

            return observation

        if redirects_followed == settings["maximum_redirects"]:
            observation["http_redirects_to_https"] = None
            save_http_observation_error(
                observation,
                "http_redirect_limit_error",
                "redirect chain exceeded {} redirects".format(settings["maximum_redirects"]),
            )
            return observation

        next_url = urljoin(current_url, location)
        next_url_parts = urlsplit(next_url)

        if next_url_parts.scheme.lower() not in ("http", "https"):
            observation["http_redirects_to_https"] = False
            return observation

        if next_url_parts.scheme.lower() == "https":
            observation["http_redirects_to_https"] = True
        else:
            observation["http_redirects_to_https"] = None

        redirects_followed = redirects_followed + 1
        observation["redirect_hop_count"] = redirects_followed
        current_url = next_url_parts._replace(fragment="").geturl()
