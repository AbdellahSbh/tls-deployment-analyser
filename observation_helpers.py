# small helper functions that read things out of an already-open tls connection
# both the baseline scan (tls_audit.py) and the profile checks (profile_checks.py) use these
# so they live in their own file instead of being copied twice


# turn the certificate's subject/issuer into one readable string
# python gives the names as nested tuples like ((("commonName", "avg.com"),),)
# so i flatten them into normal text like "commonName=avg.com"
def format_certificate_name(certificate_name):
    name_parts = []

    for name_group in certificate_name:  # each group is one part of the name
        for name_key, name_value in name_group:
            name_parts.append("{}={}".format(name_key, name_value))  # like commonName=avg.com

    return ", ".join(name_parts)  # one clean line instead of nested tuples


# grab the certificate details from an already-open tls connection
# reads who the certificate belongs to, who signed it, and the validity dates
def get_certificate_observation(tls_socket):
    certificate = tls_socket.getpeercert()  # the certificate the server sent during the handshake
    observation = {
        "subject": format_certificate_name(certificate.get("subject", ())),  # who the certificate belongs to
        "issuer": format_certificate_name(certificate.get("issuer", ())),  # who signed it, if this says avast the antivirus intercepted the scan
        "not_before": certificate.get("notBefore", ""),  # valid from this date
        "not_after": certificate.get("notAfter", ""),  # expires on this date
    }

    return observation


# send one HEAD request over the open tls connection and check hsts + redirect from the reply
# HEAD means give me only the response headers, i dont download the actual page
def get_https_observation(tls_socket, domain):
    request = "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n".format(domain)
    tls_socket.sendall(request.encode("utf-8"))  # send my one small request
    response_bytes = tls_socket.recv(8192)  # read the first chunk of the reply, headers fit in this size

    # start with everything unknown, only fill in what i can actually prove
    observation = {
        "hsts_present": None,
        "hsts_header": "",
        "redirect_observed": None,
        "redirect_location": "",
    }

    if not response_bytes:  # server closed the connection without saying anything
        return observation

    response = response_bytes.decode("utf-8", errors="ignore")  # bytes to text, ignore weird characters
    response_lines = response.split("\r\n")  # http headers are separated by \r\n
    status_line = response_lines[0]  # first line is like "HTTP/1.1 301 Moved Permanently"
    status_parts = status_line.split(" ")

    if len(status_parts) <= 1 or not status_parts[1].isdigit():  # not a normal http status line, cant trust this reply
        return observation

    status_code = int(status_parts[1])  # the 301 / 200 / whatever number
    observation["hsts_present"] = False  # from here i got a real reply, so false means really not there
    observation["redirect_observed"] = False

    if 300 <= status_code < 400:  # 3xx codes mean the server wants to send me somewhere else
        observation["redirect_observed"] = True

    # go through every header line and pick out the two i care about
    for header_line in response_lines:
        header_name = header_line.lower()  # headers are case insensitive so i compare in lowercase

        if header_name.startswith("strict-transport-security:"):  # the hsts header
            observation["hsts_present"] = True
            observation["hsts_header"] = header_line.split(":", 1)[1].strip()  # keep the value part after the :

        if header_name.startswith("location:"):  # where the redirect points to
            observation["redirect_location"] = header_line.split(":", 1)[1].strip()

    return observation
