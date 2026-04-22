import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None



URL_PATTERN = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
AUTH_RESULT_PATTERN = re.compile(r"\b(spf|dkim|dmarc)=([a-zA-Z0-9_-]+)")
AUTH_DOMAIN_PATTERNS = {
    "spf": re.compile(r"\bsmtp\.mailfrom=([^\s;]+)", re.IGNORECASE),
    "dkim": re.compile(r"\bheader\.d=([^\s;]+)", re.IGNORECASE),
    "dmarc": re.compile(r"\bheader\.from=([^\s;]+)", re.IGNORECASE),
}


class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.sources = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "a" and attributes.get("href"):
            self.links.append((attributes["href"], "html_href", None))
        if attributes.get("src"):
            self.sources.append((attributes["src"], "html_src", tag))


def sanitize_text(value):
    if value is None:
        return None
    return str(value).encode("utf-8", errors="replace").decode("utf-8")


def sanitize_for_json(value):
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, list):
        return [sanitize_for_json(item) for item in value]
    if isinstance(value, dict):
        return {sanitize_for_json(key): sanitize_for_json(item) for key, item in value.items()}
    return value


def clean_value(value):
    if value is None:
        return None
    text = sanitize_text(value).strip()
    return text or None


def header_values(message, name):
    try:
        return [clean_value(value) for value in message.get_all(name, []) if clean_value(value)]
    except Exception:
        values = []
        for header_name, header_value in message.raw_items():
            if header_name.lower() == name.lower():
                cleaned = clean_value(header_value)
                if cleaned:
                    values.append(cleaned)
        return values


def raw_header_lookup(message):
    headers = {}
    for name, value in message.raw_items():
        headers.setdefault(name.lower(), []).append(clean_value(value))
    return headers


def get_header_value(message, name, raw_headers=None):
    try:
        return clean_value(message.get(name))
    except Exception:
        if raw_headers is None:
            raw_headers = raw_header_lookup(message)
        values = raw_headers.get(name.lower(), [])
        return values[0] if values else None


def get_header_values(message, name, raw_headers=None):
    try:
        return [clean_value(value) for value in message.get_all(name, []) if clean_value(value)]
    except Exception:
        if raw_headers is None:
            raw_headers = raw_header_lookup(message)
        return [value for value in raw_headers.get(name.lower(), []) if value]


def parse_addresses(header_value):
    if not header_value:
        return []

    addresses = []
    for display_name, email_address in getaddresses([header_value]):
        email_address = clean_value(email_address)
        display_name = clean_value(display_name)
        domain = None
        local_part = None

        if email_address and "@" in email_address:
            local_part, domain = email_address.rsplit("@", 1)
            domain = domain.lower()

        addresses.append(
            {
                "name": display_name,
                "email": email_address,
                "local_part": local_part,
                "domain": domain,
            }
        )

    return addresses


def decode_part_content(part):
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
        return str(content)
    except Exception:
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = part.get_payload()
            if isinstance(payload, list):
                return None
            if isinstance(payload, str):
                return payload
            return None

        for charset in filter(None, [part.get_content_charset(), "utf-8", "latin-1"]):
            try:
                return payload.decode(charset, errors="replace")
            except (LookupError, UnicodeDecodeError):
                continue

        return payload.decode("utf-8", errors="replace")


def extract_urls_from_text(text):
    if not text:
        return []
    return URL_PATTERN.findall(text)


def normalize_url(url):
    url = clean_value(url)
    if not url:
        return None
    return url.rstrip(".,);]>")


def build_url_entry(url, source, label=None):
    normalized = normalize_url(url)
    if not normalized:
        return None

    parsed = urlparse(normalized)
    if not parsed.scheme or not parsed.netloc:
        return None

    return {
        "url": normalized,
        "source": source,
        "label": clean_value(label),
        "domain": parsed.netloc.lower(),
        "path": parsed.path or None,
    }


def extract_urls_from_html(html_body):
    if not html_body:
        return []

    extracted = []

    if BeautifulSoup is not None:
        soup = BeautifulSoup(html_body, "html.parser")

        for tag in soup.find_all("a", href=True):
            extracted.append((tag.get("href"), "html_href", tag.get_text(" ", strip=True)))

        for tag in soup.find_all(src=True):
            extracted.append((tag.get("src"), "html_src", tag.name))

        return extracted

    parser = LinkExtractor()
    try:
        parser.feed(html_body)
    except Exception:
        return []

    return parser.links + parser.sources


def parse_authentication(message):
    auth = {
        "spf": {"result": None, "domain": None, "source_headers": []},
        "dkim": {"result": None, "domain": None, "source_headers": []},
        "dmarc": {"result": None, "domain": None, "source_headers": []},
        "authentication_results": header_values(message, "Authentication-Results"),
        "received_spf": header_values(message, "Received-SPF"),
    }

    source_texts = []
    source_texts.extend(auth["authentication_results"])
    source_texts.extend(auth["received_spf"])

    for source_text in source_texts:
        lower_text = source_text.lower()
        matched_types = set()

        for auth_type, result in AUTH_RESULT_PATTERN.findall(lower_text):
            matched_types.add(auth_type)
            auth[auth_type]["result"] = result.lower()
            auth[auth_type]["source_headers"].append(source_text)

            domain_match = AUTH_DOMAIN_PATTERNS[auth_type].search(source_text)
            if domain_match and not auth[auth_type]["domain"]:
                auth[auth_type]["domain"] = domain_match.group(1).strip("<>").lower()

        if "received-spf" in lower_text or lower_text.startswith("pass") or "spf=" in lower_text:
            if "spf" not in matched_types and auth["spf"]["result"] is None:
                first_token = lower_text.split(None, 1)[0] if lower_text.split(None, 1) else ""
                if first_token in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
                    auth["spf"]["result"] = first_token
                    auth["spf"]["source_headers"].append(source_text)

                domain_match = AUTH_DOMAIN_PATTERNS["spf"].search(source_text)
                if domain_match and not auth["spf"]["domain"]:
                    auth["spf"]["domain"] = domain_match.group(1).strip("<>").lower()

    return auth


def is_attachment_part(part):
    disposition = (part.get_content_disposition() or "").lower()
    filename = clean_value(part.get_filename())
    content_id = clean_value(part.get("Content-ID"))
    content_type = part.get_content_type()

    if disposition == "attachment":
        return True
    if filename and disposition in {"attachment", "inline", ""}:
        return True
    if content_id and not content_type.startswith("text/"):
        return True
    return False


def attachment_metadata(part):
    payload = part.get_payload(decode=True) or b""
    filename = clean_value(part.get_filename())

    return {
        "filename": filename,
        "content_type": part.get_content_type(),
        "content_disposition": clean_value(part.get_content_disposition()),
        "content_id": clean_value(part.get("Content-ID")),
        "size_bytes": len(payload) if payload else None,
        "charset": clean_value(part.get_content_charset()),
    }


def parse_eml(file_path):
    file_path = Path(file_path)

    with file_path.open("rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    raw_header_pairs = [{"name": name, "value": clean_value(value)} for name, value in message.raw_items()]
    raw_headers = raw_header_lookup(message)

    text_parts = []
    html_parts = []
    body_parts = []
    attachments = []
    url_entries = []
    warnings = []

    parts = list(message.walk()) if message.is_multipart() else [message]

    for part in parts:
        if part.is_multipart():
            continue

        content_type = part.get_content_type()

        if is_attachment_part(part):
            attachments.append(attachment_metadata(part))
            continue

        decoded_content = decode_part_content(part)
        if decoded_content is None:
            warnings.append(f"Could not decode part with content type {content_type}")
            continue

        decoded_content = decoded_content.strip()
        if not decoded_content:
            continue

        part_info = {
            "content_type": content_type,
            "charset": clean_value(part.get_content_charset()),
            "content_disposition": clean_value(part.get_content_disposition()),
            "content_transfer_encoding": clean_value(part.get("Content-Transfer-Encoding")),
        }

        if content_type == "text/plain":
            text_parts.append(decoded_content)
            body_parts.append({"kind": "text", "content": decoded_content, **part_info})
        elif content_type == "text/html":
            html_parts.append(decoded_content)
            body_parts.append({"kind": "html", "content": decoded_content, **part_info})

    text_body = "\n\n".join(text_parts).strip() or None
    html_body = "\n\n".join(html_parts).strip() or None

    seen_urls = set()

    for url in extract_urls_from_text(text_body):
        entry = build_url_entry(url, "text")
        if entry and entry["url"] not in seen_urls:
            seen_urls.add(entry["url"])
            url_entries.append(entry)

    if html_body:
        for url, source, label in extract_urls_from_html(html_body):
            entry = build_url_entry(url, source, label)
            if entry and entry["url"] not in seen_urls:
                seen_urls.add(entry["url"])
                url_entries.append(entry)

    from_header = get_header_value(message, "From", raw_headers)
    to_header = get_header_value(message, "To", raw_headers)
    cc_header = get_header_value(message, "Cc", raw_headers)
    bcc_header = get_header_value(message, "Bcc", raw_headers)
    reply_to_header = get_header_value(message, "Reply-To", raw_headers)
    return_path_header = get_header_value(message, "Return-Path", raw_headers)

    headers = {
        "from": from_header,
        "to": to_header,
        "cc": cc_header,
        "bcc": bcc_header,
        "subject": get_header_value(message, "Subject", raw_headers),
        "date": get_header_value(message, "Date", raw_headers),
        "reply_to": reply_to_header,
        "return_path": return_path_header,
        "message_id": get_header_value(message, "Message-ID", raw_headers),
        "received": get_header_values(message, "Received", raw_headers),
        "authentication_results": get_header_values(message, "Authentication-Results", raw_headers),
        "received_spf": get_header_values(message, "Received-SPF", raw_headers),
        "delivered_to": get_header_values(message, "Delivered-To", raw_headers),
        "raw": raw_header_pairs,
    }

    authentication = parse_authentication(message)

    result = {
        "metadata": {
            "source_file": str(file_path),
            "parser_version": "2.0",
            "warnings": warnings,
        },
        "headers": headers,
        "addresses": {
            "from": parse_addresses(from_header),
            "to": parse_addresses(to_header),
            "cc": parse_addresses(cc_header),
            "bcc": parse_addresses(bcc_header),
            "reply_to": parse_addresses(reply_to_header),
            "return_path": parse_addresses(return_path_header),
        },
        "authentication": authentication,
        "bodies": {
            "text": text_body,
            "html": html_body,
            "parts": body_parts,
        },
        "urls": url_entries,
        "attachments": attachments,
        "forwarding_hints": {
            "subject_prefixes": [
                prefix
                for prefix in ["fw:", "fwd:", "tr:"]
                if (headers["subject"] or "").lower().startswith(prefix)
            ],
            "contains_forwarded_marker": bool(
                text_body
                and (
                    "forwarded message" in text_body.lower()
                    or "original message" in text_body.lower()
                )
            ),
        },
        "raw_summary": {
            "is_multipart": message.is_multipart(),
            "content_type": message.get_content_type(),
        },
        # Backwards-compatible shortcuts for earlier callers.
        "from": from_header,
        "to": to_header,
        "subject": headers["subject"],
        "date": headers["date"],
        "reply_to": reply_to_header,
        "return_path": return_path_header,
        "message_id": headers["message_id"],
        "spf": authentication["spf"]["result"],
        "dkim": authentication["dkim"]["result"],
        "dmarc": authentication["dmarc"]["result"],
        "text_body": text_body,
        "html_body": html_body,
        "attachments_legacy": attachments,
        "urls_legacy": [entry["url"] for entry in url_entries],
    }

    return sanitize_for_json(result)


def collect_input_files(input_path):
    if input_path.is_file():
        return [input_path], input_path.parent

    if input_path.is_dir():
        ignored_names = {".ds_store"}
        ignored_suffixes = {".json"}
        files = sorted(
            path
            for path in input_path.rglob("*")
            if path.is_file()
            and path.name.lower() not in ignored_names
            and path.suffix.lower() not in ignored_suffixes
        )
        return files, input_path

    raise FileNotFoundError(f"Input path does not exist: {input_path}")


def write_parsed_email(parsed_email, input_file, base_input_path, output_root):
    output_root.mkdir(parents=True, exist_ok=True)

    if base_input_path.is_dir():
        relative_parts = list(input_file.relative_to(base_input_path).parts)
        stem = Path(relative_parts[-1]).stem
        path_prefix = "_".join(part.replace(" ", "_") for part in relative_parts[:-1])
        file_prefix = f"{path_prefix}_{stem}" if path_prefix else stem
    else:
        parent_name = input_file.parent.name.replace(" ", "_")
        file_prefix = f"{parent_name}_{input_file.stem}" if parent_name else input_file.stem

    output_path = output_root / f"{file_prefix}-parsed.json"
    with output_path.open("w", encoding="utf-8") as output_file:
        json.dump(parsed_email, output_file, indent=2, ensure_ascii=False)

    return output_path


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python email_parser.py <path_to_eml_or_directory>")
        sys.exit(1)

    input_path = Path(sys.argv[1])
    output_root = Path("parsed") / input_path.name if input_path.is_dir() else Path("parsed")

    try:
        input_files, base_input_path = collect_input_files(input_path)
    except (FileNotFoundError, ValueError) as error:
        print(error)
        sys.exit(1)

    if not input_files:
        print(f"No .eml files found in {input_path}")
        sys.exit(1)

    failures = []

    for eml_file in input_files:
        try:
            parsed_email = parse_eml(eml_file)
            output_path = write_parsed_email(parsed_email, eml_file, base_input_path, output_root)
            print(f"Parsed email written to {output_path}")
        except Exception as error:
            failures.append((eml_file, error))
            print(f"Failed to parse {eml_file}: {error}", file=sys.stderr)

    if failures:
        print(f"Completed with {len(failures)} failed file(s).", file=sys.stderr)
        sys.exit(1)
