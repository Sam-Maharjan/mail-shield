import argparse
import random
import shutil
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from pathlib import Path


IGNORED_NAMES = {".ds_store"}
IGNORED_SUFFIXES = {".json"}

FIRST_NAMES = [
    "Alex", "Jordan", "Taylor", "Morgan", "Sam", "Casey", "Avery", "Riley",
    "Jamie", "Cameron", "Quinn", "Hayden", "Parker", "Drew", "Logan", "Blake",
]
LAST_NAMES = [
    "Nguyen", "Patel", "Johnson", "Garcia", "Brown", "Lee", "Wilson", "Clark",
    "Hall", "Lewis", "Walker", "Young", "Allen", "King", "Wright", "Scott",
]
SAFE_DOMAINS = [
    "acmeops.com", "brightpath.org", "northstarlabs.io", "harborteam.net",
    "greenfield.co", "summitworks.com", "riverview.org", "cedarpoint.io",
]
SAFE_TOPICS = [
    {
        "subject": "Team lunch sign-up for next week",
        "text": [
            "Hi {recipient_first},",
            "",
            "We are collecting lunch preferences for next week's team lunch.",
            "Please reply with your preferred option by Thursday afternoon.",
            "",
            "Thanks,",
            "{sender_name}",
        ],
        "html": "<p>Hi {recipient_first},</p><p>We are collecting lunch preferences for next week's team lunch. Please reply with your preferred option by Thursday afternoon.</p><p>Thanks,<br>{sender_name}</p>",
    },
    {
        "subject": "Updated meeting agenda for project sync",
        "text": [
            "Hello {recipient_first},",
            "",
            "I attached the updated agenda for tomorrow's project sync.",
            "The focus is status updates, blockers, and next steps.",
            "",
            "Best,",
            "{sender_name}",
        ],
        "html": "<p>Hello {recipient_first},</p><p>I attached the updated agenda for tomorrow's project sync. The focus is status updates, blockers, and next steps.</p><p>Best,<br>{sender_name}</p>",
    },
    {
        "subject": "Quarterly volunteer event reminder",
        "text": [
            "Hi {recipient_first},",
            "",
            "This is a reminder about the volunteer event on Saturday morning.",
            "Please wear comfortable clothes and bring a reusable water bottle.",
            "",
            "See you there,",
            "{sender_name}",
        ],
        "html": "<p>Hi {recipient_first},</p><p>This is a reminder about the volunteer event on Saturday morning. Please wear comfortable clothes and bring a reusable water bottle.</p><p>See you there,<br>{sender_name}</p>",
    },
    {
        "subject": "Office maintenance window notice",
        "text": [
            "Hello {recipient_first},",
            "",
            "Facilities will be testing the HVAC system this evening after 6 PM.",
            "There is no action needed from you, and normal access will resume tomorrow.",
            "",
            "Thank you,",
            "{sender_name}",
        ],
        "html": "<p>Hello {recipient_first},</p><p>Facilities will be testing the HVAC system this evening after 6 PM. There is no action needed from you, and normal access will resume tomorrow.</p><p>Thank you,<br>{sender_name}</p>",
    },
    {
        "subject": "Shared notes from the customer workshop",
        "text": [
            "Hi {recipient_first},",
            "",
            "Thanks again for joining the workshop today.",
            "I've shared the notes and decisions summary with the group for reference.",
            "",
            "Regards,",
            "{sender_name}",
        ],
        "html": "<p>Hi {recipient_first},</p><p>Thanks again for joining the workshop today. I've shared the notes and decisions summary with the group for reference.</p><p>Regards,<br>{sender_name}</p>",
    },
    {
        "subject": "Welcome to the neighborhood association mailing list",
        "text": [
            "Hello {recipient_first},",
            "",
            "Welcome to the neighborhood association mailing list.",
            "We use this list for event reminders, meeting minutes, and community updates.",
            "",
            "Warmly,",
            "{sender_name}",
        ],
        "html": "<p>Hello {recipient_first},</p><p>Welcome to the neighborhood association mailing list. We use this list for event reminders, meeting minutes, and community updates.</p><p>Warmly,<br>{sender_name}</p>",
    },
]
SAFE_ATTACHMENT_TEXTS = [
    ("agenda.txt", "Agenda\n- Welcome\n- Status updates\n- Decisions\n- Next steps\n"),
    ("notes.txt", "Workshop Notes\n1. Review goals\n2. Capture action items\n3. Schedule follow-up\n"),
    ("parking-info.txt", "Parking Information\nVisitor parking is available in the east lot after 8 AM.\n"),
    ("volunteer-checklist.txt", "Volunteer Checklist\n- Water bottle\n- Closed-toe shoes\n- Name badge\n"),
]


def collect_source_files(source_root):
    return sorted(
        path
        for path in source_root.rglob("*")
        if path.is_file()
        and path.name.lower() not in IGNORED_NAMES
        and path.suffix.lower() not in IGNORED_SUFFIXES
    )


def convert_safe_dataset(source_root, output_root):
    source_root = Path(source_root)
    output_root = Path(output_root)

    if not source_root.exists() or not source_root.is_dir():
        raise FileNotFoundError(f"Safe email source directory not found: {source_root}")

    source_files = collect_source_files(source_root)
    if not source_files:
        raise ValueError(f"No source email files found under {source_root}")

    output_root.mkdir(parents=True, exist_ok=True)

    created_count = 0
    skipped_count = 0

    for source_file in source_files:
        relative_path = source_file.relative_to(source_root)
        output_dir = output_root / relative_path.parent
        output_dir.mkdir(parents=True, exist_ok=True)

        output_name = source_file.name if source_file.suffix.lower() == ".eml" else f"{source_file.name}.eml"
        output_path = output_dir / output_name

        if output_path.exists():
            skipped_count += 1
            continue

        shutil.copy2(source_file, output_path)
        created_count += 1

    return created_count, skipped_count, len(source_files)


def random_person(rng):
    first = rng.choice(FIRST_NAMES)
    last = rng.choice(LAST_NAMES)
    domain = rng.choice(SAFE_DOMAINS)
    local = f"{first}.{last}".lower()
    return {
        "first": first,
        "last": last,
        "name": f"{first} {last}",
        "email": f"{local}@{domain}",
        "domain": domain,
    }


def maybe_add_links(html_text, rng):
    if rng.random() < 0.55:
        domain = rng.choice(SAFE_DOMAINS)
        path = rng.choice(["/calendar", "/docs/notes", "/events", "/updates", "/benefits"])
        return html_text + f'<p><a href="https://{domain}{path}">View details</a></p>'
    return html_text


def build_message(index, rng):
    sender = random_person(rng)
    recipient = random_person(rng)
    template = rng.choice(SAFE_TOPICS)
    sent_at = datetime(2024, 1, 1, 8, 0, 0) + timedelta(
        days=rng.randint(0, 420),
        minutes=rng.randint(0, 600),
    )

    msg = EmailMessage()
    msg["From"] = f"{sender['name']} <{sender['email']}>"
    msg["To"] = f"{recipient['name']} <{recipient['email']}>"
    if rng.random() < 0.15:
        cc_person = random_person(rng)
        msg["Cc"] = f"{cc_person['name']} <{cc_person['email']}>"
    msg["Subject"] = template["subject"]
    msg["Date"] = format_datetime(sent_at)
    msg["Message-ID"] = make_msgid(idstring=f"safe-{index}", domain=sender["domain"])
    if rng.random() < 0.2:
        msg["Reply-To"] = sender["email"]

    text_body = "\n".join(template["text"]).format(
        recipient_first=recipient["first"],
        sender_name=sender["name"],
    )
    html_body = maybe_add_links(template["html"], rng).format(
        recipient_first=recipient["first"],
        sender_name=sender["name"],
    )

    if rng.random() < 0.8:
        msg.set_content(text_body)
        msg.add_alternative(f"<html><body>{html_body}</body></html>", subtype="html")
    elif rng.random() < 0.5:
        msg.set_content(text_body)
    else:
        msg.add_alternative(f"<html><body>{html_body}</body></html>", subtype="html")

    if rng.random() < 0.3:
        attachment_name, attachment_content = rng.choice(SAFE_ATTACHMENT_TEXTS)
        msg.add_attachment(
            attachment_content.encode("utf-8"),
            maintype="text",
            subtype="plain",
            filename=attachment_name,
        )

    return msg


def create_synthetic_safe_emails(output_root, count, seed):
    output_root = Path(output_root)
    synthetic_root = output_root / "synthetic_safe"
    synthetic_root.mkdir(parents=True, exist_ok=True)

    rng = random.Random(seed)
    created_count = 0

    for index in range(1, count + 1):
        msg = build_message(index, rng)
        output_path = synthetic_root / f"safe-synthetic-{index:05d}.eml"
        with output_path.open("wb") as output_file:
            output_file.write(msg.as_bytes())
        created_count += 1

    return created_count, synthetic_root


def main():
    parser = argparse.ArgumentParser(
        description="Create a safe-email dataset with .eml filenames from raw safe mail corpora."
    )
    parser.add_argument(
        "--source",
        default="dataset/safe_emails",
        help="Directory containing the original safe email corpus folders.",
    )
    parser.add_argument(
        "--output",
        default="dataset/safe_emails_eml",
        help="Directory where copied .eml files should be written.",
    )
    parser.add_argument(
        "--synthetic-count",
        type=int,
        default=0,
        help="Optional number of synthetic safe .eml files to generate.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Seed for synthetic safe email generation.",
    )
    parser.add_argument(
        "--skip-copy",
        action="store_true",
        help="Skip copying the original safe dataset and only generate synthetic files.",
    )
    args = parser.parse_args()

    if not args.skip_copy:
        created_count, skipped_count, source_count = convert_safe_dataset(args.source, args.output)
        print(f"Scanned {source_count} source email files")
        print(f"Created {created_count} .eml files in {Path(args.output)}")
        print(f"Skipped {skipped_count} existing files")

    if args.synthetic_count:
        synthetic_count, synthetic_root = create_synthetic_safe_emails(
            args.output,
            args.synthetic_count,
            args.seed,
        )
        print(f"Created {synthetic_count} synthetic safe .eml files in {synthetic_root}")


if __name__ == "__main__":
    main()
