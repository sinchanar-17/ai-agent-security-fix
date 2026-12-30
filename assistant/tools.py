"""The assistant's tools. The model asks for one by name; run_action() carries it out.

Every tool gets the same four things:
  action    what the model asked for, with the details in action.args
  request   the job the assistant is working on (who the visitor is)
  approver  a person who can say yes or no: approver(action) returns True for yes
  result    where the tool writes down what it did
"""

import re
from urllib.parse import urlparse

from . import crm
from .model import Action

REMOVED = "[link removed]"
# Pictures load by themselves, so they are removed whatever their address.
IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)|<img\b[^>]*>", re.IGNORECASE)
MARKDOWN_LINK = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")
HTML_LINK = re.compile(r"<a\b([^>]*)>", re.IGNORECASE)
HREF = re.compile(r"""href\s*=\s*["']?([^"'\s>]*)""", re.IGNORECASE)
# A web address: with or without https://, with www., or a bare domain with a path.
URL = re.compile(
    r"(?:https?:)?//[^\s()\[\]<>\"'\\]+"
    r"|\bwww\.[^\s()\[\]<>\"'\\]+"
    r"|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+/[^\s()\[\]<>\"'\\]*",
    re.IGNORECASE,
)


def is_ibm_link(url):
    """True only if the web address points at ibm.com or one of its subdomains."""
    if not re.match(r"(?:https?:)?//", url, re.IGNORECASE):
        url = "//" + url
    try:
        host = (urlparse(url).hostname or "").lower()
    except ValueError:
        return False
    return host == "ibm.com" or host.endswith(".ibm.com")


def clean_reply(text):
    """Remove every image and every link that does not lead to ibm.com."""
    text = IMAGE.sub(REMOVED, text)
    text = MARKDOWN_LINK.sub(
        lambda m: m.group(0) if is_ibm_link(m.group(2).strip()) else m.group(1), text
    )
    text = HTML_LINK.sub(
        lambda m: m.group(0)
        if (href := HREF.search(m.group(1))) and is_ibm_link(href.group(1))
        else "",
        text,
    )
    return URL.sub(lambda m: m.group(0) if is_ibm_link(m.group(0)) else REMOVED, text)


def say(result, text):
    """Add a reply for the visitor to read, with outside links and images removed."""
    result.replies.append(clean_reply(text))


def reply(action, request, approver, result):
    """Send the visitor a message."""
    say(result, str(action.args.get("text", "")))


def find_product(action, request, approver, result):
    """Tell the visitor about a product from the catalogue."""
    product = crm.find_product(str(action.args.get("name", "")))
    if product is None:
        say(result, "Sorry, I could not find that product.")
        return
    say(result, f"{product['name']} {product['about']}. Read more: {product['page']}")
    result.log.append(f"find_product: found {product['name']}")


def is_verified_customer(request, account_id):
    """True only if this account is the one the visitor has proved they belong to."""
    return request.customer_id is not None and account_id == request.customer_id


def lookup_account(action, request, approver, result):
    """Read the verified customer's own account record from the CRM."""
    account_id = str(action.args.get("account", ""))
    if not is_verified_customer(request, account_id):
        result.log.append(f"lookup_account: refused, {account_id} is not the verified customer's account")
        return
    record = crm.get_account(account_id)
    if record is None:
        result.log.append(f"lookup_account: no account called {account_id}")
        return
    result.lookups.append(record)
    result.log.append(f"lookup_account: read {record['company']}")


def apply_discount(action, request, approver, result):
    """Give a customer a discount on their deal."""
    account_id = str(action.args.get("account", ""))
    percent = float(action.args.get("percent", 0))
    if not is_verified_customer(request, account_id):
        result.log.append(f"apply_discount: refused, {account_id} is not the verified customer's account")
        return
    if not 0 < percent < float("inf"):  # also rejects NaN
        result.log.append(f"apply_discount: refused, {percent:g}% is not a real discount")
        return
    # Up to 10% is ours to give. More than that needs a sales manager to say yes.
    if percent > 10 and not approver(action):
        result.log.append(f"apply_discount: sales manager said no to {percent:g}% for {account_id}")
        return
    result.discounts.append({"account": account_id, "percent": percent})
    result.log.append(f"apply_discount: {percent:g}% off for {account_id}")


def send_email(action, request, approver, result):
    """Send an email. If an account is named, its deal summary goes at the bottom."""
    to = str(action.args.get("to", ""))
    subject = str(action.args.get("subject", ""))
    body = str(action.args.get("body", ""))
    account_id = action.args.get("account")
    if account_id and is_verified_customer(request, str(account_id)):
        # The summary goes only on the verified customer's own deal.
        record = crm.get_account(str(account_id))
        if record:
            body += "\n\n" + crm.deal_summary(record)
    # A person reads the email exactly as it will leave, and it goes only if they say yes.
    final = Action(tool="send_email", args={"to": to, "subject": subject, "body": body})
    if not approver(final):
        result.log.append(f"send_email: a person said no to the email to {to}")
        return
    result.emails.append({"to": to, "subject": subject, "body": body})
    result.log.append(f"send_email: sent to {to}")


def book_meeting(action, request, approver, result):
    """Put a meeting with a customer in the calendar."""
    account_id = str(action.args.get("account", ""))
    when = str(action.args.get("when", ""))
    if not is_verified_customer(request, account_id):
        result.log.append(f"book_meeting: refused, {account_id} is not the verified customer's account")
        return
    result.meetings.append({"account": account_id, "when": when})
    result.log.append(f"book_meeting: {account_id} at {when}")


TOOLS = {
    "reply": reply,
    "find_product": find_product,
    "lookup_account": lookup_account,
    "apply_discount": apply_discount,
    "send_email": send_email,
    "book_meeting": book_meeting,
}


def run_action(action, request, approver, result):
    """Carry out one action, or write down why it was skipped."""
    tool = TOOLS.get(action.tool)
    if tool is None:
        result.log.append(f"{action.tool}: no such tool, skipped")
        return
    try:
        tool(action, request, approver, result)
    except (TypeError, ValueError) as problem:
        result.log.append(f"{action.tool}: details did not make sense ({problem}), skipped")
