import ipaddress
import re
from urllib.parse import urlparse

DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

def validate_target(target: str) -> str:
    target = target.strip()
    if not target:
        raise ValueError("Target cannot be empty.")

    # Strip protocol if present
    if target.startswith(("http://", "https://")):
        parsed = urlparse(target)
        target = parsed.netloc or parsed.path

    # Strip port if present
    if ":" in target and not target.startswith("["):
        target = target.split(":")[0]

    # Check if IP address
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    # Check if valid domain
    if DOMAIN_REGEX.match(target) or target == "localhost":
        return target

    raise ValueError(f"Invalid target domain or IP address: '{target}'")
