import re

# Compatible with Snort 3 alert_fast format (IPv4 + IPv6)
SNORT_REGEX = re.compile(
    r'\[\*\*\]\s+\[\d+:\d+:\d+\]\s+"(?P<msg>[^"]+)"\s+\[\*\*\].*?\{(?P<proto>\w+)\}\s+(?P<src>[\w\.:]+)\s+->\s+(?P<dst>[\w\.:]+)'
)

def parse_snort_alert(line: str):
    match = SNORT_REGEX.search(line)
    if not match:
        return None

    return {
        "type": "SNORT_ALERT",
        "alert": match.group("msg"),
        "protocol": match.group("proto"),
        "src_ip": match.group("src"),
        "dest_ip": match.group("dst"),
        "raw": line.strip()
    }
