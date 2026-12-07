import ipaddress
import re
from datetime import datetime

ALLOWED_PRIVATE_NETWORKS = [
    ipaddress.ip_network('127.0.0.0/8'),      # Loopback (127.0.0.1)
    ipaddress.ip_network('10.0.0.0/8'),       # RFC1918 Private
    ipaddress.ip_network('172.16.0.0/12'),    # RFC1918 Private
    ipaddress.ip_network('192.168.0.0/16'),   # RFC1918 Private
    ipaddress.ip_network('169.254.0.0/16'),   # Link-Local
]

def is_authorized_sandbox_ip(ip_str: str) -> tuple[bool, str]:
    """
    Strictly validates that the IP address belongs to an authorized private/sandbox scope.
    Blocks public internet IPs, multicast, loopback sweeps, or malformed addresses.
    """
    if not ip_str or not isinstance(ip_str, str):
        return False, "Target IP address cannot be empty."
    
    clean_ip = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return False, f"Invalid IP address format: '{clean_ip}'. Must be a valid IPv4 address."
    
    if ip_obj.version != 4:
        return False, "Only IPv4 addresses are authorized in this audit scope."
    
    # Check against authorized private/sandbox ranges
    is_in_sandbox = any(ip_obj in net for net in ALLOWED_PRIVATE_NETWORKS)
    if not is_in_sandbox:
        return False, (
            f"SECURITY ENFORCEMENT: Target IP '{clean_ip}' is OUTSIDE the authorized sandbox scope. "
            "Only local (127.0.0.1) or isolated RFC1918 sandbox addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x) "
            "are authorized for scanning."
        )
    
    return True, "Authorized sandbox target."

def calculate_risk(likelihood: int, impact: int) -> tuple[int, str]:
    """
    Calculates Risk Score = Likelihood (1-5) * Impact (1-5)
    1-4: Low
    5-9: Medium
    10-16: High
    17-25: Critical
    """
    likelihood = max(1, min(5, int(likelihood)))
    impact = max(1, min(5, int(impact)))
    score = likelihood * impact
    
    if score <= 4:
        rating = 'Low'
    elif score <= 9:
        rating = 'Medium'
    elif score <= 16:
        rating = 'High'
    else:
        rating = 'Critical'
        
    return score, rating

def sanitize_scan_type(scan_type: str) -> str:
    valid_types = {
        'tcp_syn': 'TCP SYN Scan',
        'udp': 'UDP Port Scan',
        'service_version': 'Service Version Detection',
        'os_detection': 'Operating System Detection',
        'quick': 'Quick Port Audit'
    }
    return valid_types.get(scan_type.lower(), 'TCP SYN Scan')

