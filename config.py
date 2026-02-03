"""
Configuration for Subdomain Takeover Checker
"""

import os

# Cloudflare API Token
# Get from: https://dash.cloudflare.com/profile/api-tokens
# Required permissions: Zone:Read, DNS:Read
CLOUDFLARE_API_TOKEN = os.environ.get("CLOUDFLARE_API_TOKEN", "")

# HTTP Request Settings
HTTP_TIMEOUT = 10  # seconds
MAX_CONCURRENT_REQUESTS = 10
USER_AGENT = "SubdomainTakeoverChecker/1.0"

# DNS Settings
DNS_TIMEOUT = 5  # seconds
DNS_SERVERS = ["8.8.8.8", "1.1.1.1"]  # Google & Cloudflare DNS

# Output Settings
SHOW_SAFE_DOMAINS = False  # Set to True to show all domains, not just vulnerable
VERBOSE = False
