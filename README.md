# Cloudflare Subdomain Takeover Checker

A security tool that scans your Cloudflare DNS records to detect potential subdomain takeover vulnerabilities. It checks both CNAME records pointing to vulnerable third-party services and A/AAAA records pointing to released cloud provider IPs.

## Features

- Automatic fetching of all zones and DNS records via Cloudflare API
- Detection of 60+ vulnerable third-party services (Heroku, GitHub Pages, AWS S3, Azure, etc.)
- A/AAAA record scanning for dangling cloud provider IPs (AWS, DigitalOcean, Vultr, Linode, etc.)
- HTTP fingerprint matching for accurate vulnerability detection
- DNS resolution checks (NXDOMAIN detection)
- Concurrent checking for fast scanning
- Color-coded CLI output with detailed reports

## Installation

```bash
# Clone or download the repository
cd check-subdomain-takeover

# Install dependencies
pip install -r requirements.txt
```

## Requirements

- Python 3.10+
- Cloudflare API Token with permissions:
  - Zone: Read
  - DNS: Read

Get your API token from: https://dash.cloudflare.com/profile/api-tokens

## Usage

### Basic Usage

```bash
# Set your Cloudflare API token
export CLOUDFLARE_API_TOKEN="your_api_token_here"

# On Windows PowerShell
$env:CLOUDFLARE_API_TOKEN = "your_api_token_here"

# Run the checker
python main.py
```

### Command Line Options

```
usage: main.py [-h] [--zone ZONE] [--timeout TIMEOUT] [--concurrency CONCURRENCY]
               [--verbose] [--all] [--include-a] [--a-only] [--token TOKEN]

Options:
  -h, --help            Show help message
  -z, --zone ZONE       Check specific zone only (domain name)
  -t, --timeout TIMEOUT HTTP timeout in seconds (default: 10)
  -c, --concurrency N   Max concurrent requests (default: 10)
  -v, --verbose         Show all results, not just vulnerable
  -a, --all             Check all CNAME records, not just known vulnerable services
  -A, --include-a       Also check A/AAAA records for dangling cloud IPs
  --a-only              Only check A/AAAA records (skip CNAME)
  --token TOKEN         Cloudflare API token (alternative to env var)
```

### Examples

```bash
# Check all zones for CNAME vulnerabilities
python main.py

# Check specific zone
python main.py --zone example.com

# Check both CNAME and A records
python main.py --include-a

# Check only A/AAAA records for dangling IPs
python main.py --a-only

# Check all records with verbose output
python main.py --include-a --all --verbose

# Use inline token
python main.py --token "your_token_here"
```

## Output

### Vulnerability Statuses

| Status | Description |
|--------|-------------|
| VULNERABLE | Confirmed subdomain takeover possible |
| DANGLING | A record pointing to unreachable cloud IP (high risk) |
| POTENTIALLY_VULNERABLE | Suspicious but requires manual verification |
| SAFE | No vulnerability indicators found |
| UNKNOWN | Could not determine status |

### Example Output

```
Subdomain Takeover Checker v1.0
===============================

Zone: example.com
├─ api.example.com → CNAME → api.herokuapp.com
│  └─ [!] VULNERABLE - Heroku - "No such app"
├─ docs.example.com → CNAME → example.github.io
│  └─ [!] VULNERABLE - GitHub Pages - "There isn't a GitHub Pages site here"
├─ old-api.example.com → A → 52.90.123.45
│  └─ [!!] DANGLING - AWS EC2 (us-east-1) IP unreachable
├─ cdn.example.com → CNAME → d1234.cloudfront.net
│  └─ [OK] SAFE - CloudFront active
└─ staging.example.com → A → 167.71.55.66
   └─ [?] POTENTIALLY_VULNERABLE - DigitalOcean - HTTP 404

Vulnerable Subdomains:
+---------------------+-------+-------------------------+------------------+------------------+
| Subdomain           | Type  | Target/IP               | Service/Provider | Reason           |
+---------------------+-------+-------------------------+------------------+------------------+
| api.example.com     | CNAME | api.herokuapp.com       | Heroku           | No such app      |
| docs.example.com    | CNAME | example.github.io       | GitHub Pages     | There isn't...   |
| old-api.example.com | A     | 52.90.123.45            | AWS EC2          | IP unreachable   |
+---------------------+-------+-------------------------+------------------+------------------+

Summary:
+---------------------------+-------+
| Status                    | Count |
+---------------------------+-------+
| VULNERABLE                | 2     |
| DANGLING (A Record)       | 1     |
| POTENTIALLY VULNERABLE    | 1     |
| SAFE                      | 1     |
+---------------------------+-------+
| TOTAL                     | 5     |
|   - CNAME records         | 3     |
|   - A/AAAA records        | 2     |
+---------------------------+-------+
```

## Supported Services (CNAME)

The tool detects vulnerabilities in 60+ services including:

**Cloud Platforms:**
- AWS S3, Elastic Beanstalk, CloudFront
- Azure (Web Apps, Blob Storage, Traffic Manager)
- Google Cloud Storage, Firebase

**PaaS Providers:**
- Heroku
- Netlify
- Vercel
- Pantheon
- Fly.io
- Render
- Railway

**Code Hosting:**
- GitHub Pages
- GitLab Pages
- Bitbucket

**Website Builders:**
- Shopify
- Squarespace
- WordPress.com
- Tumblr
- Ghost
- Webflow
- Wix

**Support/Helpdesk:**
- Zendesk
- Freshdesk
- Help Scout
- Intercom

**And many more...**

## Supported Cloud Providers (A Records)

For A/AAAA record checking, the tool includes IP ranges for:

- AWS EC2 (multiple regions)
- DigitalOcean
- Vultr
- Linode
- Google Cloud
- Microsoft Azure
- Hetzner Cloud
- OVH Cloud

## How It Works

### CNAME Checking

1. Fetches all DNS records from Cloudflare API
2. Identifies CNAME records pointing to known vulnerable services
3. Checks DNS resolution (NXDOMAIN = potential vulnerability)
4. Makes HTTP requests and matches response against known fingerprints
5. Reports findings with confidence level

### A Record Checking

1. Identifies A/AAAA records pointing to cloud provider IP ranges
2. Tests TCP connectivity to ports 80 and 443
3. If unreachable, flags as DANGLING (high takeover risk)
4. If reachable but returning errors, flags as potentially vulnerable

## Exit Codes

- `0` - No vulnerabilities found
- `1` - Vulnerabilities detected

This allows integration with CI/CD pipelines:

```bash
python main.py --zone example.com || echo "Vulnerabilities found!"
```

## File Structure

```
check-subdomain-takeover/
├── main.py              # Entry point and CLI interface
├── config.py            # Configuration settings
├── cloudflare_client.py # Cloudflare API wrapper
├── checker.py           # Vulnerability checking logic
├── fingerprints.py      # Service fingerprints and cloud IP ranges
├── requirements.txt     # Python dependencies
└── README.md            # This file
```

## Configuration

Edit `config.py` to customize:

```python
# HTTP request timeout
HTTP_TIMEOUT = 10

# Maximum concurrent checks
MAX_CONCURRENT_REQUESTS = 10

# DNS servers to use
DNS_SERVERS = ["8.8.8.8", "1.1.1.1"]
```

## Security Considerations

- This tool is for defensive security testing only
- Always obtain proper authorization before scanning
- API tokens should be kept secure and not committed to repositories
- Consider rate limiting when scanning many domains

## License

MIT License
