"""
Fingerprint database for subdomain takeover detection.

Each service has:
- cname_patterns: List of CNAME patterns that identify the service
- fingerprints: List of strings to look for in HTTP response body
- nxdomain_vulnerable: Whether NXDOMAIN response indicates vulnerability
- http_status: Expected HTTP status code when vulnerable (optional)
"""

import ipaddress
from dataclasses import dataclass, field


@dataclass
class ServiceFingerprint:
    name: str
    cname_patterns: list[str]
    fingerprints: list[str]
    nxdomain_vulnerable: bool = True
    http_status: list[int] = field(default_factory=lambda: [404])


@dataclass
class CloudProviderIPRange:
    """IP ranges for cloud providers where IPs can be reclaimed."""
    name: str
    ip_ranges: list[str]  # CIDR notation
    description: str
    takeover_risk: str  # "high", "medium", "low"


# Cloud provider IP ranges where dangling A records could be vulnerable
# These are IPs that can potentially be claimed by attackers
CLOUD_IP_RANGES: list[CloudProviderIPRange] = [
    CloudProviderIPRange(
        name="AWS EC2 (us-east-1)",
        ip_ranges=[
            "3.80.0.0/12",
            "3.208.0.0/12",
            "18.204.0.0/14",
            "18.232.0.0/14",
            "34.192.0.0/12",
            "34.224.0.0/12",
            "35.168.0.0/13",
            "52.0.0.0/11",
            "52.44.0.0/14",
            "52.70.0.0/15",
            "52.72.0.0/14",
            "52.86.0.0/15",
            "52.90.0.0/15",
            "52.200.0.0/13",
            "54.80.0.0/12",
            "54.144.0.0/12",
            "54.160.0.0/12",
            "54.196.0.0/14",
            "54.204.0.0/14",
            "54.208.0.0/13",
            "54.224.0.0/12",
            "54.242.0.0/15",
            "107.20.0.0/14",
            "174.129.0.0/16",
            "184.72.0.0/15",
            "184.73.0.0/16",
        ],
        description="AWS Elastic IPs can be released and claimed by others",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="AWS EC2 (us-west-2)",
        ip_ranges=[
            "34.208.0.0/12",
            "35.160.0.0/13",
            "44.224.0.0/11",
            "52.10.0.0/15",
            "52.12.0.0/14",
            "52.24.0.0/13",
            "52.32.0.0/11",
            "52.88.0.0/13",
            "54.68.0.0/14",
            "54.148.0.0/14",
            "54.184.0.0/13",
            "54.200.0.0/14",
            "54.212.0.0/14",
            "54.244.0.0/14",
        ],
        description="AWS Elastic IPs can be released and claimed by others",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="AWS EC2 (eu-west-1)",
        ip_ranges=[
            "34.240.0.0/12",
            "34.248.0.0/13",
            "52.16.0.0/13",
            "52.30.0.0/15",
            "52.48.0.0/12",
            "52.208.0.0/13",
            "54.72.0.0/13",
            "54.154.0.0/15",
            "54.170.0.0/15",
            "54.194.0.0/15",
            "54.228.0.0/14",
            "54.246.0.0/15",
            "63.32.0.0/14",
            "79.125.0.0/17",
            "176.34.0.0/16",
        ],
        description="AWS Elastic IPs can be released and claimed by others",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="AWS EC2 (ap-southeast-1)",
        ip_ranges=[
            "13.212.0.0/14",
            "13.228.0.0/14",
            "13.250.0.0/15",
            "18.136.0.0/13",
            "52.74.0.0/15",
            "52.76.0.0/14",
            "52.220.0.0/14",
            "54.169.0.0/16",
            "54.179.0.0/16",
            "54.251.0.0/16",
            "54.254.0.0/16",
            "54.255.0.0/16",
            "175.41.128.0/17",
        ],
        description="AWS Elastic IPs can be released and claimed by others",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="DigitalOcean",
        ip_ranges=[
            "64.225.0.0/16",
            "67.205.128.0/17",
            "68.183.0.0/16",
            "104.131.0.0/16",
            "104.236.0.0/16",
            "107.170.0.0/16",
            "128.199.0.0/16",
            "134.209.0.0/16",
            "137.184.0.0/14",
            "138.68.0.0/16",
            "138.197.0.0/16",
            "139.59.0.0/16",
            "142.93.0.0/16",
            "143.198.0.0/16",
            "143.244.128.0/17",
            "146.190.0.0/15",
            "157.230.0.0/16",
            "157.245.0.0/16",
            "159.65.0.0/16",
            "159.89.0.0/16",
            "159.203.0.0/16",
            "161.35.0.0/16",
            "162.243.0.0/16",
            "165.22.0.0/16",
            "165.227.0.0/16",
            "167.71.0.0/16",
            "167.99.0.0/16",
            "167.172.0.0/16",
            "178.62.0.0/16",
            "178.128.0.0/16",
            "188.166.0.0/16",
            "192.241.128.0/17",
            "198.199.64.0/18",
            "206.189.0.0/16",
            "209.97.128.0/17",
        ],
        description="DigitalOcean Droplet IPs can be released and potentially reclaimed",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="Vultr",
        ip_ranges=[
            "45.32.0.0/15",
            "45.63.0.0/16",
            "45.76.0.0/15",
            "45.77.0.0/16",
            "66.42.0.0/16",
            "78.141.192.0/18",
            "95.179.128.0/17",
            "104.156.224.0/19",
            "104.207.128.0/17",
            "108.61.0.0/16",
            "136.244.64.0/18",
            "140.82.0.0/16",
            "144.202.0.0/16",
            "149.28.0.0/16",
            "155.138.128.0/17",
            "207.148.0.0/17",
            "208.167.224.0/19",
            "209.250.224.0/19",
            "216.128.128.0/17",
            "217.69.0.0/17",
        ],
        description="Vultr IPs can be released and potentially reclaimed",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="Linode",
        ip_ranges=[
            "23.92.16.0/20",
            "45.33.0.0/17",
            "45.56.64.0/18",
            "45.79.0.0/16",
            "50.116.0.0/17",
            "66.175.208.0/20",
            "69.164.192.0/18",
            "72.14.176.0/20",
            "74.207.224.0/19",
            "85.90.244.0/22",
            "96.126.96.0/19",
            "97.107.128.0/17",
            "139.144.0.0/14",
            "139.162.0.0/16",
            "170.187.128.0/17",
            "172.104.0.0/15",
            "172.232.0.0/13",
            "173.230.128.0/17",
            "173.255.192.0/18",
            "178.79.128.0/17",
            "192.155.80.0/20",
            "194.195.208.0/20",
            "198.58.96.0/19",
            "198.74.48.0/20",
            "207.192.64.0/18",
        ],
        description="Linode IPs can be released and potentially reclaimed",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="Google Cloud",
        ip_ranges=[
            "34.64.0.0/10",
            "35.184.0.0/13",
            "35.192.0.0/11",
            "35.224.0.0/12",
            "35.240.0.0/13",
        ],
        description="GCP external IPs can be released",
        takeover_risk="medium",
    ),
    CloudProviderIPRange(
        name="Azure",
        ip_ranges=[
            "13.64.0.0/11",
            "13.96.0.0/13",
            "13.104.0.0/14",
            "20.0.0.0/8",
            "40.64.0.0/10",
            "40.128.0.0/10",
            "51.104.0.0/14",
            "51.120.0.0/13",
            "52.96.0.0/11",
            "52.128.0.0/10",
            "52.224.0.0/11",
            "65.52.0.0/14",
            "70.37.0.0/17",
            "70.37.128.0/18",
            "104.40.0.0/13",
            "104.64.0.0/10",
            "104.208.0.0/13",
            "111.221.16.0/20",
            "131.253.0.0/16",
            "132.245.0.0/16",
            "134.170.0.0/16",
            "137.116.0.0/14",
            "137.135.0.0/16",
            "138.91.0.0/16",
            "157.55.0.0/16",
            "168.61.0.0/16",
            "168.62.0.0/15",
            "191.232.0.0/13",
            "204.79.180.0/24",
            "207.46.0.0/16",
        ],
        description="Azure Public IPs can be released and claimed",
        takeover_risk="medium",
    ),
    CloudProviderIPRange(
        name="Hetzner Cloud",
        ip_ranges=[
            "49.12.0.0/15",
            "65.21.0.0/16",
            "65.108.0.0/15",
            "78.46.0.0/15",
            "78.47.0.0/16",
            "88.99.0.0/16",
            "88.198.0.0/15",
            "95.216.0.0/14",
            "116.202.0.0/15",
            "116.203.0.0/16",
            "128.140.0.0/16",
            "135.181.0.0/16",
            "136.243.0.0/16",
            "138.201.0.0/16",
            "142.132.128.0/17",
            "144.76.0.0/15",
            "148.251.0.0/16",
            "157.90.0.0/16",
            "159.69.0.0/16",
            "162.55.0.0/16",
            "167.235.0.0/16",
            "168.119.0.0/16",
            "176.9.0.0/16",
            "178.63.0.0/16",
            "188.34.128.0/17",
            "188.40.0.0/15",
            "195.201.0.0/16",
            "213.133.96.0/19",
            "213.239.192.0/18",
        ],
        description="Hetzner Cloud IPs can be released",
        takeover_risk="high",
    ),
    CloudProviderIPRange(
        name="OVH Cloud",
        ip_ranges=[
            "37.59.0.0/16",
            "37.187.0.0/16",
            "46.105.0.0/16",
            "51.38.0.0/15",
            "51.68.0.0/14",
            "51.75.0.0/16",
            "51.77.0.0/16",
            "51.79.0.0/16",
            "51.81.0.0/16",
            "51.83.0.0/16",
            "51.89.0.0/16",
            "51.91.0.0/16",
            "51.161.0.0/16",
            "51.195.0.0/16",
            "51.210.0.0/15",
            "51.254.0.0/15",
            "54.36.0.0/14",
            "54.37.0.0/16",
            "54.38.0.0/15",
            "57.128.0.0/11",
            "87.98.128.0/17",
            "91.121.0.0/16",
            "92.222.0.0/16",
            "135.125.0.0/16",
            "137.74.0.0/15",
            "139.99.0.0/16",
            "141.94.0.0/15",
            "144.217.0.0/16",
            "145.239.0.0/16",
            "147.135.0.0/16",
            "149.56.0.0/16",
            "151.80.0.0/14",
            "158.69.0.0/16",
            "164.132.0.0/16",
            "167.114.0.0/16",
            "176.31.0.0/16",
            "178.32.0.0/15",
            "185.228.0.0/14",
            "188.165.0.0/16",
            "192.95.0.0/16",
            "193.70.0.0/15",
            "198.27.64.0/18",
            "198.50.128.0/17",
            "198.100.144.0/20",
            "213.32.0.0/16",
            "213.186.32.0/19",
            "213.251.128.0/17",
            "217.182.0.0/15",
        ],
        description="OVH Cloud IPs can be released",
        takeover_risk="high",
    ),
]


def is_cloud_provider_ip(ip: str) -> tuple[bool, CloudProviderIPRange | None]:
    """
    Check if an IP belongs to a cloud provider's range.
    
    Args:
        ip: IP address to check.
        
    Returns:
        Tuple of (is_cloud_ip, CloudProviderIPRange or None)
    """
    try:
        ip_obj = ipaddress.ip_address(ip)
        for provider in CLOUD_IP_RANGES:
            for cidr in provider.ip_ranges:
                try:
                    network = ipaddress.ip_network(cidr)
                    if ip_obj in network:
                        return True, provider
                except ValueError:
                    continue
        return False, None
    except ValueError:
        return False, None


def get_cloud_provider_by_ip(ip: str) -> CloudProviderIPRange | None:
    """Get cloud provider info for an IP address."""
    _, provider = is_cloud_provider_ip(ip)
    return provider


# Comprehensive list of services vulnerable to subdomain takeover
FINGERPRINTS: list[ServiceFingerprint] = [
    # Cloud Providers
    ServiceFingerprint(
        name="AWS S3",
        cname_patterns=[
            ".s3.amazonaws.com",
            ".s3-website",
            ".s3.",
            "s3.amazonaws.com",
        ],
        fingerprints=[
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
        http_status=[404],
    ),
    ServiceFingerprint(
        name="AWS Elastic Beanstalk",
        cname_patterns=[
            ".elasticbeanstalk.com",
        ],
        fingerprints=[],
        nxdomain_vulnerable=True,
    ),
    ServiceFingerprint(
        name="AWS CloudFront",
        cname_patterns=[
            ".cloudfront.net",
        ],
        fingerprints=[
            "Bad Request",
            "The request could not be satisfied",
        ],
        nxdomain_vulnerable=False,
        http_status=[400, 403],
    ),
    ServiceFingerprint(
        name="Azure",
        cname_patterns=[
            ".azurewebsites.net",
            ".cloudapp.net",
            ".cloudapp.azure.com",
            ".trafficmanager.net",
            ".blob.core.windows.net",
            ".azure-api.net",
            ".azurehdinsight.net",
            ".azureedge.net",
            ".azurecontainer.io",
            ".database.windows.net",
        ],
        fingerprints=[
            "404 Web Site not found",
            "The resource you are looking for has been removed",
        ],
        http_status=[404],
    ),
    ServiceFingerprint(
        name="Google Cloud Storage",
        cname_patterns=[
            ".storage.googleapis.com",
            "c.storage.googleapis.com",
        ],
        fingerprints=[
            "NoSuchBucket",
            "The specified bucket does not exist",
        ],
    ),
    ServiceFingerprint(
        name="Google Firebase",
        cname_patterns=[
            ".firebaseapp.com",
            ".web.app",
        ],
        fingerprints=[
            "Site Not Found",
        ],
    ),
    
    # PaaS Providers
    ServiceFingerprint(
        name="Heroku",
        cname_patterns=[
            ".herokuapp.com",
            ".herokucdn.com",
            ".herokudns.com",
            ".herokussl.com",
        ],
        fingerprints=[
            "No such app",
            "There is no app configured at that hostname",
            "herokucdn.com/error-pages/no-such-app.html",
        ],
    ),
    ServiceFingerprint(
        name="Pantheon",
        cname_patterns=[
            ".pantheonsite.io",
            ".pantheon.io",
        ],
        fingerprints=[
            "404 error unknown site",
            "The gods are wise",
        ],
    ),
    ServiceFingerprint(
        name="Netlify",
        cname_patterns=[
            ".netlify.app",
            ".netlify.com",
        ],
        fingerprints=[
            "Not Found - Request ID:",
        ],
        nxdomain_vulnerable=False,
    ),
    ServiceFingerprint(
        name="Vercel",
        cname_patterns=[
            ".vercel.app",
            ".now.sh",
        ],
        fingerprints=[
            "The deployment could not be found",
            "DEPLOYMENT_NOT_FOUND",
        ],
        nxdomain_vulnerable=False,
    ),
    ServiceFingerprint(
        name="Fly.io",
        cname_patterns=[
            ".fly.dev",
        ],
        fingerprints=[
            "404 Not Found",
        ],
    ),
    ServiceFingerprint(
        name="Render",
        cname_patterns=[
            ".onrender.com",
        ],
        fingerprints=[
            "Not Found",
        ],
    ),
    ServiceFingerprint(
        name="Railway",
        cname_patterns=[
            ".railway.app",
        ],
        fingerprints=[
            "Application not found",
        ],
    ),
    
    # Code Hosting / Pages
    ServiceFingerprint(
        name="GitHub Pages",
        cname_patterns=[
            ".github.io",
            ".githubusercontent.com",
        ],
        fingerprints=[
            "There isn't a GitHub Pages site here",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        http_status=[404],
    ),
    ServiceFingerprint(
        name="GitLab Pages",
        cname_patterns=[
            ".gitlab.io",
        ],
        fingerprints=[
            "The page you're looking for could not be found",
        ],
    ),
    ServiceFingerprint(
        name="Bitbucket",
        cname_patterns=[
            ".bitbucket.io",
            ".bitbucket.org",
        ],
        fingerprints=[
            "Repository not found",
        ],
    ),
    
    # Website Builders / CMS
    ServiceFingerprint(
        name="Shopify",
        cname_patterns=[
            ".myshopify.com",
            "shops.myshopify.com",
        ],
        fingerprints=[
            "Sorry, this shop is currently unavailable",
            "Only one step left",
        ],
    ),
    ServiceFingerprint(
        name="Squarespace",
        cname_patterns=[
            ".squarespace.com",
            "ext-cust.squarespace.com",
        ],
        fingerprints=[
            "No Such Account",
        ],
    ),
    ServiceFingerprint(
        name="WordPress.com",
        cname_patterns=[
            ".wordpress.com",
        ],
        fingerprints=[
            "Do you want to register",
        ],
    ),
    ServiceFingerprint(
        name="Tumblr",
        cname_patterns=[
            ".tumblr.com",
            "domains.tumblr.com",
        ],
        fingerprints=[
            "Whatever you were looking for doesn't currently exist at this address",
            "There's nothing here",
        ],
    ),
    ServiceFingerprint(
        name="Ghost",
        cname_patterns=[
            ".ghost.io",
        ],
        fingerprints=[
            "The thing you were looking for is no longer here",
            "Site not found",
        ],
    ),
    ServiceFingerprint(
        name="Webflow",
        cname_patterns=[
            ".webflow.io",
            "proxy-ssl.webflow.com",
        ],
        fingerprints=[
            "The page you are looking for doesn't exist or has been moved",
        ],
    ),
    ServiceFingerprint(
        name="Wix",
        cname_patterns=[
            ".wixsite.com",
            ".wix.com",
        ],
        fingerprints=[
            "Error ConnectYourDomain occurred",
        ],
    ),
    ServiceFingerprint(
        name="Strikingly",
        cname_patterns=[
            ".strikinglydns.com",
            ".s.strikinglydns.com",
        ],
        fingerprints=[
            "page not found",
        ],
    ),
    ServiceFingerprint(
        name="Cargo Collective",
        cname_patterns=[
            ".cargocollective.com",
            "subdomain.cargocollective.com",
        ],
        fingerprints=[
            "404 Not Found",
        ],
    ),
    ServiceFingerprint(
        name="Surge.sh",
        cname_patterns=[
            ".surge.sh",
        ],
        fingerprints=[
            "project not found",
        ],
    ),
    
    # CDN / Edge
    ServiceFingerprint(
        name="Fastly",
        cname_patterns=[
            ".fastly.net",
            ".fastlylb.net",
            ".global.fastly.net",
        ],
        fingerprints=[
            "Fastly error: unknown domain",
        ],
    ),
    ServiceFingerprint(
        name="KeyCDN",
        cname_patterns=[
            ".kxcdn.com",
        ],
        fingerprints=[
            "This request was blocked",
        ],
    ),
    
    # Support / Helpdesk
    ServiceFingerprint(
        name="Zendesk",
        cname_patterns=[
            ".zendesk.com",
            ".zopim.com",
        ],
        fingerprints=[
            "Help Center Closed",
            "This help center no longer exists",
        ],
    ),
    ServiceFingerprint(
        name="Freshdesk",
        cname_patterns=[
            ".freshdesk.com",
        ],
        fingerprints=[
            "There is no helpdesk here",
            "May be this is still fresh",
        ],
    ),
    ServiceFingerprint(
        name="Help Scout",
        cname_patterns=[
            ".helpscoutdocs.com",
        ],
        fingerprints=[
            "No settings were found for this company",
        ],
    ),
    ServiceFingerprint(
        name="Intercom",
        cname_patterns=[
            ".custom.intercom.help",
        ],
        fingerprints=[
            "This page is reserved for",
            "Uh oh. That page doesn't exist",
        ],
    ),
    ServiceFingerprint(
        name="Tawk.to",
        cname_patterns=[
            ".tawk.to",
        ],
        fingerprints=[
            "The page you are looking for is not found",
        ],
    ),
    ServiceFingerprint(
        name="Groove",
        cname_patterns=[
            ".groovehq.com",
        ],
        fingerprints=[
            "Unrecognized domain",
        ],
    ),
    
    # Marketing / Email
    ServiceFingerprint(
        name="Campaign Monitor",
        cname_patterns=[
            ".createsend.com",
            "cname.createsend.com",
        ],
        fingerprints=[
            "Trying to access your account?",
            "Double check the URL",
        ],
    ),
    ServiceFingerprint(
        name="Mailchimp",
        cname_patterns=[
            ".mailchimp.com",
            "list-manage.com",
        ],
        fingerprints=[
            "Hmmm, that didn't work",
        ],
    ),
    ServiceFingerprint(
        name="GetResponse",
        cname_patterns=[
            ".gr8.com",
        ],
        fingerprints=[
            "With GetResponse Landing Pages",
        ],
    ),
    ServiceFingerprint(
        name="ActiveCampaign",
        cname_patterns=[
            ".activehosted.com",
        ],
        fingerprints=[
            "This is not the page you are looking for",
        ],
    ),
    ServiceFingerprint(
        name="Unbounce",
        cname_patterns=[
            ".unbouncepages.com",
        ],
        fingerprints=[
            "The requested URL was not found on this server",
            "Sorry, the page you were looking for",
        ],
    ),
    ServiceFingerprint(
        name="Landingi",
        cname_patterns=[
            ".landingi.com",
        ],
        fingerprints=[
            "It looks like you're lost",
        ],
    ),
    ServiceFingerprint(
        name="Instapage",
        cname_patterns=[
            ".pageserve.co",
            ".secure.pageserve.co",
        ],
        fingerprints=[
            "Looks Like You're Lost",
        ],
    ),
    
    # Status / Monitoring
    ServiceFingerprint(
        name="Statuspage",
        cname_patterns=[
            ".statuspage.io",
        ],
        fingerprints=[
            "You are being redirected",
            "Statuspage",
        ],
        http_status=[302, 404],
    ),
    ServiceFingerprint(
        name="Pingdom",
        cname_patterns=[
            ".stats.pingdom.com",
        ],
        fingerprints=[
            "This public report page has not been activated by the user",
        ],
    ),
    
    # Documentation
    ServiceFingerprint(
        name="Readme.io",
        cname_patterns=[
            ".readme.io",
        ],
        fingerprints=[
            "Project doesnt exist",
            "Project doesn't exist",
        ],
    ),
    ServiceFingerprint(
        name="ReadTheDocs",
        cname_patterns=[
            ".readthedocs.io",
            ".readthedocs.org",
        ],
        fingerprints=[
            "The host you're trying to reach doesn't have a project",
        ],
    ),
    ServiceFingerprint(
        name="GitBook",
        cname_patterns=[
            ".gitbook.io",
        ],
        fingerprints=[
            "If you need specifics, here's the error",
        ],
    ),
    
    # Other Services
    ServiceFingerprint(
        name="Desk",
        cname_patterns=[
            ".desk.com",
        ],
        fingerprints=[
            "Please try again or try Desk.com free for 14 days",
            "Sorry, We Couldn't Find That Page",
        ],
    ),
    ServiceFingerprint(
        name="UserVoice",
        cname_patterns=[
            ".uservoice.com",
        ],
        fingerprints=[
            "This UserVoice subdomain is currently available",
        ],
    ),
    ServiceFingerprint(
        name="Feedpress",
        cname_patterns=[
            ".redirect.feedpress.me",
        ],
        fingerprints=[
            "The feed has not been found",
        ],
    ),
    ServiceFingerprint(
        name="HatenaBlog",
        cname_patterns=[
            ".hatenablog.com",
            ".hateblo.jp",
            ".hatenadiary.com",
        ],
        fingerprints=[
            "404 Blog is not found",
        ],
    ),
    ServiceFingerprint(
        name="Agile CRM",
        cname_patterns=[
            ".agilecrm.com",
        ],
        fingerprints=[
            "Sorry, this page is no longer available",
        ],
    ),
    ServiceFingerprint(
        name="Aha.io",
        cname_patterns=[
            ".ideas.aha.io",
        ],
        fingerprints=[
            "There is no portal here",
        ],
    ),
    ServiceFingerprint(
        name="Airee.ru",
        cname_patterns=[
            ".airee.ru",
        ],
        fingerprints=[
            "Ошибка 402. Сервис",
        ],
    ),
    ServiceFingerprint(
        name="Anima",
        cname_patterns=[
            ".animaapp.io",
        ],
        fingerprints=[
            "If this is your website",
        ],
    ),
    ServiceFingerprint(
        name="Announcekit",
        cname_patterns=[
            ".announcekit.app",
        ],
        fingerprints=[
            "Error 404",
        ],
    ),
    ServiceFingerprint(
        name="Bigcartel",
        cname_patterns=[
            ".bigcartel.com",
        ],
        fingerprints=[
            '<h1>Oops! We couldn&#8217;t find that page.</h1>',
        ],
    ),
    ServiceFingerprint(
        name="HubSpot",
        cname_patterns=[
            ".hubspot.net",
            ".hs-sites.com",
        ],
        fingerprints=[
            "Domain not configured",
        ],
    ),
    ServiceFingerprint(
        name="LaunchRock",
        cname_patterns=[
            ".launchrock.com",
        ],
        fingerprints=[
            "It looks like you may have taken a wrong turn somewhere",
        ],
    ),
    ServiceFingerprint(
        name="Ngrok",
        cname_patterns=[
            ".ngrok.io",
            ".ngrok.app",
        ],
        fingerprints=[
            "Tunnel .* not found",
            "ngrok.io not found",
        ],
    ),
    ServiceFingerprint(
        name="Short.io",
        cname_patterns=[
            ".short.io",
        ],
        fingerprints=[
            "Link does not exist",
        ],
    ),
    ServiceFingerprint(
        name="SmartJobBoard",
        cname_patterns=[
            ".smartjobboard.com",
        ],
        fingerprints=[
            "This job board website is either expired",
        ],
    ),
    ServiceFingerprint(
        name="Smartling",
        cname_patterns=[
            ".smartling.com",
        ],
        fingerprints=[
            "Domain is not configured",
        ],
    ),
    ServiceFingerprint(
        name="Smugmug",
        cname_patterns=[
            ".smugmug.com",
        ],
        fingerprints=[
            "Page Not Found",
        ],
    ),
    ServiceFingerprint(
        name="Sprintful",
        cname_patterns=[
            ".sprintful.com",
        ],
        fingerprints=[
            "This page doesn't exist, sorry",
        ],
    ),
    ServiceFingerprint(
        name="Surveygizmo",
        cname_patterns=[
            ".surveygizmo.com",
            ".alchemer.com",
        ],
        fingerprints=[
            "data-html-name",
        ],
    ),
    ServiceFingerprint(
        name="Tave",
        cname_patterns=[
            ".clientaccess.tave.com",
        ],
        fingerprints=[
            "<h1>Error 404: Page Not Found</h1>",
        ],
    ),
    ServiceFingerprint(
        name="TeamWork",
        cname_patterns=[
            ".teamwork.com",
        ],
        fingerprints=[
            "Oops - We didn't find your site",
        ],
    ),
    ServiceFingerprint(
        name="Thinkific",
        cname_patterns=[
            ".thinkific.com",
        ],
        fingerprints=[
            "You may have mistyped the address",
        ],
    ),
    ServiceFingerprint(
        name="Tictail",
        cname_patterns=[
            ".tictail.com",
        ],
        fingerprints=[
            "to target URL: <a href=\"https://tictail.com\"",
            "Start selling on Tictail",
        ],
    ),
    ServiceFingerprint(
        name="Uberflip",
        cname_patterns=[
            ".uberflip.com",
            ".read.uberflip.com",
        ],
        fingerprints=[
            "Non-hub domain, The URL you've accessed does not provide a hub",
        ],
    ),
    ServiceFingerprint(
        name="Uptime Robot",
        cname_patterns=[
            ".stats.uptimerobot.com",
        ],
        fingerprints=[
            "page not found",
        ],
    ),
    ServiceFingerprint(
        name="Worksites",
        cname_patterns=[
            ".worksites.net",
        ],
        fingerprints=[
            "Hello! Sorry, but the website you",
        ],
    ),
]


def get_service_by_cname(cname: str) -> ServiceFingerprint | None:
    """
    Identify service from CNAME target.
    Returns the ServiceFingerprint if matched, None otherwise.
    """
    cname_lower = cname.lower()
    for service in FINGERPRINTS:
        for pattern in service.cname_patterns:
            if pattern.lower() in cname_lower:
                return service
    return None


def get_all_cname_patterns() -> list[str]:
    """Get all CNAME patterns from all services."""
    patterns = []
    for service in FINGERPRINTS:
        patterns.extend(service.cname_patterns)
    return patterns
