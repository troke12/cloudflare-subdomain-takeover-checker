"""
Vulnerability checker for subdomain takeover detection.
"""

import asyncio
import re
import socket
from dataclasses import dataclass
from enum import Enum

import dns.resolver
import httpx

from config import DNS_SERVERS, DNS_TIMEOUT, HTTP_TIMEOUT, USER_AGENT
from fingerprints import (
    CloudProviderIPRange,
    ServiceFingerprint,
    get_cloud_provider_by_ip,
    get_service_by_cname,
    is_cloud_provider_ip,
)


class VulnerabilityStatus(Enum):
    """Vulnerability status levels."""
    VULNERABLE = "VULNERABLE"
    POTENTIALLY_VULNERABLE = "POTENTIALLY_VULNERABLE"
    SAFE = "SAFE"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"
    DANGLING = "DANGLING"  # For A records pointing to unreachable IPs


class RecordType(Enum):
    """DNS record types."""
    CNAME = "CNAME"
    A = "A"
    AAAA = "AAAA"


@dataclass
class CheckResult:
    """Result of a vulnerability check."""
    subdomain: str
    cname_target: str  # For A records, this is the IP address
    service: ServiceFingerprint | None
    status: VulnerabilityStatus
    reason: str
    http_status_code: int | None = None
    matched_fingerprint: str | None = None
    record_type: RecordType = RecordType.CNAME
    cloud_provider: CloudProviderIPRange | None = None


class SubdomainChecker:
    """Checks subdomains for takeover vulnerabilities."""
    
    def __init__(
        self,
        http_timeout: float = HTTP_TIMEOUT,
        dns_timeout: float = DNS_TIMEOUT,
        dns_servers: list[str] | None = None,
    ):
        self.http_timeout = http_timeout
        self.dns_timeout = dns_timeout
        self.dns_servers = dns_servers or DNS_SERVERS
        self._resolver = self._create_resolver()
    
    def _create_resolver(self) -> dns.resolver.Resolver:
        """Create a DNS resolver with custom settings."""
        resolver = dns.resolver.Resolver()
        resolver.nameservers = self.dns_servers
        resolver.timeout = self.dns_timeout
        resolver.lifetime = self.dns_timeout
        return resolver
    
    def check_dns_resolution(self, domain: str) -> tuple[bool, str]:
        """
        Check if a domain resolves via DNS.
        
        Args:
            domain: Domain to check.
            
        Returns:
            Tuple of (resolves: bool, reason: str)
        """
        try:
            # Try A record first
            self._resolver.resolve(domain, "A")
            return True, "Resolves to A record"
        except dns.resolver.NXDOMAIN:
            return False, "NXDOMAIN - Domain does not exist"
        except dns.resolver.NoAnswer:
            # No A record, try AAAA
            try:
                self._resolver.resolve(domain, "AAAA")
                return True, "Resolves to AAAA record"
            except dns.resolver.NoAnswer:
                return False, "No A or AAAA records found"
            except Exception as e:
                return False, f"DNS error: {str(e)}"
        except dns.resolver.NoNameservers:
            return False, "No nameservers available"
        except dns.resolver.Timeout:
            return False, "DNS resolution timeout"
        except Exception as e:
            return False, f"DNS error: {str(e)}"
    
    async def check_http_fingerprint(
        self,
        url: str,
        service: ServiceFingerprint | None = None
    ) -> tuple[int | None, str | None, str]:
        """
        Check HTTP response for vulnerability fingerprints.
        
        Args:
            url: URL to check.
            service: Optional ServiceFingerprint to match against.
            
        Returns:
            Tuple of (status_code, matched_fingerprint, response_body_preview)
        """
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        
        try:
            async with httpx.AsyncClient(
                timeout=self.http_timeout,
                follow_redirects=True,
                verify=False,  # Some takeover candidates have invalid SSL
            ) as client:
                response = await client.get(url, headers=headers)
                status_code = response.status_code
                body = response.text[:5000]  # Only check first 5KB
                
                # Check against service fingerprints
                if service and service.fingerprints:
                    for fingerprint in service.fingerprints:
                        if re.search(fingerprint, body, re.IGNORECASE):
                            return status_code, fingerprint, body[:200]
                
                return status_code, None, body[:200]
                
        except httpx.ConnectError:
            return None, None, "Connection error"
        except httpx.ConnectTimeout:
            return None, None, "Connection timeout"
        except httpx.ReadTimeout:
            return None, None, "Read timeout"
        except Exception as e:
            return None, None, f"Error: {str(e)}"
    
    def check_ip_reachable(self, ip: str, port: int = 80, timeout: float = 3) -> bool:
        """
        Check if an IP is reachable via TCP connection.
        
        Args:
            ip: IP address to check.
            port: Port to connect to (default 80).
            timeout: Connection timeout in seconds.
            
        Returns:
            True if reachable, False otherwise.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except Exception:
            return False

    async def check_a_record(
        self,
        subdomain: str,
        ip_address: str
    ) -> CheckResult:
        """
        Check an A record for potential takeover vulnerability.
        
        A records are vulnerable if:
        1. The IP is from a cloud provider and is not reachable
        2. The IP might have been released and could be claimed
        
        Args:
            subdomain: The subdomain (e.g., 'api.example.com')
            ip_address: The IP address from the A record
            
        Returns:
            CheckResult with vulnerability status.
        """
        # Check if IP is from a cloud provider
        is_cloud, cloud_provider = is_cloud_provider_ip(ip_address)
        
        # Check if IP is reachable on common ports
        port_80_reachable = self.check_ip_reachable(ip_address, 80)
        port_443_reachable = self.check_ip_reachable(ip_address, 443)
        
        ip_reachable = port_80_reachable or port_443_reachable
        
        # Check HTTP response
        http_status = None
        http_error = None
        
        for protocol in ["https", "http"]:
            url = f"{protocol}://{subdomain}"
            status_code, _, body_preview = await self.check_http_fingerprint(url, None)
            if status_code:
                http_status = status_code
                break
            else:
                http_error = body_preview
        
        # Determine vulnerability status
        if is_cloud and not ip_reachable:
            # Cloud IP that's not reachable - HIGH risk for takeover
            return CheckResult(
                subdomain=subdomain,
                cname_target=ip_address,
                service=None,
                status=VulnerabilityStatus.DANGLING,
                reason=f"Dangling A record - {cloud_provider.name} IP unreachable",
                http_status_code=http_status,
                record_type=RecordType.A,
                cloud_provider=cloud_provider,
            )
        elif is_cloud and ip_reachable and http_status and http_status >= 400:
            # Cloud IP reachable but returning errors
            return CheckResult(
                subdomain=subdomain,
                cname_target=ip_address,
                service=None,
                status=VulnerabilityStatus.POTENTIALLY_VULNERABLE,
                reason=f"{cloud_provider.name} - HTTP {http_status}",
                http_status_code=http_status,
                record_type=RecordType.A,
                cloud_provider=cloud_provider,
            )
        elif not ip_reachable:
            # Non-cloud IP not reachable - might be stale
            return CheckResult(
                subdomain=subdomain,
                cname_target=ip_address,
                service=None,
                status=VulnerabilityStatus.POTENTIALLY_VULNERABLE,
                reason=f"IP {ip_address} not reachable - possibly stale record",
                http_status_code=None,
                record_type=RecordType.A,
            )
        elif http_status and http_status in (200, 301, 302):
            # Active and responding
            return CheckResult(
                subdomain=subdomain,
                cname_target=ip_address,
                service=None,
                status=VulnerabilityStatus.SAFE,
                reason=f"Active (HTTP {http_status})" + (f" - {cloud_provider.name}" if cloud_provider else ""),
                http_status_code=http_status,
                record_type=RecordType.A,
                cloud_provider=cloud_provider,
            )
        else:
            return CheckResult(
                subdomain=subdomain,
                cname_target=ip_address,
                service=None,
                status=VulnerabilityStatus.UNKNOWN,
                reason=f"Could not determine status" + (f" - {http_error}" if http_error else ""),
                http_status_code=http_status,
                record_type=RecordType.A,
                cloud_provider=cloud_provider,
            )

    async def check_subdomain(
        self,
        subdomain: str,
        cname_target: str,
        record_type: str = "CNAME"
    ) -> CheckResult:
        """
        Check a subdomain for takeover vulnerability.
        
        Args:
            subdomain: The subdomain to check (e.g., 'api.example.com')
            cname_target: The CNAME target or IP address
            record_type: Type of DNS record ("CNAME", "A", "AAAA")
            
        Returns:
            CheckResult with vulnerability status.
        """
        # Handle A/AAAA records differently
        if record_type in ("A", "AAAA"):
            return await self.check_a_record(subdomain, cname_target)
        
        # Original CNAME logic
        # Identify the service from CNAME
        service = get_service_by_cname(cname_target)
        
        if not service:
            return CheckResult(
                subdomain=subdomain,
                cname_target=cname_target,
                service=None,
                status=VulnerabilityStatus.UNKNOWN,
                reason=f"Unknown service for CNAME: {cname_target}",
                record_type=RecordType.CNAME,
            )
        
        # Check DNS resolution of the CNAME target
        dns_resolves, dns_reason = self.check_dns_resolution(cname_target)
        
        # If NXDOMAIN and service is vulnerable to NXDOMAIN
        if not dns_resolves and service.nxdomain_vulnerable:
            if "NXDOMAIN" in dns_reason:
                return CheckResult(
                    subdomain=subdomain,
                    cname_target=cname_target,
                    service=service,
                    status=VulnerabilityStatus.VULNERABLE,
                    reason=f"{service.name} - {dns_reason}",
                    record_type=RecordType.CNAME,
                )
        
        # Check HTTP fingerprint
        status_code = None
        for protocol in ["https", "http"]:
            url = f"{protocol}://{subdomain}"
            status_code, matched_fp, body_preview = await self.check_http_fingerprint(
                url, service
            )
            
            if matched_fp:
                return CheckResult(
                    subdomain=subdomain,
                    cname_target=cname_target,
                    service=service,
                    status=VulnerabilityStatus.VULNERABLE,
                    reason=f"{service.name} - Matched fingerprint",
                    http_status_code=status_code,
                    matched_fingerprint=matched_fp,
                    record_type=RecordType.CNAME,
                )
            
            # Check if status code matches expected vulnerable status
            if status_code and service.http_status and status_code in service.http_status:
                # Only potentially vulnerable if we didn't find a fingerprint
                if service.fingerprints:  # Service has fingerprints but we didn't match
                    return CheckResult(
                        subdomain=subdomain,
                        cname_target=cname_target,
                        service=service,
                        status=VulnerabilityStatus.POTENTIALLY_VULNERABLE,
                        reason=f"{service.name} - HTTP {status_code} (no fingerprint match)",
                        http_status_code=status_code,
                        record_type=RecordType.CNAME,
                    )
            
            # If HTTPS worked, don't try HTTP
            if status_code:
                break
        
        # If we got here, it's likely safe or unknown
        if status_code and status_code in (200, 301, 302):
            return CheckResult(
                subdomain=subdomain,
                cname_target=cname_target,
                service=service,
                status=VulnerabilityStatus.SAFE,
                reason=f"{service.name} - Active (HTTP {status_code})",
                http_status_code=status_code,
                record_type=RecordType.CNAME,
            )
        
        return CheckResult(
            subdomain=subdomain,
            cname_target=cname_target,
            service=service,
            status=VulnerabilityStatus.UNKNOWN,
            reason=f"{service.name} - Could not determine status",
            http_status_code=status_code,
            record_type=RecordType.CNAME,
        )
    
    async def check_multiple(
        self,
        records: list[tuple[str, str, str]],
        concurrency: int = 10
    ) -> list[CheckResult]:
        """
        Check multiple subdomains concurrently.
        
        Args:
            records: List of (subdomain, target, record_type) tuples.
            concurrency: Maximum concurrent checks.
            
        Returns:
            List of CheckResult objects.
        """
        semaphore = asyncio.Semaphore(concurrency)
        
        async def check_with_semaphore(subdomain: str, target: str, record_type: str) -> CheckResult:
            async with semaphore:
                return await self.check_subdomain(subdomain, target, record_type)
        
        tasks = [
            check_with_semaphore(subdomain, target, record_type)
            for subdomain, target, record_type in records
        ]
        
        return await asyncio.gather(*tasks)


def run_checks(records: list[tuple[str, str, str]], concurrency: int = 10) -> list[CheckResult]:
    """
    Synchronous wrapper for running checks.
    
    Args:
        records: List of (subdomain, target, record_type) tuples.
        concurrency: Maximum concurrent checks.
        
    Returns:
        List of CheckResult objects.
    """
    checker = SubdomainChecker()
    return asyncio.run(checker.check_multiple(records, concurrency))
