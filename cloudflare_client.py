"""
Cloudflare API client for fetching zones and DNS records.
"""

from dataclasses import dataclass

import cloudflare
from cloudflare import Cloudflare

from config import CLOUDFLARE_API_TOKEN


@dataclass
class DNSRecord:
    """Represents a DNS record."""
    zone_id: str
    zone_name: str
    record_id: str
    name: str
    type: str
    content: str
    proxied: bool
    ttl: int


class CloudflareClient:
    """Cloudflare API wrapper for DNS operations."""
    
    def __init__(self, api_token: str | None = None):
        """
        Initialize the Cloudflare client.
        
        Args:
            api_token: Cloudflare API token. If None, uses CLOUDFLARE_API_TOKEN from config.
        """
        token = api_token or CLOUDFLARE_API_TOKEN
        if not token:
            raise ValueError(
                "Cloudflare API token is required. "
                "Set CLOUDFLARE_API_TOKEN environment variable or pass it directly."
            )
        self.client = Cloudflare(api_token=token)
    
    def get_all_zones(self) -> list[dict]:
        """
        Get all zones (domains) accessible by the API token.
        
        Returns:
            List of zone dictionaries with id, name, status, etc.
        """
        zones = []
        page = 1
        per_page = 50
        
        while True:
            response = self.client.zones.list(page=page, per_page=per_page)
            zones.extend(response.result)
            
            # Check if there are more pages
            if len(response.result) < per_page:
                break
            page += 1
        
        return zones
    
    def get_dns_records(self, zone_id: str, zone_name: str = "") -> list[DNSRecord]:
        """
        Get all DNS records for a specific zone.
        
        Args:
            zone_id: The zone ID.
            zone_name: The zone name (for reference in DNSRecord).
            
        Returns:
            List of DNSRecord objects.
        """
        records = []
        page = 1
        per_page = 100
        
        while True:
            response = self.client.dns.records.list(
                zone_id=zone_id,
                page=page,
                per_page=per_page
            )
            
            for record in response.result:
                records.append(DNSRecord(
                    zone_id=zone_id,
                    zone_name=zone_name,
                    record_id=record.id,
                    name=record.name,
                    type=record.type,
                    content=record.content,
                    proxied=getattr(record, 'proxied', False),
                    ttl=getattr(record, 'ttl', 1),
                ))
            
            # Check if there are more pages
            if len(response.result) < per_page:
                break
            page += 1
        
        return records
    
    def get_cname_records(self, zone_id: str, zone_name: str = "") -> list[DNSRecord]:
        """
        Get only CNAME records for a specific zone.
        
        Args:
            zone_id: The zone ID.
            zone_name: The zone name (for reference in DNSRecord).
            
        Returns:
            List of DNSRecord objects with type CNAME.
        """
        all_records = self.get_dns_records(zone_id, zone_name)
        return [r for r in all_records if r.type == "CNAME"]
    
    def get_all_cname_records(self) -> dict[str, list[DNSRecord]]:
        """
        Get all CNAME records from all zones.
        
        Returns:
            Dictionary mapping zone name to list of CNAME records.
        """
        result = {}
        zones = self.get_all_zones()
        
        for zone in zones:
            zone_id = zone.id
            zone_name = zone.name
            cname_records = self.get_cname_records(zone_id, zone_name)
            if cname_records:
                result[zone_name] = cname_records
        
        return result
    
    def get_external_records(self, zone_id: str, zone_name: str = "") -> list[DNSRecord]:
        """
        Get DNS records that point to external services (not proxied through Cloudflare).
        These are the most likely candidates for subdomain takeover.
        
        Args:
            zone_id: The zone ID.
            zone_name: The zone name.
            
        Returns:
            List of DNSRecord objects.
        """
        all_records = self.get_dns_records(zone_id, zone_name)
        # Filter for CNAME records and non-proxied A/AAAA records
        return [
            r for r in all_records 
            if r.type == "CNAME" or (r.type in ("A", "AAAA") and not r.proxied)
        ]
