#!/usr/bin/env python3
"""
Subdomain Takeover Checker for Cloudflare

Fetches DNS records from Cloudflare and checks for subdomain takeover vulnerabilities.
"""

import argparse
import sys
from collections import defaultdict

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.tree import Tree

import config
from checker import CheckResult, RecordType, SubdomainChecker, VulnerabilityStatus, run_checks
from cloudflare_client import CloudflareClient, DNSRecord
from fingerprints import get_service_by_cname, is_cloud_provider_ip


console = Console()


def print_banner():
    """Print the application banner."""
    banner = """
╔═══════════════════════════════════════════════╗
║     Subdomain Takeover Checker v1.0           ║
║     Cloudflare DNS Scanner                    ║
╚═══════════════════════════════════════════════╝
    """
    console.print(banner, style="bold cyan")


def get_status_style(status: VulnerabilityStatus) -> str:
    """Get Rich style for a vulnerability status."""
    return {
        VulnerabilityStatus.VULNERABLE: "bold red",
        VulnerabilityStatus.POTENTIALLY_VULNERABLE: "bold yellow",
        VulnerabilityStatus.SAFE: "bold green",
        VulnerabilityStatus.ERROR: "bold magenta",
        VulnerabilityStatus.UNKNOWN: "dim",
        VulnerabilityStatus.DANGLING: "bold red",
    }.get(status, "white")


def get_status_icon(status: VulnerabilityStatus) -> str:
    """Get icon for a vulnerability status."""
    return {
        VulnerabilityStatus.VULNERABLE: "[!]",
        VulnerabilityStatus.POTENTIALLY_VULNERABLE: "[?]",
        VulnerabilityStatus.SAFE: "[OK]",
        VulnerabilityStatus.ERROR: "[E]",
        VulnerabilityStatus.UNKNOWN: "[-]",
        VulnerabilityStatus.DANGLING: "[!!]",
    }.get(status, "[ ]")


def print_results_tree(results_by_zone: dict[str, list[CheckResult]], show_safe: bool = False):
    """Print results in a tree format."""
    for zone_name, results in results_by_zone.items():
        # Filter results if not showing safe
        if not show_safe:
            results = [
                r for r in results
                if r.status in (
                    VulnerabilityStatus.VULNERABLE,
                    VulnerabilityStatus.POTENTIALLY_VULNERABLE,
                    VulnerabilityStatus.DANGLING,
                    VulnerabilityStatus.ERROR,
                )
            ]
        
        if not results:
            continue
        
        tree = Tree(f"[bold blue]Zone: {zone_name}[/bold blue]")
        
        for result in results:
            style = get_status_style(result.status)
            icon = get_status_icon(result.status)
            
            # Create subdomain branch with appropriate record type
            record_type_str = result.record_type.value if result.record_type else "CNAME"
            subdomain_label = f"{result.subdomain} [dim]→ {record_type_str} → {result.cname_target}[/dim]"
            branch = tree.add(subdomain_label)
            
            # Add status info
            status_text = f"[{style}]{icon} {result.status.value}[/{style}]"
            if result.service:
                status_text += f" - {result.service.name}"
            elif result.cloud_provider:
                status_text += f" - {result.cloud_provider.name}"
            if result.matched_fingerprint:
                status_text += f' - "{result.matched_fingerprint[:50]}..."'
            elif result.reason:
                status_text += f" - {result.reason}"
            
            branch.add(status_text)
        
        console.print(tree)
        console.print()


def print_summary(all_results: list[CheckResult]):
    """Print summary statistics."""
    counts = defaultdict(int)
    for result in all_results:
        counts[result.status] += 1
    
    # Count by record type
    cname_count = sum(1 for r in all_results if r.record_type == RecordType.CNAME)
    a_count = sum(1 for r in all_results if r.record_type in (RecordType.A, RecordType.AAAA))
    
    table = Table(title="Summary", show_header=True, header_style="bold")
    table.add_column("Status", style="dim")
    table.add_column("Count", justify="right")
    
    table.add_row(
        "[bold red]VULNERABLE[/bold red]",
        str(counts[VulnerabilityStatus.VULNERABLE])
    )
    table.add_row(
        "[bold red]DANGLING (A Record)[/bold red]",
        str(counts[VulnerabilityStatus.DANGLING])
    )
    table.add_row(
        "[bold yellow]POTENTIALLY VULNERABLE[/bold yellow]",
        str(counts[VulnerabilityStatus.POTENTIALLY_VULNERABLE])
    )
    table.add_row(
        "[bold green]SAFE[/bold green]",
        str(counts[VulnerabilityStatus.SAFE])
    )
    table.add_row(
        "[dim]UNKNOWN[/dim]",
        str(counts[VulnerabilityStatus.UNKNOWN])
    )
    table.add_row(
        "[bold magenta]ERROR[/bold magenta]",
        str(counts[VulnerabilityStatus.ERROR])
    )
    table.add_row("", "")
    table.add_row(
        "[bold]TOTAL[/bold]",
        str(len(all_results)),
        style="bold"
    )
    table.add_row(
        "[dim]  - CNAME records[/dim]",
        str(cname_count)
    )
    table.add_row(
        "[dim]  - A/AAAA records[/dim]",
        str(a_count)
    )
    
    console.print(table)


def print_vulnerable_list(all_results: list[CheckResult]):
    """Print a simple list of vulnerable subdomains."""
    vulnerable = [
        r for r in all_results
        if r.status in (VulnerabilityStatus.VULNERABLE, VulnerabilityStatus.DANGLING)
    ]
    
    if not vulnerable:
        console.print("\n[bold green]No vulnerable subdomains found![/bold green]")
        return
    
    console.print("\n[bold red]Vulnerable Subdomains:[/bold red]\n")
    
    table = Table(show_header=True, header_style="bold red")
    table.add_column("Subdomain")
    table.add_column("Type")
    table.add_column("Target/IP")
    table.add_column("Service/Provider")
    table.add_column("Reason")
    
    for result in vulnerable:
        service_name = "Unknown"
        if result.service:
            service_name = result.service.name
        elif result.cloud_provider:
            service_name = result.cloud_provider.name
        
        table.add_row(
            result.subdomain,
            result.record_type.value if result.record_type else "CNAME",
            result.cname_target,
            service_name,
            result.matched_fingerprint or result.reason,
        )
    
    console.print(table)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Check Cloudflare DNS records for subdomain takeover vulnerabilities."
    )
    parser.add_argument(
        "--zone",
        "-z",
        help="Check specific zone only (domain name)",
        default=None,
    )
    parser.add_argument(
        "--timeout",
        "-t",
        type=int,
        default=config.HTTP_TIMEOUT,
        help=f"HTTP timeout in seconds (default: {config.HTTP_TIMEOUT})",
    )
    parser.add_argument(
        "--concurrency",
        "-c",
        type=int,
        default=config.MAX_CONCURRENT_REQUESTS,
        help=f"Max concurrent requests (default: {config.MAX_CONCURRENT_REQUESTS})",
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Show all results, not just vulnerable",
    )
    parser.add_argument(
        "--all",
        "-a",
        action="store_true",
        help="Check all CNAME records, not just known vulnerable services",
    )
    parser.add_argument(
        "--include-a",
        "-A",
        action="store_true",
        help="Also check A/AAAA records for dangling IPs (cloud provider IPs)",
    )
    parser.add_argument(
        "--a-only",
        action="store_true",
        help="Only check A/AAAA records (skip CNAME)",
    )
    parser.add_argument(
        "--token",
        help="Cloudflare API token (or set CLOUDFLARE_API_TOKEN env var)",
        default=None,
    )
    
    args = parser.parse_args()
    
    # Print banner
    print_banner()
    
    # Get API token
    api_token = args.token or config.CLOUDFLARE_API_TOKEN
    if not api_token:
        console.print(
            "[bold red]Error:[/bold red] Cloudflare API token is required.\n"
            "Set CLOUDFLARE_API_TOKEN environment variable or use --token flag.\n\n"
            "Get your API token from: https://dash.cloudflare.com/profile/api-tokens\n"
            "Required permissions: Zone:Read, DNS:Read",
            style="red"
        )
        sys.exit(1)
    
    try:
        # Initialize Cloudflare client
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            # Fetch zones
            progress.add_task(description="Connecting to Cloudflare API...", total=None)
            cf_client = CloudflareClient(api_token)
            
            task = progress.add_task(description="Fetching zones...", total=None)
            zones = cf_client.get_all_zones()
            progress.update(task, description=f"Found {len(zones)} zones")
            
            # Filter to specific zone if requested
            if args.zone:
                zones = [z for z in zones if z.name == args.zone]
                if not zones:
                    console.print(f"[bold red]Error:[/bold red] Zone '{args.zone}' not found.")
                    sys.exit(1)
            
            # Collect all DNS records to check
            # Format: (zone_name, subdomain, target, record_type)
            all_records: list[tuple[str, str, str, str]] = []
            
            for zone in zones:
                task = progress.add_task(
                    description=f"Fetching DNS records for {zone.name}...",
                    total=None
                )
                
                dns_records = cf_client.get_dns_records(zone.id, zone.name)
                cname_count = 0
                a_count = 0
                
                for record in dns_records:
                    # Handle CNAME records
                    if record.type == "CNAME" and not args.a_only:
                        service = get_service_by_cname(record.content)
                        if service or args.all:
                            all_records.append((zone.name, record.name, record.content, "CNAME"))
                            cname_count += 1
                    
                    # Handle A/AAAA records
                    elif record.type in ("A", "AAAA") and (args.include_a or args.a_only):
                        # Only check non-proxied records (proxied = behind Cloudflare)
                        if not record.proxied:
                            # Check if IP is from cloud provider (higher risk)
                            # or check all if --all flag is set
                            is_cloud, _ = is_cloud_provider_ip(record.content)
                            if is_cloud or args.all:
                                all_records.append((zone.name, record.name, record.content, record.type))
                                a_count += 1
                
                progress.update(
                    task,
                    description=f"{zone.name}: {cname_count} CNAME, {a_count} A/AAAA records"
                )
        
        if not all_records:
            console.print("\n[bold yellow]No DNS records to check found.[/bold yellow]")
            if not args.include_a and not args.a_only:
                console.print("Use --include-a to also check A/AAAA records for dangling IPs.")
            console.print("Use --all to check all records regardless of service/provider.")
            return
        
        # Count by type
        cname_total = sum(1 for r in all_records if r[3] == "CNAME")
        a_total = sum(1 for r in all_records if r[3] in ("A", "AAAA"))
        
        console.print(f"\n[bold]Found {len(all_records)} records to check[/bold]")
        if cname_total:
            console.print(f"  - {cname_total} CNAME records")
        if a_total:
            console.print(f"  - {a_total} A/AAAA records")
        console.print()
        
        # Run vulnerability checks
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task(
                description=f"Checking {len(all_records)} subdomains for takeover vulnerabilities...",
                total=None
            )
            
            # Format: (subdomain, target, record_type)
            records_to_check = [(subdomain, target, rec_type) for _, subdomain, target, rec_type in all_records]
            results = run_checks(records_to_check, concurrency=args.concurrency)
            
            progress.update(task, description="Vulnerability checks complete!")
        
        # Organize results by zone
        results_by_zone: dict[str, list[CheckResult]] = defaultdict(list)
        for (zone_name, _, _, _), result in zip(all_records, results):
            results_by_zone[zone_name].append(result)
        
        # Print results
        console.print()
        print_results_tree(results_by_zone, show_safe=args.verbose)
        print_vulnerable_list(results)
        console.print()
        print_summary(results)
        
        # Exit with error code if vulnerabilities found
        vulnerable_count = sum(
            1 for r in results
            if r.status in (VulnerabilityStatus.VULNERABLE, VulnerabilityStatus.DANGLING)
        )
        if vulnerable_count > 0:
            sys.exit(1)
        
    except ValueError as e:
        console.print(f"[bold red]Configuration Error:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:
        console.print(f"[bold red]Error:[/bold red] {e}")
        if args.verbose:
            console.print_exception()
        sys.exit(1)


if __name__ == "__main__":
    main()
