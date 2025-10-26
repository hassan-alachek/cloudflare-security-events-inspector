import os
import requests
from datetime import datetime, timedelta, timezone
import json
import ssl
import certifi
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
import logging
import tarfile
import polars as pl
import boto3
from botocore.exceptions import ClientError, NoCredentialsError
import traceback

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

ssm_client = boto3.client('ssm', region_name='eu-central-1')


def get_ssm_parameter(parameter_name, with_decryption=True):
    """Fetch parameter from SSM Parameter Store"""
    try:
        response = ssm_client.get_parameter(
            Name=parameter_name,
            WithDecryption=with_decryption
        )
        return response['Parameter']['Value']
    except Exception as e:
        logger.error(f"Error fetching SSM parameter {parameter_name}: {e}")
        return None


API_TOKEN = get_ssm_parameter('/management/cloudflare/CLOUDFLARE_API_TOKEN')
if not API_TOKEN:
    raise ValueError("Failed to fetch CLOUDFLARE_API_TOKEN from SSM Parameter Store")

SLACK_BOT_TOKEN = get_ssm_parameter('/management/slack/CLOUDFLARE_SLACK_BOT_TOKEN')
SLACK_CHANNEL_ID = os.environ.get("SLACK_CHANNEL_ID")
HOURS_TO_QUERY = int(os.environ.get("HOURS_TO_QUERY", "24")) # Default to 24 hours
ENABLE_SLACK = bool(SLACK_BOT_TOKEN and SLACK_CHANNEL_ID)
BUCKET_NAME = os.environ.get("BUCKET_NAME", "cloudflare-security-report-inspector")
AWS_DEFAULT_REGION = os.environ.get("AWS_DEFAULT_REGION", "eu-central-1")


ssl_context = ssl.create_default_context(cafile=certifi.where())


headers = {
    "Authorization": f"Bearer {API_TOKEN}",
    "Content-Type": "application/json"
}


graphql_query = """
query ListFirewallEvents($zoneTag: string!, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: int!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      firewallEventsAdaptive(
        filter: $filter
        limit: $limit
        orderBy: [datetime_DESC]
      ) {
        action
        clientAsn
        clientASNDescription
        clientCountryName
        clientIP
        clientRequestHTTPHost
        clientRequestHTTPMethodName
        clientRequestHTTPProtocol
        clientRequestPath
        clientRequestQuery
        datetime
        rayName
        ruleId
        source
        userAgent
      }
    }
  }
}
"""



def iso_format(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_time_range(hours: int = 24) -> tuple[datetime, datetime]:
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)
    return start_time, end_time


def fetch_zones() -> list[dict]:
    logger.info("Fetching all zones from Cloudflare account...")
    url = "https://api.cloudflare.com/client/v4/zones"
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        response.raise_for_status()
        data = response.json()
        
        if data.get("success"):
            zones = data.get("result", [])
            logger.info(f"[+] Found {len(zones)} zone(s)\n")
            return zones
        else:
            logger.error("[!] Failed to fetch zones")
            errors = data.get("errors", [])
            for error in errors:
                logger.error(f"[-] Error: {error.get('message')}")
            return []
    except Exception as e:
        logger.error(f"[-] Error fetching zones: {e}")
        return []


# Function to fetch custom firewall rules (DEPRECATED API)
def fetch_custom_firewall_rules(zone_id: str) -> dict:
    """
    Fetch custom firewall rules from the deprecated firewall rules endpoint.
    
    API Status: DEPRECATED - Use Ruleset Engine instead (Clouflare docs)
    Endpoint: /zones/{zone_id}/firewall/rules
    Doc Link: https://developers.cloudflare.com/api/resources/firewall/subresources/rules/methods/list/#(params)%20default%20%3E%20(param)%20id%20%3E%20(schema)
    
    Pagination Details:
    - page: Page number (minimum 1, default 1)
    - per_page: Items per page (maximum 100, minimum 5, default 25)
    - Response includes result_info with: count, page, per_page, total_count

    Returns:
        dict: Rule mapping {rule_id: {"name": str, "type": str}}
    """
    rule_mapping = {}
    page = 1
    per_page = 100 
    total_fetched = 0
    
    try:
        while True:
            url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/firewall/rules"
            params = {
                "page": page,
                "per_page": per_page
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            response.raise_for_status()
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get("success"):
                    rules = data.get("result", [])
                    result_info = data.get("result_info", {})
                    
                    # Log pagination info
                    current_count = result_info.get("count", len(rules))
                    total_count = result_info.get("total_count", 0)
                    current_page = result_info.get("page", page)
                    
                    if page == 1:
                        logger.info(f"[+] Custom Firewall Rules - Total: {total_count} rule(s)")
                    
                    # Process rules from current page
                    for rule in rules:
                        rule_id = rule.get("id")
                        description = rule.get("description", rule.get("ref", "Unnamed Custom Rule"))
                        if rule_id:
                            rule_mapping[rule_id] = {
                                "name": description,
                                "type": "Custom Firewall Rule"
                            }
                    
                    total_fetched += len(rules)
                    
                    if current_count < per_page or total_fetched >= total_count:
                        break
                    
                    page += 1
                else:
                    errors = data.get("errors", [])
                    for error in errors:
                        logger.error(f"[-] API Error: {error.get('message', 'Unknown error')}")
                    break
            else:
                break
        
        if total_fetched > 0:
            logger.info(f"[+] Fetched {total_fetched} custom firewall rule(s) across {page} page(s)")
            
    except Exception as e:
        logger.error(f"[-] Could not fetch custom rules: {e}")
        return {}

    return rule_mapping


# Function to fetch rate limiting rules (DEPRECATED API)
def fetch_rate_limit_rules(zone_id: str) -> dict:
    """
    Fetch rate limiting rules from the deprecated rate limits endpoint.
    
    API Status: DEPRECATED - Use Rate Limiting in Ruleset Engine instead
    Endpoint: /zones/{zone_id}/rate_limits
    
    Pagination Details:
    - page: Page number (minimum 1, default 1)
    - per_page: Items per page (maximum 1000, minimum 1, default 20)
    - per_page must be 1 or a multiple of 5 (5, 10, 15, 20, etc.)
    - Response includes result_info with: count, page, per_page, total_count
    
    Returns:
        dict: Rule mapping {rule_id: {"name": str, "type": str}}
    """
    rule_mapping = {}
    page = 1
    per_page = 100
    total_fetched = 0
    
    try:
        while True:
            url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rate_limits"
            params = {
                "page": page,
                "per_page": per_page
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            response.raise_for_status()

            if response.status_code == 200:
                data = response.json()
                
                if data.get("success"):
                    rules = data.get("result", [])
                    result_info = data.get("result_info", {})
                    
                    current_count = result_info.get("count", len(rules))
                    total_count = result_info.get("total_count", 0)
                    current_page = result_info.get("page", page)
                    
                    if page == 1:
                        logger.info(f"[+] Rate Limiting Rules - Total: {total_count} rule(s)")
                    
                    for rule in rules:
                        rule_id = rule.get("id")
                        description = rule.get("description", "Rate Limit Rule")
                        if rule_id:
                            rule_mapping[rule_id] = {
                                "name": description,
                                "type": "Rate Limit Rule"
                            }
                    
                    total_fetched += len(rules)
                    
                    if current_count < per_page or total_fetched >= total_count:
                        break
                    
                    page += 1
                else:
                    errors = data.get("errors", [])
                    for error in errors:
                        logger.error(f"[-] API Error: {error.get('message', 'Unknown error')}")
                    break
            else:
                break
        
        if total_fetched > 0:
            logger.info(f"[+] Fetched {total_fetched} rate limiting rule(s) across {page} page(s)")
            
    except Exception as e:
        logger.error(f"[-] Could not fetch rate limit rules: {e}")
        return {}
    
    return rule_mapping


# Function to fetch rulesets and their rules (CURRENT API)
def fetch_rulesets(zone_id: str) -> dict:
    """
    Fetch all rulesets and their rules from the Ruleset Engine.
    
    API Status: CURRENT - This is the modern unified approach
    Endpoint: /zones/{zone_id}/rulesets
    
    Pagination Details:
    - Uses cursor-based pagination (not page numbers)
    - per_page: Items per page (maximum 50, minimum 1)
    - cursor: Obtained from result_info.cursors.after in response
    - Continue until no cursor is returned
    
    This includes:
    - WAF Managed Rules (new system)
    - Custom Rules (new system)
    - Rate Limiting (new system)
    - DDoS rules
    - Transform rules
    
    Returns:
        dict: Rule mapping {rule_id: {"name": str, "type": str}}
    """
    rule_mapping = {}
    cursor = None
    per_page = 50
    total_fetched = 0
    page_count = 0
    
    try:
        while True:
            page_count += 1
            
            url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets"
            params = {"per_page": per_page}
            

            if cursor:
                params["cursor"] = cursor
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            response.raise_for_status()

            if response.status_code == 200:
                data = response.json()
                
                if page_count == 1:
                    logger.info(f"[+] Fetching rulesets (cursor-based pagination)...")

                if data.get("success"):
                    rulesets = data.get("result", [])
                    ruleset_count = 0
                    total_rules = 0
                    
                    for ruleset in rulesets:
                        ruleset_id = ruleset.get("id")
                        ruleset_name = ruleset.get("name", "Ruleset")
                        ruleset_kind = ruleset.get("kind", "")
                        phase = ruleset.get("phase", "")
                        
                        if ruleset_id:
                            rule_mapping[ruleset_id] = {
                                "name": ruleset_name,
                                "type": f"{ruleset_kind.title()} Ruleset" if ruleset_kind else "Ruleset"
                            }
                            ruleset_count += 1
                        
                        # Fetch detailed rules within each ruleset
                        rules = ruleset.get("rules", [])
                        if not rules and ruleset_id:
                            try:
                                rules_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/rulesets/{ruleset_id}"
                                rules_response = requests.get(rules_url, headers=headers, timeout=30)
                                rules_response.raise_for_status()

                                if rules_response.status_code == 200:
                                    rules_data = rules_response.json()
                                    if rules_data.get("success"):
                                        rules = rules_data.get("result", {}).get("rules", [])
                            except Exception as e:
                                logger.error(f"[-] Could not fetch rules for ruleset {ruleset_id}: {e}")
                                pass
                        
                        for rule in rules:
                            rule_id = rule.get("id")
                            rule_description = rule.get("description", rule.get("action", ""))
                            rule_ref = rule.get("ref", "")
                            
                            if rule_id:
                                if rule_description:
                                    name = rule_description
                                elif rule_ref:
                                    name = f"{ruleset_name} - {rule_ref}"
                                else:
                                    name = f"{ruleset_name} - Rule"
                                
                                rule_mapping[rule_id] = {
                                    "name": name,
                                    "type": f"{ruleset_kind.title()} Rule" if ruleset_kind else "Ruleset Rule"
                                }
                                total_rules += 1
                    
                    total_fetched += len(rulesets)
                    
                    # Check for next cursor in result_info
                    result_info = data.get("result_info", {})
                    cursors = result_info.get("cursors", {})
                    next_cursor = cursors.get("after")
                    
                    if not next_cursor:
                        break
                    
                    cursor = next_cursor
                else:
                    errors = data.get("errors", [])
                    for error in errors:
                        logger.error(f"[-] API Error: {error.get('message', 'Unknown error')}")
                    break
            else:
                break
        
        if total_fetched > 0:
            total_rules_count = sum(1 for rule_id, rule_data in rule_mapping.items() 
                                   if "Rule" in rule_data.get("type", ""))
            logger.info(f"[+] Fetched {total_fetched} ruleset(s) with {total_rules_count} individual rule(s) across {page_count} page(s)")
            
    except Exception as e:
        logger.error(f"[-] Could not fetch rulesets: {e}")
        return {}
    
    return rule_mapping


# Function to fetch WAF packages and rules (DEPRECATED API)
def fetch_waf_packages(zone_id: str) -> dict:
    """
    Fetch legacy WAF packages and their rules.
    
    API Status: DEPRECATED - Use WAF Managed Rules in Ruleset Engine instead
    Endpoint: /zones/{zone_id}/firewall/waf/packages
    
    Pagination Details (for packages):
    - page: Page number (minimum 1, default 1)
    - per_page: Items per page (maximum 100, minimum 5, default 50)
    - Response includes result_info with: count, page, per_page, total_count
    
    Pagination Details (for rules in each package):
    - Same pagination parameters apply to the rules endpoint
    
    Returns:
        dict: Rule mapping {rule_id: {"name": str, "type": str}}
    """
    rule_mapping = {}
    page = 1
    per_page = 100 
    total_packages_fetched = 0
    
    try:
        while True:
            url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/firewall/waf/packages"
            params = {
                "page": page,
                "per_page": per_page
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=30)
            response.raise_for_status()
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get("success"):
                    packages = data.get("result", [])
                    result_info = data.get("result_info", {})
                    
                    current_count = result_info.get("count", len(packages))
                    total_count = result_info.get("total_count", 0)
                    
                    if page == 1:
                        logger.info(f"[+] WAF Packages - Total: {total_count} package(s)")
                    
                    waf_rules_count = 0
                    
                    for package in packages:
                        package_id = package.get("id")
                        package_name = package.get("name", "WAF Package")
                        
                        if package_id:
                            rules_page = 1
                            rules_per_page = 100
                            
                            while True:
                                try:
                                    rules_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/firewall/waf/packages/{package_id}/rules"
                                    rules_params = {
                                        "page": rules_page,
                                        "per_page": rules_per_page
                                    }
                                    
                                    rules_response = requests.get(rules_url, headers=headers, params=rules_params, timeout=30)
                                    rules_response.raise_for_status()
                                    
                                    if rules_response.status_code == 200:
                                        rules_data = rules_response.json()
                                        
                                        if rules_data.get("success"):
                                            rules = rules_data.get("result", [])
                                            rules_result_info = rules_data.get("result_info", {})
                                            
                                            rules_current_count = rules_result_info.get("count", len(rules))
                                            rules_total_count = rules_result_info.get("total_count", 0)
                                            
                                            for rule in rules:
                                                rule_id = rule.get("id")
                                                rule_description = rule.get("description", f"{package_name} Rule")
                                                
                                                if rule_id:
                                                    rule_mapping[rule_id] = {
                                                        "name": rule_description,
                                                        "type": "WAF Managed Rule"
                                                    }
                                                    waf_rules_count += 1
                                            
                                            if rules_current_count < rules_per_page or rules_page * rules_per_page >= rules_total_count:
                                                break
                                            
                                            rules_page += 1
                                        else:
                                            break
                                    else:
                                        break
                                        
                                except Exception as e:
                                    logger.error(f"[-] Could not fetch rules for package {package_id}: {e}")
                                    break
                    
                    total_packages_fetched += len(packages)
                    
                    if current_count < per_page or total_packages_fetched >= total_count:
                        break
                    
                    page += 1
                else:
                    errors = data.get("errors", [])
                    for error in errors:
                        logger.error(f"[-] API Error: {error.get('message', 'Unknown error')}")
                    break
            else:
                break
        
        if waf_rules_count > 0:
            logger.info(f"[+] Fetched {waf_rules_count} WAF managed rule(s) from {total_packages_fetched} package(s) across {page} page(s)")
            
    except Exception as e:
        logger.error(f"[-] Could not fetch WAF packages: {e}")
    
    return rule_mapping



def fetch_all_rules(zone_id: str, zone_name: str) -> dict:
    """
    Fetch all clouflare rules for a zone to map rule IDs to names.
    
    This function aggregates rules from multiple sources:
    - Custom Firewall Rules (deprecated API, for backward compatibility)
    - Rate Limiting Rules (deprecated API, for backward compatibility)
    - Rulesets (current unified API)
    - WAF Packages (deprecated API, for backward compatibility)
    
    Args:
        zone_id (str): The Cloudflare zone ID
        zone_name (str): The zone name for logging
    
    Returns:
        dict: Complete rule mapping {rule_id: {"name": str, "type": str}}
    """
    logger.info(f"[+] Fetching firewall rules for zone: {zone_name}")
    
    rule_mapping = {}
    
    # Fetch from all endpoints and merge results
    # 1. Custom Firewall Rules (deprecated)
    custom_rules = fetch_custom_firewall_rules(zone_id)
    rule_mapping.update(custom_rules)
    
    # 2. Rate Limiting Rules (deprecated)
    rate_limit_rules = fetch_rate_limit_rules(zone_id)
    rule_mapping.update(rate_limit_rules)
    
    # 3. Rulesets (current/recommended approach)
    rulesets = fetch_rulesets(zone_id)
    rule_mapping.update(rulesets)
    
    # 4. WAF Packages (deprecated)
    waf_packages = fetch_waf_packages(zone_id)
    rule_mapping.update(waf_packages)
    
    return rule_mapping



def fetch_firewall_events(zone_id: str, zone_name: str, start_time: datetime, end_time: datetime) -> list:
    """Fetch ALL firewall events for a zone using pagination."""
    logger.info(f"[+] Fetching events for zone: {zone_name} (ID: {zone_id})")
    
    all_events = []
    batch_size = 10000
    current_end_time = end_time
    fetch_count = 0
    
    while True:
        fetch_count += 1
        
        payload = {
            "query": graphql_query,
            "variables": {
                "zoneTag": zone_id,
                "limit": batch_size,
                "filter": {
                    "datetime_geq": iso_format(start_time),
                    "datetime_leq": iso_format(current_end_time),
                    "action": "block"
                }
            }
        }
        
        try:
            response = requests.post(
                url="https://api.cloudflare.com/client/v4/graphql",
                headers=headers,
                json=payload,
                timeout=30,
            )
            response.raise_for_status()
            data = response.json()
            
            if data.get("errors"):
                logger.error(f"[-] GraphQL errors for zone {zone_name}:")
                for error in data["errors"]:
                    logger.error(f"[-] {error.get('message')}")
                break
            
            zones_data = data.get("data", {}).get("viewer", {}).get("zones", [])
            if zones_data and len(zones_data) > 0:
                events = zones_data[0].get("firewallEventsAdaptive", [])
                
                if not events:
                    break
                
                all_events.extend(events)
                logger.info(f"[+] Batch {fetch_count}: Fetched {len(events)} events (Total: {len(all_events)})")
                
                if len(events) < batch_size:
                    break
                
                last_event_time = events[-1].get("datetime")
                if last_event_time:
                    # local import 
                    from dateutil import parser
                    last_dt = parser.isoparse(last_event_time)
                    current_end_time = last_dt - timedelta(milliseconds=1)
                    
                    if current_end_time <= start_time:
                        break
                else:
                    break
            else:
                break
                
        except Exception as e:
            logger.error(f"[-] Error fetching events for zone {zone_name} (batch {fetch_count}): {e}")
            break
    
    logger.info(f"[+] Total: {len(all_events)} blocked event(s) from {fetch_count} batch(es)")
    return all_events


def save_to_json(all_events: list, filename: str = "firewall_events_all_zones.json") -> str:
    filename = f"/tmp/firewall_events_all_zones_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, "w") as f:
        json.dump(all_events, f, indent=2)
    
    logger.info(f"[+] Events saved to '{filename}'")

    return filename
    


def save_to_csv(all_events: list, filename: str = "firewall_events_all_zones.csv") -> str:
    """
    Save events to CSV using Polars
    
    Args:
        all_events (list): List of event dictionaries
        filename (str): Output CSV filename
    """
    try:
        logger.info(f"Saving events to CSV...")
        df = pl.DataFrame(all_events)
        # df = df.select(sorted(df.columns))
        
        filename = f"/tmp/firewall_events_all_zones_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

        logger.info(f"Writing CSV file to '{filename}'...")
        df.write_csv(filename, separator=",", quote_style="necessary")
        
        logger.info(f"[+] Successfully saved {len(df)} events to '{filename}'")
        logger.info(f"    Columns: {len(df.columns)}, Rows: {len(df)}")
        
        return filename
        
    except Exception as e:
        logger.error(f"Error saving events to CSV with Polars: {e}")
        raise




def save_to_compressed_archive(json_filename: str, csv_filename: str, base_filename: str = "firewall_events_all_zones") -> tuple[str, bool, float, float]:
    """
    Save events to a timestamped tar.gz archive containing both JSON and CSV files.
    
    This function:
    - Creates timestamped JSON and CSV files
    - Compresses both into a single .tar.gz archive
    - Deletes the original JSON and CSV files after compression
    
    Args:
        json_filename (str): Path to the JSON file to compress
        csv_filename (str): Path to the CSV file to compress
        base_filename (str): Base filename without extension (default: "firewall_events_all_zones")
    
    Returns:
        tuple: (archive_filename: str, success: bool, original_size_mb: float, compressed_size_mb: float)
    """
    try:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        

        archive_filename = f"/tmp/{base_filename}_{timestamp}.tar.gz"
        
        logger.info(f"\n{'='*60}")
        logger.info("Creating timestamped compressed archive")
        logger.info(f"{'='*60}")
        
        json_size = os.path.getsize(json_filename)
        json_size_mb = json_size / (1024 * 1024)
        logger.info(f"JSON file size: ({json_size_mb:.2f} MB)")
        
        csv_size = os.path.getsize(csv_filename)
        csv_size_mb = csv_size / (1024 * 1024)
        logger.info(f"CSV file size: ({csv_size_mb:.2f} MB)")
        
        total_size = json_size + csv_size
        total_size_mb = total_size / (1024 * 1024)
        
        with tarfile.open(archive_filename, "w:gz", compresslevel=9) as tar:
            tar.add(json_filename, arcname=os.path.basename(json_filename))
            tar.add(csv_filename, arcname=os.path.basename(csv_filename))
        
        archive_size = os.path.getsize(archive_filename)
        archive_size_mb = archive_size / (1024 * 1024)
        compression_ratio = (1 - archive_size / total_size) * 100 if total_size > 0 else 0
        
        logger.info(f"Created archive file size: ({archive_size_mb:.2f} MB)")
        
        logger.info(f"Cleaning up original files...")
        os.remove(json_filename)
        logger.info(f"Deleted {json_filename}")
        os.remove(csv_filename)
        logger.info(f"Deleted {csv_filename}")
        
        logger.info(f"Summary:")
        logger.info(f"      Archive: {archive_filename}")
        logger.info(f"      Original size: {total_size_mb:.2f} MB (JSON: {json_size_mb:.2f} MB + CSV: {csv_size_mb:.2f} MB)")
        logger.info(f"      Compressed size: {archive_size_mb:.2f} MB")
        logger.info(f"      Compression ratio: {compression_ratio:.1f}%")
        logger.info(f"{'='*60}\n")
        
        logger.info(f"[+] Successfully created compressed archive: {archive_filename}")
        
        return archive_filename, True, total_size_mb, archive_size_mb
        
    except Exception as e:
        logger.error(f"[-] Error creating compressed archive: {e}")
        logger.error(f"[-] Traceback: {traceback.format_exc()}")
        

        for filename in [json_filename, csv_filename, archive_filename]:
            if 'filename' in locals() and os.path.exists(filename):
                try:
                    os.remove(filename)
                    logger.info(f"Cleaned up partial file: {filename}")
                except:
                    pass
        
        return "", False, 0.0, 0.0



def upload_to_s3(archive_filename: str, bucket_name: str, s3_key: str = None, aws_region: str = None, presigned_url_expiration: int = 604800) -> tuple[bool, str, str, float]:
    """
    Upload the compressed archive file to an Amazon S3 bucket and generate a presigned URL.
    
    This function:
    - Uploads the tar.gz archive to the specified S3 bucket
    - Uses multipart upload for large files
    - Provides progress tracking
    - Generates a presigned URL for temporary access
    - Handles AWS credentials from environment variables or IAM roles
    
    Args:
        archive_filename (str): Path to the archive file to upload
        bucket_name (str): Name of the S3 bucket
        s3_key (str, optional): S3 object key (path within bucket). 
                                If None, uses the archive filename
        aws_region (str, optional): AWS region.
                                    If None, uses AWS_DEFAULT_REGION env var
        presigned_url_expiration (int): Expiration time for presigned URL in seconds.
                                        Default is 604800 (7 days)
    
    Returns:
        tuple: (success: bool, s3_url: str, presigned_url: str, file_size_mb: float)
    """
    if not os.path.exists(archive_filename):
        logger.error(f"Archive file not found: {archive_filename}")
        return False, None, None, 0
    
    try:
        file_size = os.path.getsize(archive_filename)
        file_size_mb = file_size / (1024 * 1024)
        
        if s3_key is None:
            s3_key = os.path.basename(archive_filename)
        
        logger.info(f"\n{'='*60}")
        logger.info("Uploading to Amazon S3")
        logger.info(f"{'='*60}")
        logger.info(f"File: {archive_filename}")
        logger.info(f"Size: {file_size_mb:.2f} MB")
        logger.info(f"Bucket: {bucket_name}")
        logger.info(f"S3 Key: {s3_key}")
        

        s3_client_kwargs = {}
        if aws_region:
            s3_client_kwargs['region_name'] = aws_region
        
        s3_client = boto3.client('s3', **s3_client_kwargs)
        

        if not aws_region:
            try:
                bucket_location = s3_client.get_bucket_location(Bucket=bucket_name)
                aws_region = bucket_location.get('LocationConstraint') or 'eu-central-1'
            except Exception:
                aws_region = AWS_DEFAULT_REGION
        
        logger.info(f"Region: {aws_region}")
        
        logger.info("Starting upload...")
        
        class ProgressPercentage:
            def __init__(self, filename):
                self._filename = filename
                self._size = float(os.path.getsize(filename))
                self._seen_so_far = 0
                self._last_percentage = 0
            
            def __call__(self, bytes_amount):
                self._seen_so_far += bytes_amount
                percentage = (self._seen_so_far / self._size) * 100
                

                if int(percentage / 10) > int(self._last_percentage / 10):
                    logger.info(
                        f"  Upload progress: {self._seen_so_far / (1024 * 1024):.2f} MB / "
                        f"{self._size / (1024 * 1024):.2f} MB ({percentage:.1f}%)"
                    )
                self._last_percentage = percentage
        

        s3_client.upload_file(
            archive_filename,
            bucket_name,
            s3_key,
            Callback=ProgressPercentage(archive_filename),
            ExtraArgs={
                'ContentType': 'application/gzip',
                'Metadata': {
                    'uploaded-by': 'cloudflare-security-report-inspector-lambda-function',
                    'upload-timestamp': datetime.now(timezone.utc).isoformat()
                }
            }
        )
        

        s3_url = f"s3://{bucket_name}/{s3_key}"
        https_url = f"https://{bucket_name}.s3.{aws_region}.amazonaws.com/{s3_key}"
        
        logger.info("Generating presigned URL...")
        try:
            presigned_url = s3_client.generate_presigned_url(
                'get_object',
                Params={
                    'Bucket': bucket_name,
                    'Key': s3_key
                },
                ExpiresIn=presigned_url_expiration
            )
            
            expiration_hours = presigned_url_expiration / 3600
            expiration_days = expiration_hours / 24
            
            if expiration_days >= 1:
                expiration_str = f"{expiration_days:.1f} days"
            else:
                expiration_str = f"{expiration_hours:.1f} hours"
            
            logger.info(f"  Presigned URL generated (expires in {expiration_str})")
        except Exception as e:
            logger.warning(f"  Failed to generate presigned URL: {e}")
            presigned_url = None
        
        logger.info(f"\n[+] Successfully uploaded to S3!")
        logger.info(f"    S3 URI: {s3_url}")
        logger.info(f"    HTTPS URL: {https_url}")
        if presigned_url:
            logger.info(f"    Presigned URL expires in: {expiration_str}")
        logger.info(f"    Size: {file_size_mb:.2f} MB")
        logger.info(f"{'='*60}\n")
        
        return True, s3_url, presigned_url, file_size_mb
        
    except NoCredentialsError:
        logger.error("\n[-] AWS credentials not found!")
        return False, None, None, 0
        
    except ClientError as e:
        error_code = e.response['Error']['Code']
        error_message = e.response['Error']['Message']
        
        logger.error(f"\n[-] AWS S3 Error ({error_code}): {error_message}")
        
        if error_code == 'NoSuchBucket':
            logger.error(f"Bucket '{bucket_name}' does not exist")
        elif error_code == 'AccessDenied':
            logger.error("Access denied. Check your AWS credentials and bucket permissions")
        elif error_code == 'InvalidBucketName':
            logger.error(f"Invalid bucket name: '{bucket_name}'")
        
        return False, None, None, 0
        
    except Exception as e:
        logger.error(f"\n[-] Unexpected error uploading to S3: {e}")
        logger.error(f"[-] Traceback: {traceback.format_exc()}")
        return False, None, None, 0


# Function to send Slack notification with presigned URL
def send_slack_notification_with_report(
    all_events, 
    start_time, 
    end_time, 
    presigned_url=None,
    archive_filename=None,
    file_size_mb=0
):
    """
    Send a comprehensive security report notification to Slack with presigned URL.
    
    Args:
        all_events (list): List of all security events
        start_time (datetime): Start time of the report period
        end_time (datetime): End time of the report period
        presigned_url (str, optional): Presigned S3 URL for downloading the report
        archive_filename (str, optional): Name of the archive file
        file_size_mb (float, optional): Size of the archive file in MB
    
    Returns:
        bool: True if notification was sent successfully, False otherwise
    """
    if not ENABLE_SLACK:
        logger.info("Slack notifications disabled (SLACK_BOT_TOKEN or SLACK_CHANNEL_ID not set)")
        return False
    
    try:
        client = WebClient(token=SLACK_BOT_TOKEN, ssl=ssl_context)
        
        stats = create_summary_stats(all_events)
        
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": "🛡️ Cloudflare Security Events Report",
                    "emoji": True
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Time Range:* {start_time.strftime('%Y-%m-%d %H:%M:%S')} - {end_time.strftime('%Y-%m-%d %H:%M:%S')} UTC\n*Report Generated:* {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} UTC"
                }
            },
            {
                "type": "divider"
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*📊 Total Events:*\n{stats['total_events']:,}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*🌍 Zones Monitored:*\n{len(stats['zones'])}"
                    }
                ]
            }
        ]
        
        if stats["zones"]:
            top_zones = sorted(stats["zones"].items(), key=lambda x: x[1], reverse=True)[:5]
            zones_text = "\n".join([f"• *{zone}*: {count:,} events" for zone, count in top_zones])
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*🎯 Top Affected Zones:*\n{zones_text}"
                }
            })
        
        if stats["top_countries"]:
            top_countries = sorted(stats["top_countries"].items(), key=lambda x: x[1], reverse=True)[:5]
            countries_text = "\n".join([f"• {country}: {count:,} blocks" for country, count in top_countries])
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*🌎 Top Countries:*\n{countries_text}"
                }
            })
        
        if stats["top_ips"]:
            top_ips = sorted(stats["top_ips"].items(), key=lambda x: x[1], reverse=True)[:5]
            ips_text = "\n".join([f"• `{ip}`: {count:,} blocks" for ip, count in top_ips])
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*🔴 Top Blocked IPs:*\n{ips_text}"
                }
            })
        
        if stats["sources"]:
            sources_text = "\n".join([f"• {source}: {count:,}" for source, count in sorted(stats["sources"].items(), key=lambda x: x[1], reverse=True)])
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*🛠️ Security Rules Triggered:*\n{sources_text}"
                }
            })
        
        blocks.append({"type": "divider"})
        
        if presigned_url and archive_filename:
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*📦 Full Report Archive:*\n• File: `{archive_filename}`\n• Size: {file_size_mb:.2f} MB\n• Format: tar.gz (JSON + CSV)"
                }
            })
            
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*⬇️ Download Link:*"
                },
                "accessory": {
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": "Direct Presigned URL To The Report",
                        "emoji": True
                    },
                    "url": presigned_url,
                    "style": "primary",
                    "action_id": "download_report"
                }
            })
            
            blocks.append({
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": "🔒 _Secure download link expires in 7 days._"
                    }
                ]
            })
        
        blocks.append({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": "_Generated by Cloudflare Security Report Inspector Lambda Function_"
                }
            ]
        })
        
        logger.info(f"\n{'='*60}")
        logger.info("Sending Slack notification...")
        logger.info(f"{'='*60}")
        
        response = client.chat_postMessage(
            channel=SLACK_CHANNEL_ID,
            blocks=blocks,
            text=f"Cloudflare Security Events Report: {stats['total_events']:,} events detected"
        )
        
        if response["ok"]:
            logger.info(f"[+] Slack notification sent successfully!")
            logger.info(f"    Channel: {SLACK_CHANNEL_ID}")
            logger.info(f"    Message TS: {response['ts']}")
            logger.info(f"{'='*60}\n")
            return True
        else:
            logger.error(f"[-] Failed to send Slack notification: {response}")
            return False
            
    except SlackApiError as e:
        logger.error(f"\n[-] Slack API Error: {e.response['error']}")
        logger.error(f"[-] Details: {e.response.get('response_metadata', {})}")
        return False
        
    except Exception as e:
        logger.error(f"\n[-] Unexpected error sending Slack notification: {e}")
        logger.error(f"[-] Traceback: {traceback.format_exc()}")
        return False


def create_summary_stats(all_events):
    """Create a dictionary of summary statistics."""
    if not all_events:
        return {}
    
    stats = {
        "total_events": len(all_events),
        "zones": {},
        "top_ips": {},
        "top_countries": {},
        "top_asns": {},
        "sources": {},
        "methods": {}
    }
    
    # Events by zone
    for event in all_events:
        zone = event.get("zone_name", "Unknown")
        stats["zones"][zone] = stats["zones"].get(zone, 0) + 1
        
        # Top IPs
        ip = event.get("clientIP", "Unknown")
        stats["top_ips"][ip] = stats["top_ips"].get(ip, 0) + 1
        
        # Top countries
        country = event.get("clientCountryName", "Unknown")
        stats["top_countries"][country] = stats["top_countries"].get(country, 0) + 1
        
        # Top ASNs
        asn = event.get("clientASNDescription", "Unknown")
        if asn and asn != "Unknown":
            stats["top_asns"][asn] = stats["top_asns"].get(asn, 0) + 1
        
        # Sources
        source = event.get("source", "Unknown")
        stats["sources"][source] = stats["sources"].get(source, 0) + 1
        
        # Methods
        method = event.get("clientRequestHTTPMethodName", "Unknown")
        stats["methods"][method] = stats["methods"].get(method, 0) + 1
    
    return stats

# Function to generate summary report
def generate_summary(all_events):
    if not all_events:
        logger.error("No events to summarize.")
        return
    
    logger.info("\n" + "=" * 80)
    logger.info("SUMMARY REPORT")
    logger.info("=" * 80)
    
    # Total events
    logger.info(f"[+] Total Blocked Events: {len(all_events)}")
    
    # Events by zone
    zone_counts = {}
    for event in all_events:
        zone = event.get("zone_name", "Unknown")
        zone_counts[zone] = zone_counts.get(zone, 0) + 1
    
    logger.info(f"[+] Events by Zone:")
    for zone, count in sorted(zone_counts.items(), key=lambda x: x[1], reverse=True):
        logger.info(f"[+] {zone}: {count} events")
    
    # Top blocked IPs
    ip_counts = {}
    for event in all_events:
        ip = event.get("clientIP", "Unknown")
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    
    logger.info(f"[+] Top 10 Blocked IP Addresses:")
    for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
        logger.info(f"[+] {ip}: {count} blocks")
    
    # Top countries
    country_counts = {}
    for event in all_events:
        country = event.get("clientCountryName", "Unknown")
        country_counts[country] = country_counts.get(country, 0) + 1
    
    logger.info(f"[+] Top 10 Countries:")
    for country, count in sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
        logger.info(f"[+] {country}: {count} blocks")
    
    # Top ASNs
    asn_counts = {}
    for event in all_events:
        asn = event.get("clientASNDescription", "Unknown")
        if asn and asn != "Unknown":
            asn_counts[asn] = asn_counts.get(asn, 0) + 1
    
    if asn_counts:
        logger.info(f"[+] Top 10 ASNs (Networks):")
        for asn, count in sorted(asn_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
            logger.info(f"[+] {asn}: {count} blocks")
    
    # Sources
    source_counts = {}
    for event in all_events:
        source = event.get("source", "Unknown")
        source_counts[source] = source_counts.get(source, 0) + 1
    
    logger.info(f"[+] Blocks by Source:")
    for source, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True):
        logger.info(f"[+] {source}: {count} blocks")
    
    # HTTP Methods
    method_counts = {}
    for event in all_events:
        method = event.get("clientRequestHTTPMethodName", "Unknown")
        method_counts[method] = method_counts.get(method, 0) + 1
    
    logger.info(f"[+] Blocks by HTTP Method:")
    for method, count in sorted(method_counts.items(), key=lambda x: x[1], reverse=True):
        logger.info(f"[+] {method}: {count} blocks")
    
    # Top targeted paths
    path_counts = {}
    for event in all_events:
        path = event.get("clientRequestPath", "Unknown")
        if path and path != "Unknown":
            path_counts[path] = path_counts.get(path, 0) + 1
    
    if path_counts:
        logger.info(f"[+] Top 10 Targeted Paths:")
        for path, count in sorted(path_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
            # Truncate long paths
            display_path = path if len(path) <= 60 else path[:57] + "..."
            logger.info(f"[+] {display_path}: {count} blocks")
    
    logger.info("\n" + "=" * 80)


def clouflare_security_report_inspector(event, context):
    logger.info("=" * 80)
    logger.info("CLOUDFLARE SECURITY EVENTS ANALYZER")
    logger.info("=" * 80) 
    logger.info("\n")
    
    # Get time range
    start_time, end_time = get_time_range(HOURS_TO_QUERY)
    logger.info(f"[+] Time Range: {start_time.strftime('%Y-%m-%d %H:%M:%S')} to {end_time.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    logger.info(f"[+] Duration: Last {HOURS_TO_QUERY} hour(s)\n")
    
    zones = fetch_zones()
    
    if not zones:
        logger.error("No zones found. Exiting.")
        return
    
    # Fetch events for each zone
    logger.info("Fetching blocked security events for all zones...\n")
    all_events = []
    all_rule_mappings = {}
    
    for zone in zones:
        zone_id = zone["id"]
        zone_name = zone["name"]

        rule_mapping = fetch_all_rules(zone_id, zone_name)
        all_rule_mappings[zone_id] = rule_mapping
        
        events = fetch_firewall_events(zone_id, zone_name, start_time, end_time)
        
        for event in events:
            event["zone_name"] = zone_name
            event["zone_id"] = zone_id
            
            rule_id = event.get("ruleId")
            if rule_id and rule_id in rule_mapping:
                event["rule_name"] = rule_mapping[rule_id]["name"]
                event["rule_type"] = rule_mapping[rule_id]["type"]
            else:
                # Provide descriptive fallback based on source
                source = event.get("source", "unknown")
                if source == "waf":
                    event["rule_name"] = "WAF Managed Rule"
                    event["rule_type"] = "Managed WAF"
                elif source == "firewallManaged":
                    event["rule_name"] = "Managed Firewall Rule"
                    event["rule_type"] = "Managed"
                elif source == "firewallrules":
                    event["rule_name"] = "Custom Firewall Rule"
                    event["rule_type"] = "Custom"
                elif source == "ratelimit":
                    event["rule_name"] = "Rate Limiting"
                    event["rule_type"] = "Rate Limit"
                elif source == "securitylevel":
                    event["rule_name"] = "Security Level"
                    event["rule_type"] = "Security Setting"
                elif source == "l7ddos":
                    event["rule_name"] = "DDoS Protection"
                    event["rule_type"] = "DDoS"
                elif source == "bic" or source == "validation":
                    event["rule_name"] = "Bot/Browser Check"
                    event["rule_type"] = "Bot Management"
                elif source == "asn":
                    # Include the actual ASN in the name for better identification
                    asn = event.get("clientAsn", "")
                    asn_desc = event.get("clientASNDescription", "")
                    if asn and asn_desc:
                        event["rule_name"] = f"ASN Block: {asn_desc} (AS{asn})"
                    elif asn:
                        event["rule_name"] = f"ASN Block: AS{asn}"
                    else:
                        event["rule_name"] = "ASN Block"
                    event["rule_type"] = "IP Access Rule - ASN"
                elif source == "country":
                    country = event.get("clientCountryName", "")
                    if country:
                        event["rule_name"] = f"Country Block: {country}"
                    else:
                        event["rule_name"] = "Country Block"
                    event["rule_type"] = "IP Access Rule - Country"
                elif source == "ip":
                    ip = event.get("clientIP", "")
                    if ip:
                        event["rule_name"] = f"IP Block: {ip}"
                    else:
                        event["rule_name"] = "IP Access Rule"
                    event["rule_type"] = "IP Access Rule - IP"
                elif source == "zonelockdown":
                    event["rule_name"] = "Zone Lockdown"
                    event["rule_type"] = "Access Control"
                else:
                    event["rule_name"] = f"{source.title()} Rule"
                    event["rule_type"] = "Other"
        
        all_events.extend(events)
    
    logger.info(f"[+] Total rules mapped: {sum(len(r) for r in all_rule_mappings.values())} rules across all zones\n")
    
    if all_events:
        logger.info(f"\n{'=' * 80}")
        logger.info(f"[+] Total Events Collected: {len(all_events)}")
        logger.info(f"{'=' * 80}\n")
        
        logger.info("Saving results...")
        
        json_filename = save_to_json(all_events)
        csv_filename = save_to_csv(all_events)
        archive_filename, success_compressed_archive, _, _ = save_to_compressed_archive(json_filename, csv_filename, base_filename="firewall_events_all_zones")

        if success_compressed_archive and archive_filename:
            success_upload_to_s3, s3_url, presigned_url, file_size_mb = upload_to_s3(
                archive_filename, 
                BUCKET_NAME, 
                s3_key=None,
                aws_region=AWS_DEFAULT_REGION
            )
        
            if success_upload_to_s3:
                logger.info(f"[+] Successfully uploaded to S3: {s3_url}")
                
                # Send Slack notification with presigned URL
                if ENABLE_SLACK:
                    send_slack_notification_with_report(
                        all_events=all_events,
                        start_time=start_time,
                        end_time=end_time,
                        presigned_url=presigned_url,
                        archive_filename=archive_filename,
                        file_size_mb=file_size_mb
                    )
                else:
                    logger.info("Slack notifications disabled")
            else:
                logger.error(f"[-] Failed to upload to S3")
        else:
            logger.error(f"[-] Failed to create compressed archive")
        
    else:
        logger.info("\n[+] No blocked events found in the specified time range.")


    return {
        'statusCode': 200,
        'body': 'Cloudflare security events analyzer completed successfully'
    }