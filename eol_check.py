#!/usr/bin/env python3
# pylint: disable=invalid-name
"""
Nmap SSH Banner EOL Checker using endoflife.date API (Debian and Ubuntu).

Description:
This script parses an Nmap XML output file (-oX) to identify hosts running
an SSH service, regardless of the port it runs on. For each detected SSH service
(identified by <service name="ssh"> on an open port), it attempts to:
1. Extract the SSH version banner provided by the service.
2. Guess the underlying Linux distribution (specifically Ubuntu or Debian)
   and its release version based on common patterns found in the SSH package
   details within the banner (e.g., '... Ubuntu 3ubuntu0.1 ...',
   '... Debian 5+deb11u1 ...').
3. Query the public endoflife.date API (https://endoflife.date/) to determine
   if the guessed distribution version has reached its official End of Life (EOL).
4. Print a color-coded summary line for each host/port, showing the IP address:Port,
   the full SSH banner, the guessed OS and version, and its EOL status
   (Supported, EOL, or Unknown/Error). Results from the endoflife.date API
   are cached in memory per script run to avoid redundant lookups.

Project Repository:
https://github.com/jonaslejon/ssh-eol-checker

Dependencies:
- Python 3 (Tested on 3.6+)
- The 'requests' library: Install using 'pip install requests'
- The 'colorama' library: Install using 'pip install colorama'

Usage:
   python eol_check.py <path_to_nmap_output.xml>
   python eol_check.py --version

Example Nmap Scan Command:
   # Scan common SSH ports or all ports, ensure -sV for version detection
   nmap -sV -p 22,2222 --open -oX nmap_scan.xml <target_ips>
   # Or scan all TCP ports (slower):
   # nmap -sV -p- --open -oX nmap_scan.xml <target_ips>
"""

__version__ = "2.0.0"
__repo_url__ = "https://github.com/jonaslejon/ssh-eol-checker"

import argparse
import sys
import re
import os
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from pathlib import Path

# Attempt to import required libraries and provide helpful errors
try:
    import requests
except ImportError:
    print("Error: The 'requests' library is required but not found.", file=sys.stderr)
    print("Please install it using: pip install requests", file=sys.stderr)
    sys.exit(1)

try:
    from colorama import init, Fore, Style
    # Initialize colorama
    init(autoreset=True)
except ImportError:
    print("Error: The 'colorama' library is required but not found.", file=sys.stderr)
    print("Please install it using: pip install colorama", file=sys.stderr)
    # Define dummy Fore/Style objects if colorama is missing to avoid NameErrors
    # pylint: disable=too-few-public-methods
    class DummyColor:
        """Dummy color class for when colorama is not available."""
        def __getattr__(self, name):
            return ""
    Fore = DummyColor()
    Style = DummyColor()
    print("Warning: colorama not found, output will not be colored.", file=sys.stderr)

# --- Caching Implementation ---
# In-memory cache for current script run
_eol_cache = {}

# Cache configuration
CACHE_EXPIRY_DAYS = 7  # Cache entries expire after 7 days
CACHE_FILENAME = "eol_cache.json"
# --- End Caching Implementation ---


def _get_cache_directory():
    """
    Attempt to find a suitable cache directory, trying multiple locations.

    Returns:
        Path object or None if no suitable directory found
    """
    # Try multiple cache locations in order of preference
    cache_dirs = []

    # 1. XDG_CACHE_HOME (Linux/Unix standard)
    if os.environ.get('XDG_CACHE_HOME'):
        cache_dirs.append(Path(os.environ['XDG_CACHE_HOME']) / 'ssh-eol-checker')

    # 2. ~/.cache (Linux/Unix fallback)
    cache_dirs.append(Path.home() / '.cache' / 'ssh-eol-checker')

    # 3. ~/Library/Caches (macOS)
    cache_dirs.append(Path.home() / 'Library' / 'Caches' / 'ssh-eol-checker')

    # 4. %LOCALAPPDATA% (Windows)
    if os.environ.get('LOCALAPPDATA'):
        cache_dirs.append(Path(os.environ['LOCALAPPDATA']) / 'ssh-eol-checker')

    # 5. ~/.ssh-eol-checker (fallback for all platforms)
    cache_dirs.append(Path.home() / '.ssh-eol-checker')

    # 6. Current directory as last resort
    cache_dirs.append(Path.cwd() / '.ssh-eol-checker')

    for cache_dir in cache_dirs:
        try:
            # Try to create directory if it doesn't exist
            cache_dir.mkdir(parents=True, exist_ok=True)
            # Test if we can write to it
            test_file = cache_dir / '.test_write'
            test_file.touch()
            test_file.unlink()
            return cache_dir
        except (OSError, PermissionError):
            continue

    return None


def _load_persistent_cache():
    """
    Load cache from disk.

    Returns:
        Dictionary of cached data or empty dict if cache doesn't exist/can't be read
    """
    cache_dir = _get_cache_directory()
    if not cache_dir:
        return {}

    cache_file = cache_dir / CACHE_FILENAME

    try:
        if cache_file.exists():
            with open(cache_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                # Validate structure
                if not isinstance(data, dict):
                    return {}
                return data
    except (OSError, json.JSONDecodeError, PermissionError):
        # Silently fail - cache is optional
        # Could log to stderr in verbose mode
        pass

    return {}


def _save_persistent_cache(cache_data):
    """
    Save cache to disk.

    Args:
        cache_data: Dictionary of cache entries to save
    """
    cache_dir = _get_cache_directory()
    if not cache_dir:
        return  # Can't save cache, continue without it

    cache_file = cache_dir / CACHE_FILENAME

    try:
        with open(cache_file, 'w', encoding='utf-8') as f:
            json.dump(cache_data, f, indent=2)
    except (OSError, PermissionError):
        # Silently fail - cache is optional
        pass


def _is_cache_entry_valid(entry):
    """
    Check if a cache entry is still valid (not expired).

    Args:
        entry: Cache entry dictionary with 'timestamp' key

    Returns:
        True if entry is valid, False if expired or invalid
    """
    if not isinstance(entry, dict) or 'timestamp' not in entry:
        return False

    try:
        cached_time = datetime.fromisoformat(entry['timestamp'])
        age = datetime.now() - cached_time
        return age < timedelta(days=CACHE_EXPIRY_DAYS)
    except (ValueError, TypeError):
        return False


def _check_memory_cache(cache_key):
    """Check in-memory cache for result."""
    return _eol_cache.get(cache_key)


def _check_persistent_cache(cache_key):
    """Check persistent cache for valid result."""
    persistent_cache = _load_persistent_cache()
    if cache_key in persistent_cache:
        entry = persistent_cache[cache_key]
        if _is_cache_entry_valid(entry):
            return entry.get('result'), persistent_cache
    return None, persistent_cache


def _process_api_response(response, product, cycle, api_url):
    """
    Process API response and extract EOL data.

    Returns:
        Dictionary with keys: is_eol (bool/None), eol_date (str/None),
        days_since_eol (int/None)
    """
    if response.status_code == 404:
        return {'is_eol': None, 'eol_date': None, 'days_since_eol': None}

    if response.status_code != 200:
        warning_msg = (
            f"{Fore.YELLOW}Warning: API request failed for {product} {cycle} "
            f"(Status: {response.status_code}). URL: {api_url}{Style.RESET_ALL}"
        )
        print(warning_msg, file=sys.stderr)
        return {'is_eol': None, 'eol_date': None, 'days_since_eol': None}

    data = response.json()
    eol_data = data.get('eol')
    today = datetime.today().date()

    if eol_data is None:
        return {'is_eol': None, 'eol_date': None, 'days_since_eol': None}

    if isinstance(eol_data, bool) and eol_data is False:
        return {'is_eol': False, 'eol_date': None, 'days_since_eol': None}

    if isinstance(eol_data, str):
        return _parse_eol_date(eol_data, today, product, cycle, api_url)

    warning_msg = (
        f"{Fore.YELLOW}Warning: Unexpected EOL data format "
        f"'{eol_data}' for {product} {cycle}. "
        f"URL: {api_url}{Style.RESET_ALL}"
    )
    print(warning_msg, file=sys.stderr)
    return {'is_eol': None, 'eol_date': None, 'days_since_eol': None}


def _fetch_from_api(product_api_name, cycle):
    """Fetch EOL data from API."""
    api_url = f"https://endoflife.date/api/{product_api_name}/{cycle}.json"
    headers = {'User-Agent': f'NmapEOLCheckScript/{__version__} ({__repo_url__})'}

    try:
        response = requests.get(api_url, timeout=15, headers=headers)
        return _process_api_response(response, product_api_name, cycle, api_url)
    except requests.exceptions.Timeout:
        error_msg = (
            f"{Fore.RED}Error: Timeout contacting EOL API for "
            f"{product_api_name} {cycle} ({api_url}){Style.RESET_ALL}"
        )
        print(error_msg, file=sys.stderr)
        return None
    except requests.exceptions.RequestException as exc:
        error_msg = (
            f"{Fore.RED}Error: Network error contacting EOL API for "
            f"{product_api_name} {cycle}: {exc}{Style.RESET_ALL}"
        )
        print(error_msg, file=sys.stderr)
        return None
    except ValueError as exc:
        error_msg = (
            f"{Fore.RED}Error: JSON parsing error during EOL check for "
            f"{product_api_name} {cycle}: {exc}{Style.RESET_ALL}"
        )
        print(error_msg, file=sys.stderr)
        return None


def _store_in_caches(cache_key, api_result, persistent_cache):
    """Store result in both memory and persistent caches."""
    _eol_cache[cache_key] = api_result

    try:
        persistent_cache[cache_key] = {
            'result': api_result,
            'timestamp': datetime.now().isoformat()
        }
        _save_persistent_cache(persistent_cache)
    except Exception:  # pylint: disable=broad-exception-caught
        pass


def check_eol_api(product, cycle):
    """
    Check EOL status using the endoflife.date API, with persistent caching.

    Args:
        product: The product name (e.g., 'Ubuntu', 'Debian')
        cycle: The version/cycle to check (e.g., '22.04', '11')

    Returns:
        Dictionary with keys:
        - is_eol: True if EOL, False if supported, None if unknown
        - eol_date: EOL date string (YYYY-MM-DD) or None
        - days_since_eol: Number of days since EOL or None
    """
    product_api_name = product.lower()
    if product_api_name not in ['ubuntu', 'debian']:
        return None

    cache_key = f"{product_api_name}:{cycle}"

    # Check memory cache
    result = _check_memory_cache(cache_key)
    if result is not None:
        return result

    # Check persistent cache
    result, persistent_cache = _check_persistent_cache(cache_key)
    if result is not None:
        _eol_cache[cache_key] = result
        return result

    # Fetch from API
    api_result = _fetch_from_api(product_api_name, cycle)

    # Store in caches
    _store_in_caches(cache_key, api_result, persistent_cache)

    return api_result


def _parse_eol_date(eol_data, today, product, cycle, api_url):
    """
    Parse EOL date string and calculate EOL information.

    Returns:
        Dictionary with is_eol, eol_date, and days_since_eol
    """
    try:
        eol_date = datetime.strptime(eol_data, "%Y-%m-%d").date()
        is_eol = today > eol_date
        days_since_eol = (today - eol_date).days if is_eol else None

        return {
            'is_eol': is_eol,
            'eol_date': eol_data,  # Keep as string for display
            'days_since_eol': days_since_eol
        }
    except ValueError:
        warning_msg = (
            f"{Fore.YELLOW}Warning: Could not parse EOL date "
            f"'{eol_data}' for {product} {cycle}. "
            f"URL: {api_url}{Style.RESET_ALL}"
        )
        print(warning_msg, file=sys.stderr)
        return {'is_eol': None, 'eol_date': None, 'days_since_eol': None}


def guess_ubuntu_version(package):
    """
    Guess the Ubuntu release version based on SSH package version.

    Args:
        package: The package version string from SSH banner

    Returns:
        Ubuntu version string (e.g., '22.04') or None if unknown
    """
    # NOTE: Order matters! Check for newer versions first.
    # Mapping of package patterns to Ubuntu versions
    version_map = [
        ('3ubuntu13.1', '24.04'),  # Noble
        ('3ubuntu0', '22.04'),      # Jammy
        ('3ubuntu13', '22.04'),     # Jammy
        ('4ubuntu0.', '20.04'),     # Focal
        ('5ubuntu0.', '18.04'),     # Bionic
        ('7ubuntu0.', '18.04'),     # Bionic
        ('4ubuntu2', '16.04'),      # Xenial
        ('2ubuntu2', '14.04'),      # Trusty
    ]

    for pattern, version in version_map:
        if package.startswith(pattern):
            return version

    # Special case for Focal with -1ubuntu pattern
    if '-1ubuntu' in package and not package.startswith('3ubuntu'):
        return '20.04'

    return None


def guess_debian_version(package):
    """
    Guess the Debian release number based on SSH package version.

    Args:
        package: The package version string from SSH banner

    Returns:
        Debian version string (e.g., '11') or None if unknown
    """
    # Mapping of package patterns to Debian versions
    version_map = {
        'deb12': '12',  # Bookworm
        'deb11': '11',  # Bullseye
        'deb10': '10',  # Buster
        'deb9': '9',    # Stretch
        'deb8': '8',    # Jessie
        'deb7': '7',    # Wheezy
    }

    for pattern, version in version_map.items():
        if pattern in package:
            return version

    return None


def _extract_host_info(host):
    """Extract IP and hostname from host element."""
    ip_elem = host.find('./address[@addrtype="ipv4"]')
    if ip_elem is None:
        ip_elem = host.find('./address[@addrtype="ipv6"]')
    ip_addr = ip_elem.get('addr') if ip_elem is not None else "Unknown IP"

    hostname = None
    hostname_elem = host.find('./hostnames/hostname[@type="user"]')
    if hostname_elem is None:
        hostname_elem = host.find('./hostnames/hostname[@type="PTR"]')
    if hostname_elem is not None:
        hostname = hostname_elem.get('name')

    return ip_addr, hostname


def _build_banner(service_elem, port):
    """Build SSH banner string from service element."""
    product = service_elem.get('product', '')
    version_str = service_elem.get('version', '')
    extrainfo = service_elem.get('extrainfo')

    banner_parts = [product, version_str]
    if extrainfo and extrainfo not in version_str:
        banner_parts.append(f"({extrainfo})")
    banner = " ".join(filter(None, banner_parts)).strip()

    if not banner or len(banner) < 10:
        script_elem = port.find("script[@id='ssh-hostkey']")
        if script_elem is not None and script_elem.get('output'):
            potential_banner = script_elem.get('output', '').split('\n')[0].strip()
            if potential_banner.startswith("SSH-") and not banner:
                banner = potential_banner

    if not banner:
        banner = "SSH service detected (banner unavailable)"

    return banner, version_str


def _detect_os_version(banner, version_str, ostype):
    """Detect OS distribution and version from banner."""
    distro = None
    release_version = None
    esm = False
    package_info = ""

    search_string = version_str + " " + banner
    os_match = re.search(r'(Ubuntu|Debian)\s+([0-9a-zA-Z\.\-\+~:]+)', search_string)

    if os_match:
        distro_name = os_match.group(1)
        package_info = os_match.group(2)
        if distro_name == 'Ubuntu':
            distro = 'Ubuntu'
            release_version = guess_ubuntu_version(package_info)
            if release_version and '+esm' in package_info:
                esm = True
        elif distro_name == 'Debian':
            distro = 'Debian'
            release_version = guess_debian_version(package_info)

    if not distro and ostype == 'Linux':
        if 'Ubuntu' in banner:
            distro = 'Ubuntu'
        elif 'Debian' in banner:
            distro = 'Debian'

    return distro, release_version, esm


def _format_output(host_str, os_info, banner):
    """
    Format and print output line.

    Args:
        host_str: Formatted host string (IP:port or hostname)
        os_info: Dictionary with keys: distro, version, esm, is_eol, eol_date, days_since_eol
        banner: SSH banner string
    """
    eol_info = os_info.get('eol_info', {})
    is_eol = eol_info.get('is_eol') if eol_info else os_info.get('is_eol')

    # Determine status and color
    if is_eol is True:
        status_text = "EOL"
        status_color = Fore.RED
    elif is_eol is False:
        status_text = "Supported"
        status_color = Fore.GREEN
    else:
        status_text = "EOL Unknown"
        status_color = Fore.YELLOW

    os_version_text = f"{os_info['distro']} {os_info['version']}"
    esm_suffix = " (ESM)" if os_info['esm'] else ""
    os_version_padded = f"{os_version_text}{esm_suffix:<20}"

    # Build EOL details if available
    eol_details = ""
    if eol_info and is_eol is True:
        eol_date = eol_info.get('eol_date')
        days_since = eol_info.get('days_since_eol')

        if eol_date and days_since is not None:
            years = days_since // 365
            remaining_days = days_since % 365
            months = remaining_days // 30

            if years > 0:
                time_str = f"{years}y {months}m" if months > 0 else f"{years}y"
            elif months > 0:
                time_str = f"{months}m"
            else:
                time_str = f"{days_since}d"

            eol_details = f" (EOL: {eol_date}, {time_str} ago)"

    output = (
        f"{Fore.CYAN}{host_str:<45}{Style.RESET_ALL} - "
        f"{Style.BRIGHT}{os_version_padded}{Style.RESET_ALL} - "
        f"{status_color}{status_text:<15}{Style.RESET_ALL}"
        f"{Fore.YELLOW}{eol_details}{Style.RESET_ALL} - "
        f"{Fore.WHITE}{banner}{Style.RESET_ALL}"
    )
    print(output)


def _format_unknown_output(host_str, distro, banner):
    """Format and print output for unknown OS version."""
    distro_guess_note = f" ({distro} guessed)" if distro else ""
    os_unknown_text = f"OS/Version Unknown{distro_guess_note}"

    output = (
        f"{Fore.CYAN}{host_str:<45}{Style.RESET_ALL} - "
        f"{Fore.YELLOW}{os_unknown_text:<20}{Style.RESET_ALL} - "
        f"{Fore.YELLOW}{'EOL Unknown':<15}{Style.RESET_ALL} - "
        f"{Fore.WHITE}{banner}{Style.RESET_ALL}"
    )
    print(output)


def _process_ssh_service(service_elem, port, ip_addr, hostname):
    """Process a single SSH service and print results."""
    banner, version_str = _build_banner(service_elem, port)
    ostype = service_elem.get('ostype', '')
    port_id = port.get('portid', 'N/A')

    distro, release_version, esm = _detect_os_version(banner, version_str, ostype)

    if hostname:
        host_str = f"{hostname} ({ip_addr}:{port_id})"
    else:
        host_str = f"{ip_addr}:{port_id}"

    if distro and release_version:
        eol_info = check_eol_api(distro, release_version)
        os_info = {
            'distro': distro,
            'version': release_version,
            'esm': esm,
            'eol_info': eol_info
        }
        _format_output(host_str, os_info, banner)
    else:
        _format_unknown_output(host_str, distro, banner)


def parse_nmap_ssh_banner(xml_file):
    """
    Parse Nmap XML, find open SSH ports, guess OS, and check EOL status.

    Args:
        xml_file: Path to the Nmap XML output file
    """
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except ET.ParseError as exc:
        error_msg = (
            f"{Fore.RED}Error parsing XML file "
            f"'{xml_file}': {exc}{Style.RESET_ALL}"
        )
        print(error_msg, file=sys.stderr)
        return
    except FileNotFoundError:
        error_msg = (
            f"{Fore.RED}Error: XML file not found at "
            f"'{xml_file}'{Style.RESET_ALL}"
        )
        print(error_msg, file=sys.stderr)
        return

    found_ssh_service = False
    current_time_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z').strip()
    print(f"{Style.BRIGHT}--- SSH EOL Check Report ({current_time_str}) ---"
          f"{Style.RESET_ALL}")
    print(f"{Style.BRIGHT}Source File: {xml_file}{Style.RESET_ALL}\n")

    for host in root.findall('.//host'):
        ip_addr, hostname = _extract_host_info(host)

        for port in host.findall('.//port'):
            state_elem = port.find('state')
            if state_elem is None or state_elem.get('state') != 'open':
                continue

            service_elem = port.find('service')
            if service_elem is None:
                continue

            service_name = service_elem.get('name', '')
            if service_name.lower() == 'ssh':
                found_ssh_service = True
                _process_ssh_service(service_elem, port, ip_addr, hostname)

    if not found_ssh_service:
        warning_msg = (
            f"{Fore.YELLOW}No open ports with service name 'ssh' "
            f"found and processed in '{xml_file}'.{Style.RESET_ALL}"
        )
        print(warning_msg)
        print(f"{Fore.YELLOW}Check Nmap scan command (-sV) and XML file contents."
              f"{Style.RESET_ALL}")

    print(f"\n{Style.BRIGHT}--- End of Report ---{Style.RESET_ALL}")


def main():
    """Main entry point for the script."""
    parser = argparse.ArgumentParser(
        description='Parse Nmap XML, find SSH services, check EOL via endoflife.date API.',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        '--version',
        action='version',
        version=f'%(prog)s {__version__}'
    )
    parser.add_argument(
        'xml_file',
        help='Path to the Nmap XML output file (generated with -oX)'
    )
    args = parser.parse_args()

    parse_nmap_ssh_banner(args.xml_file)


if __name__ == "__main__":
    if sys.version_info < (3, 6):
        print("Error: This script requires Python 3.6 or higher.", file=sys.stderr)
        sys.exit(1)
    main()
