#!/usr/bin/env python3
"""
header-inspect-cli: A command-line tool to inspect HTTP response headers.
"""

import argparse
import json
import sys
from datetime import datetime
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    print("Error: 'requests' library is required. Install with: pip install requests")
    sys.exit(1)


def validate_url(url):
    """Validate that the provided URL has a proper scheme."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return False
    if parsed.scheme not in ('http', 'https'):
        return False
    return True


def fetch_headers(url, timeout=10, follow_redirects=True, user_agent=None):
    """
    Fetch HTTP response headers from the given URL.
    
    Returns a tuple of (status_code, headers, response_time, final_url) or raises an exception.
    """
    headers = {}
    if user_agent:
        headers['User-Agent'] = user_agent
    
    start_time = datetime.now()
    
    response = requests.get(
        url,
        headers=headers,
        timeout=timeout,
        allow_redirects=follow_redirects
    )
    
    end_time = datetime.now()
    response_time = (end_time - start_time).total_seconds()
    
    return response.status_code, dict(response.headers), response_time, response.url


def format_headers_plain(headers, filter_pattern=None):
    """Format headers as plain text output."""
    lines = []
    sorted_headers = sorted(headers.items(), key=lambda x: x[0].lower())
    
    for name, value in sorted_headers:
        if filter_pattern and filter_pattern.lower() not in name.lower():
            continue
        lines.append(f"{name}: {value}")
    
    return '\n'.join(lines)


def format_headers_json(headers):
    """Format headers as JSON output."""
    return json.dumps(dict(headers), indent=2, sort_keys=True)


def format_headers_table(headers, filter_pattern=None):
    """Format headers as a simple table."""
    if not headers:
        return "No headers found."
    
    sorted_headers = sorted(headers.items(), key=lambda x: x[0].lower())
    filtered_headers = [
        (name, value) for name, value in sorted_headers
        if not filter_pattern or filter_pattern.lower() in name.lower()
    ]
    
    if not filtered_headers:
        return f"No headers matching '{filter_pattern}'"
    
    max_name_len = max(len(name) for name, _ in filtered_headers)
    max_name_len = max(max_name_len, 15)
    
    separator = '-' * (max_name_len + 50)
    lines = [separator]
    lines.append(f"{'Header':<{max_name_len}} | Value")
    lines.append(separator)
    
    for name, value in filtered_headers:
        wrapped_value = value
        if len(value) > 60:
            wrapped_value = value[:57] + '...'
        lines.append(f"{name:<{max_name_len}} | {wrapped_value}")
    
    lines.append(separator)
    return '\n'.join(lines)


def analyze_security_headers(headers):
    """Analyze security-related headers and return findings."""
    security_headers = {
        'Strict-Transport-Security': 'HSTS not set - site may be vulnerable to protocol downgrade attacks',
        'Content-Security-Policy': 'CSP not set - site may be vulnerable to XSS attacks',
        'X-Content-Type-Options': 'X-Content-Type-Options not set - MIME sniffing may be enabled',
        'X-Frame-Options': 'X-Frame-Options not set - site may be vulnerable to clickjacking',
        'X-XSS-Protection': 'X-XSS-Protection not set - legacy XSS filter not enabled',
        'Referrer-Policy': 'Referrer-Policy not set - referrer information may be leaked',
        'Permissions-Policy': 'Permissions-Policy not set - browser features not restricted',
    }
    
    findings = []
    for header, warning in security_headers.items():
        if header not in headers:
            findings.append(f"[WARN] {warning}")
        else:
            findings.append(f"[OK] {header} is present")
    
    return findings


def print_report(url, status_code, headers, response_time, final_url, output_format, 
                 filter_pattern, security_check):
    """Print the complete header inspection report."""
    print(f"\n{'='*60}")
    print(f"HTTP Header Inspection Report")
    print(f"{'='*60}")
    print(f"URL: {url}")
    if final_url != url:
        print(f"Final URL (after redirects): {final_url}")
    print(f"Status Code: {status_code}")
    print(f"Response Time: {response_time:.3f}s")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    
    if output_format == 'json':
        print(format_headers_json(headers))
    elif output_format == 'table':
        print(format_headers_table(headers, filter_pattern))
    else:
        print(format_headers_plain(headers, filter_pattern))
    
    if security_check:
        print(f"\n{'='*60}")
        print("Security Header Analysis")
        print(f"{'='*60}")
        findings = analyze_security_headers(headers)
        for finding in findings:
            print(finding)


def main():
    parser = argparse.ArgumentParser(
        description='Inspect HTTP response headers from a URL',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s https://example.com
  %(prog)s -f json https://example.com
  %(prog)s -t table --filter content https://example.com
  %(prog)s --security https://example.com
  %(prog)s --no-redirect https://example.com
        '''
    )
    
    parser.add_argument('url', help='The URL to inspect')
    parser.add_argument('-f', '--format', dest='output_format', 
                        choices=['plain', 'json', 'table'], default='plain',
                        help='Output format (default: plain)')
    parser.add_argument('--filter', dest='filter_pattern', 
                        help='Filter headers by pattern (case-insensitive)')
    parser.add_argument('-s', '--security', dest='security_check', 
                        action='store_true',
                        help='Include security header analysis')
    parser.add_argument('-t', '--timeout', type=int, default=10,
                        help='Request timeout in seconds (default: 10)')
    parser.add_argument('--no-redirect', dest='follow_redirects', 
                        action='store_false',
                        help='Do not follow redirects')
    parser.add_argument('-u', '--user-agent', dest='user_agent',
                        help='Custom User-Agent header')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='Only output headers (no metadata)')
    
    args = parser.parse_args()
    
    if not validate_url(args.url):
        print("Error: Invalid URL. Please provide a valid HTTP or HTTPS URL.")
        sys.exit(1)
    
    try:
        status_code, headers, response_time, final_url = fetch_headers(
            args.url,
            timeout=args.timeout,
            follow_redirects=args.follow_redirects,
            user_agent=args.user_agent
        )
        
        if args.quiet:
            if args.output_format == 'json':
                print(format_headers_json(headers))
            else:
                print(format_headers_plain(headers, args.filter_pattern))
        else:
            print_report(
                args.url, status_code, headers, response_time, final_url,
                args.output_format, args.filter_pattern, args.security_check
            )
            
    except requests.exceptions.Timeout:
        print(f"Error: Request timed out after {args.timeout} seconds")
        sys.exit(1)
    except requests.exceptions.ConnectionError as e:
        print(f"Error: Connection failed - {e}")
        sys.exit(1)
    except requests.exceptions.RequestException as e:
        print(f"Error: Request failed - {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
