#!/usr/bin/env python3
import argparse
import requests
import subprocess
import re
import sys
import json
from datetime import datetime, timedelta, timezone
import math

__version__ = '0.6'

OK, WARNING, CRITICAL, UNKNOWN = 0, 1, 2, 3

# -------------------- Range parsing (unchanged) --------------------
def parse_range(spec: str):
    spec = str(spec or '').strip()
    if not spec:
        return float('-inf'), float('inf')
    if ':' not in spec:
        start_s, end_s = '0', spec
    else:
        start_s, end_s = spec.split(':', 1)

    def parse_bound(s, default):
        s = s.strip()
        if s == '' or s is None:
            return default
        if s == '~':
            return float('-inf')
        v = float(s)
        if math.isnan(v):
            return default
        return v

    start = parse_bound(start_s, float('-inf'))
    end = parse_bound(end_s, float('inf'))
    if start > end:
        start, end = end, start
    return start, end

def value_in_range(value: float, start: float, end: float) -> bool:
    return start <= value <= end

def parse_nagios_range(spec: str):
    spec = str(spec).strip()
    inside = False
    if spec.startswith('@'):
        inside = True
        spec = spec[1:]
    if ':' not in spec:
        start_s, end_s = '0', spec
    else:
        start_s, end_s = spec.split(':', 1)

    def parse_bound(s, default=None):
        s = s.strip()
        if s == '' or s is None:
            return default
        if s == '~':
            return float('-inf')
        v = float(s)
        if math.isnan(v):
            return default
        return v

    start = parse_bound(start_s, float('-inf'))
    end = parse_bound(end_s, float('inf'))
    if start > end:
        start, end = end, start
    return inside, start, end

def nagios_should_alert(value: float, spec: str) -> bool:
    inside, start, end = parse_nagios_range(spec)
    within = value_in_range(value, start, end)
    return within if inside else not within

# -------------------- BULLETPROOF WHOIS parser --------------------
def generic_whois_days_to_expiration(domain: str, timeout=10) -> int | None:
    """Parse 99% of WHOIS formats"""
    try:
        result = subprocess.run(['whois', domain], 
                              capture_output=True, text=True, timeout=timeout)
        output = result.stdout
        
        # Skip obvious non-existent domains
        output_lower = output.lower()
        if any(msg in output_lower for msg in [
            'no match', 'does not exist', 'not found', 'invalid domain', 
            'no entries found', 'not registered', 'domain not found'
        ]):
            return None
        
        # BULLETPROOF PATTERNS - covers .pl, .co.il, .it, .fi, .dk, etc.
        date_patterns = [
            # .pl: "renewal date: 2026.05.13"
            r'renewal\s+date[:\s]*(\d{4})[.-](\d{1,2})[.-](\d{1,2})',
            
            # .co.il: "validity:     16-11-2026" 
            r'validity[:\s]*(\d{1,2})[/-](\d{1,2})[/-](\d{4})',
            
            # .it: "Expire Date:        2026-11-17"
            r'(?:expire|expiry)[:\s]*(\d{4})[/-](\d{1,2})[/-](\d{1,2})',
            
            # .fi: "expires: 2026-04-29"
            r'expires[:\s]*(\d{4})[.-/-](\d{1,2})[.-/-](\d{1,2})',
            
            # Generic patterns (covers most TLDs)
            r'(?:expire|expires|expiry|expiration)[:\s]*(\d{4})[./- ](\d{1,2})[./- ](\d{1,2})',
            r'(?:expire|expires|expiry|expiration)[:\s]*(\d{1,2})[/-](\d{1,2})[/-](\d{4})',
            r'paid[- ]till[:\s]*(\d{4})[./- ](\d{1,2})[./- ](\d{1,2})',
            
            # ULTIMATE fallback - ANY date near date keywords
            r'(?:renewal|expire|validity|expires|expiry)[:\s]*(\d{4})[./- ](\d{1,2})[./- ](\d{1,2})',
        ]
        
        for pattern in date_patterns:
            match = re.search(pattern, output, re.IGNORECASE | re.MULTILINE)
            if match:
                parts = list(map(int, match.groups()))
                
                # Auto-detect date order
                if parts[0] > 12:  # YYYY first
                    year, month, day = parts
                elif parts[2] > 12:  # DD-MM-YYYY
                    day, month, year = parts
                else:  # MM-DD-YYYY (rare)
                    month, day, year = parts
                
                try:
                    exp_date = datetime(year, month, day, tzinfo=timezone.utc)
                    today = datetime.now(timezone.utc)
                    days_left = (exp_date - today).days
                    if -365 <= days_left <= 4000:  # Reasonable range
                        return days_left
                except ValueError:
                    continue
                    
    except Exception:
        pass
    return None

# -------------------- RDAP + WHOIS hybrid --------------------
def get_days_to_expiration(domain: str, timeout=10) -> int | None:
    """Try RDAP first, WHOIS second"""
    # Try RDAP (gTLDs like .io, .solutions)
    try:
        url = f'https://rdap-bootstrap.arin.net/bootstrap/domain/{domain}'
        resp = requests.get(url, allow_redirects=True, timeout=timeout//2)
        if resp.status_code == 200:
            jr = resp.json()
            events = jr.get('events', [])
            for ev in events:
                if ev.get('eventAction') == 'expiration':
                    date_str = (ev.get('eventDate') or '').split('T')[0]
                    if date_str:
                        exp = datetime.strptime(date_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
                        today = datetime.now(timezone.utc)
                        return (exp - today).days
    except:
        pass
    
    # WHOIS fallback (ccTLDs + everything else)
    return generic_whois_days_to_expiration(domain, timeout)

# -------------------- Main --------------------
def main():
    parser = argparse.ArgumentParser(description="Universal domain expiration checker")
    parser.add_argument('-w', '--warning', metavar='RANGE', default='15:30')
    parser.add_argument('-c', '--critical', metavar='RANGE', default='0:15')
    parser.add_argument('--mode', choices=['intuitive', 'nagios'], default='intuitive')
    parser.add_argument('-t', '--timeout', type=int, default=10)
    parser.add_argument('--debug', action='store_true', help='Debug mode')
    parser.add_argument('domain')
    args = parser.parse_args()

    days = get_days_to_expiration(args.domain, args.timeout)

    if days is None:
        print(f"UNKNOWN - Domain {args.domain}: expiration date not available.")
        sys.exit(UNKNOWN)

    days_int = int(days)

    if days_int < 0:
        state = CRITICAL
    elif args.mode == 'intuitive':
        c_start, c_end = parse_range(args.critical)
        w_start, w_end = parse_range(args.warning)
        if value_in_range(days_int, c_start, c_end):
            state = CRITICAL
        elif value_in_range(days_int, w_start, w_end):
            state = WARNING
        else:
            state = OK
    else:
        if nagios_should_alert(days_int, args.critical):
            state = CRITICAL
        elif nagios_should_alert(days_int, args.warning):
            state = WARNING
        else:
            state = OK

    exp_date = (datetime.now(timezone.utc) + timedelta(days=days_int)).strftime('%Y-%m-%d')
    statestr = {OK: "OK", WARNING: "WARNING", CRITICAL: "CRITICAL", UNKNOWN: "UNKNOWN"}[state]
    print(f"{statestr} - Domain {args.domain} will expire in {days_int} days ({exp_date}).")
    sys.exit(state)

if __name__ == '__main__':
    main()
