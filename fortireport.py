#!/usr/bin/env python3
"""
FortiGate Security Profile Report Generator
Retrieves and formats firewall policies plus WebFilter, DNS Filter and
Application Control profiles from a FortiGate firewall. Shows which firewall policies reference each profile,
and flags FortiGuard categories where a policy's web filter and DNS filter
profiles assign different actions.
Tested on FortiGate running 7.4.9
"""

import requests
import urllib3
import json
import os
import sys
import argparse
from html import escape
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Disable SSL warnings for self-signed certificates
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SPECIAL_CATEGORIES = {
    0:   "Unrated",
    140: "custom1",
    141: "custom2",
}

# Application Control category IDs have no API source to resolve their names, so
# they are hardcoded here. The full set of categories is discovered from the
# signature database at runtime; IDs missing from this map fall back to
# "Category-<id>". Extend this map as FortiGuard adds categories (e.g. GenAI).
# These names are taken verbatim from a FortiOS 7.4 box's "set category" CLI
# completion list, so they match the device. Re-check that list on a major
# FortiOS upgrade in case IDs/names change.
APP_CATEGORIES = {
    2:  "P2P",
    3:  "VoIP",
    5:  "Video/Audio",
    6:  "Proxy",
    7:  "Remote.Access",
    8:  "Game",
    12: "General.Interest",
    15: "Network.Service",
    17: "Update",
    21: "Email",
    22: "Storage.Backup",
    23: "Social.Media",
    25: "Web.Client",
    26: "Operational.Technology",
    28: "Collaboration",
    29: "Business",
    30: "Cloud.IT",
    31: "Mobile",
    32: "Unknown Applications",
    36: "GenAI",
}

class FortiGateAPI:
    def __init__(self, fqdn: str, api_key: str, vdom: str, ca_bundle: Optional[str] = None):
        # Parse FQDN and port
        if ':' in fqdn:
            self.host, port = fqdn.rsplit(':', 1)
            self.port = int(port)
        else:
            self.host = fqdn
            self.port = 443

        self.api_key = api_key
        self.vdom = vdom
        # TLS verification is off by default because FortiGate appliances
        # typically ship with a self-signed cert. Pass --ca-bundle to verify
        # against a CA (e.g. an internal CA that issued the device's cert).
        self.verify = ca_bundle if ca_bundle else False
        self.base_url = f"https://{self.host}:{self.port}/api/v2"
        self.headers = {
            'Authorization': f'Bearer {self.api_key}',
            'Content-Type': 'application/json'
        }
        # Bypass proxy
        self.proxies = {'http': None, 'https': None}

    def _get(self, path: str) -> Dict:
        """Perform a GET against an API path and return the parsed JSON (or {})."""
        url = f"{self.base_url}/{path}"
        params = {'vdom': self.vdom}

        try:
            response = requests.get(url, headers=self.headers, params=params,
                                  verify=self.verify, timeout=30, proxies=self.proxies)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            print(f"Error fetching {path}: {e}", file=sys.stderr)
            return {}

    def get_webfilter_categories(self) -> Dict[int, str]:
        """Retrieve webfilter categories mapping (ID -> Name)"""
        data = self._get("monitor/webfilter/fortiguard-categories")
        return {cat['id']: cat['name'] for cat in data.get('results', [])}

    def get_webfilter_profiles(self) -> List[Dict]:
        """Retrieve all webfilter profiles"""
        return self._get("cmdb/webfilter/profile").get('results', [])

    def get_firewall_policies(self) -> List[Dict]:
        """Retrieve all firewall policies"""
        return self._get("cmdb/firewall/policy").get('results', [])

    def get_dnsfilter_profiles(self) -> List[Dict]:
        """Retrieve all DNS filter profiles"""
        return self._get("cmdb/dnsfilter/profile").get('results', [])

    def get_dnsfilter_domain_filters(self) -> Dict[int, str]:
        """Retrieve DNS domain-filter tables mapping (ID -> Name)"""
        data = self._get("cmdb/dnsfilter/domain-filter")
        return {item['id']: item['name']
                for item in data.get('results', [])
                if 'id' in item and 'name' in item}

    def get_application_lists(self) -> List[Dict]:
        """Retrieve all application control lists"""
        return self._get("cmdb/application/list").get('results', [])

    def get_applications(self) -> List[Dict]:
        """Retrieve the full application signature database (each entry has at
        least 'id', 'name' and 'category')."""
        return self._get("cmdb/application/name").get('results', [])


def get_profile_policy_mapping(policies: List[Dict], field_name: str) -> Dict[str, List[Dict[str, any]]]:
    """Create mapping of profile names to policy info (name and ID) that reference
    them via the given policy field (e.g. 'webfilter-profile')."""
    profile_policies = {}

    for policy in policies:
        profile_name = policy.get(field_name)
        # Skip policies where the field is unset/empty
        if not profile_name:
            continue

        policy_id = policy.get('policyid', policy.get('id'))
        policy_name = policy.get('name', 'Unnamed Policy')

        profile_policies.setdefault(profile_name, []).append({
            'id': policy_id,
            'name': policy_name
        })

    return profile_policies


def _category_name(cat_id: int, categories: Dict[int, str]) -> str:
    """Resolve a FortiGuard category ID to a name."""
    return SPECIAL_CATEGORIES.get(cat_id, categories.get(cat_id, f"Unknown-{cat_id}"))


def categorise_profile(profile: Dict, categories: Dict[int, str]) -> Dict[str, List[str]]:
    """Parse webfilter profile and categorise filters by action"""
    result = {
        'allowed': [],
        'blocked': [],
        'monitored': [],
        'warning': [],
        'authenticate': []
    }

    # Parse ftgd-wf (FortiGuard Web Filter) settings
    if 'ftgd-wf' in profile and 'filters' in profile['ftgd-wf']:
        for filter_entry in profile['ftgd-wf']['filters']:
            cat_id = filter_entry.get('category', 0)
            action = filter_entry.get('action', 'monitor').lower()  # Default to monitor

            cat_name = _category_name(cat_id, categories)

            if action == 'allow':
                result['allowed'].append(cat_name)
            elif action == 'block':
                result['blocked'].append(cat_name)
            elif action == 'monitor':
                result['monitored'].append(cat_name)
            elif action == 'warning':
                result['warning'].append(cat_name)
            elif action == 'authenticate':
                result['authenticate'].append(cat_name)

    return result


def categorise_dns_profile(profile: Dict, categories: Dict[int, str],
                           domain_filter_names: Dict[int, str]) -> Tuple[Dict[str, List[str]], Dict]:
    """Parse DNS filter profile: categorise ftgd-dns filters by action and
    collect notable settings (domain-filter table, toggles)."""
    result = {
        'allowed': [],
        'blocked': [],
        'monitored': []
    }

    ftgd = profile.get('ftgd-dns', {})
    for filter_entry in ftgd.get('filters', []):
        cat_id = filter_entry.get('category', 0)
        action = filter_entry.get('action', 'monitor').lower()

        cat_name = _category_name(cat_id, categories)

        if action == 'allow':
            result['allowed'].append(cat_name)
        elif action == 'block':
            result['blocked'].append(cat_name)
        elif action == 'monitor':
            result['monitored'].append(cat_name)

    table_id = profile.get('domain-filter', {}).get('domain-filter-table', 0)
    table_name = domain_filter_names.get(table_id) if table_id else None

    ext_list = profile.get('external-ip-blocklist', [])
    ext_names = ", ".join(e.get('name', '') for e in ext_list) if ext_list else None

    settings = {
        'domain_filter_table': table_name,
        'block_botnet': profile.get('block-botnet', 'disable'),
        'safe_search': profile.get('safe-search', 'disable'),
        'external_ip_blocklist': ext_names,
    }

    return result, settings


def _effective_action(action: str, log: str) -> str:
    """Map an entry's CLI action+log to the GUI-style effective action.
    pass+log -> monitor, pass+no-log -> allow, otherwise block/reset/etc."""
    action = (action or 'pass').lower()
    if action == 'pass':
        return 'monitor' if str(log).lower() != 'disable' else 'allow'
    return action


def categorise_app_list(app_list: Dict, app_names: Dict[int, str],
                        category_names: Dict[int, str]) -> Dict[str, Dict[str, List[str]]]:
    """Parse an application control list into effective per-action groups.

    Categories absent from any entry default to 'monitor' (the implicit GUI
    default), so every known category is reported. Entries override that, and
    individual application overrides are listed separately under their action.
    """
    # Every known category starts at the implicit default: monitor.
    cat_action = {cat_id: 'monitor' for cat_id in category_names}
    app_overrides: Dict[str, List[str]] = {}

    for entry in app_list.get('entries', []):
        action = _effective_action(entry.get('action', 'pass'), entry.get('log', 'enable'))

        for cat in entry.get('category', []):
            cat_id = cat.get('id') if isinstance(cat, dict) else cat
            cat_action[cat_id] = action

        for app in entry.get('application', []):
            app_id = app.get('id') if isinstance(app, dict) else app
            app_overrides.setdefault(action, []).append(
                app_names.get(app_id, f"App-{app_id}"))

    result: Dict[str, Dict[str, List[str]]] = {}
    for cat_id, action in cat_action.items():
        result.setdefault(action, {'categories': [], 'applications': []})
        result[action]['categories'].append(
            category_names.get(cat_id, f"Category-{cat_id}"))
    for action, apps in app_overrides.items():
        result.setdefault(action, {'categories': [], 'applications': []})
        result[action]['applications'].extend(apps)

    return result


def category_action_map(profile: Dict, section: str) -> Dict[int, str]:
    """Return {category_id: action} from a profile's FortiGuard filter section
    ('ftgd-wf' for web filter, 'ftgd-dns' for DNS filter)."""
    actions = {}
    for filter_entry in profile.get(section, {}).get('filters', []):
        cat_id = filter_entry.get('category')
        if cat_id is None:
            continue
        actions[cat_id] = filter_entry.get('action', 'monitor').lower()
    return actions


def find_webdns_clashes(policies: List[Dict], web_by_name: Dict[str, Dict],
                        dns_by_name: Dict[str, Dict], categories: Dict[int, str]) -> List[Dict]:
    """For policies that reference both a web filter and DNS filter profile, flag
    FortiGuard categories where the two profiles assign different actions. Only
    categories explicitly listed in both profiles are compared."""
    clashes = []

    for policy in policies:
        web_name = policy.get('webfilter-profile')
        dns_name = policy.get('dnsfilter-profile')
        if not web_name or not dns_name:
            continue

        web_profile = web_by_name.get(web_name)
        dns_profile = dns_by_name.get(dns_name)
        if not web_profile or not dns_profile:
            continue

        web_actions = category_action_map(web_profile, 'ftgd-wf')
        dns_actions = category_action_map(dns_profile, 'ftgd-dns')

        diffs = []
        for cat_id in set(web_actions) & set(dns_actions):
            if web_actions[cat_id] != dns_actions[cat_id]:
                diffs.append((_category_name(cat_id, categories),
                              web_actions[cat_id], dns_actions[cat_id]))

        if diffs:
            clashes.append({
                'policy_id': policy.get('policyid', policy.get('id')),
                'policy_name': policy.get('name', 'Unnamed Policy'),
                'web_profile': web_name,
                'dns_profile': dns_name,
                'clashes': sorted(diffs),
            })

    return clashes


# --------------------------------------------------------------------------------
# Report model
#
# Each report section is built as a plain dict (no formatting). The text
# renderer and the HTML renderer below both read these dicts,
# so new output formats only need a renderer, not new parsing.
#
# Profile sections ('webfilter', 'dnsfilter', 'appcontrol') look like:
#   {'key', 'title', 'empty_message',
#    'used': [profile, ...], 'unused': [profile, ...]}
# where each profile is:
#   {'name', 'used': bool, 'policies': [{'id', 'name'}, ...] (sorted by id),
#    'comment', 'lists': [{'label', 'action', 'items' (sorted), 'show_none'}],
#    'settings': [(label, value), ...]}
# The clash section is {'key': 'clash', 'title', 'clashes': [...]} and the policy
# section is {'key': 'policies', 'title', 'policies': parse_policies(...)}.
# --------------------------------------------------------------------------------

def _split_used_unused(items: List[Dict], profile_policies: Dict[str, List],
                       include_unused: bool, name_key: str = 'name') -> Tuple[List[Dict], List[Dict]]:
    """Split profiles into (used, unused) by whether their name is referenced by a
    policy. Unused is empty unless include_unused is set."""
    used = [i for i in items if i.get(name_key) in profile_policies]
    unused = ([i for i in items if i.get(name_key) not in profile_policies]
              if include_unused else [])
    return used, unused


def _profile_model(profile: Dict, profile_policies: Dict[str, List], used: bool) -> Dict:
    name = profile.get('name', 'Unnamed Profile')
    return {
        'name': name,
        'used': used,
        'policies': sorted(profile_policies.get(name, []), key=lambda x: x['id']) if used else [],
        'comment': (profile.get('comment') or '').strip(),
        'lists': [],
        'settings': [],
    }


def _add_list(model: Dict, label: str, action: str, items: List[str], show_none: bool = True):
    model['lists'].append({'label': label, 'action': action,
                           'items': sorted(items), 'show_none': show_none})


def _profile_section(key: str, title: str, empty_message: str, items: List[Dict],
                     profile_policies: Dict[str, List], include_unused: bool,
                     fill) -> Dict:
    """Build a profile section; `fill(profile, model)` adds the lists/settings."""
    used, unused = _split_used_unused(items, profile_policies, include_unused)

    def build(profile, is_used):
        model = _profile_model(profile, profile_policies, is_used)
        fill(profile, model)
        return model

    return {
        'key': key,
        'title': title,
        'empty_message': empty_message,
        'used': [build(p, True) for p in used],
        'unused': [build(p, False) for p in unused],
    }


def build_webfilter_section(profiles: List[Dict], categories: Dict[int, str],
                            profile_policies: Dict[str, List[Dict[str, any]]],
                            include_unused: bool = False) -> Dict:
    def fill(profile, model):
        c = categorise_profile(profile, categories)
        _add_list(model, "Allowed Categories", 'allow', c['allowed'], show_none=False)
        _add_list(model, "Blocked Categories", 'block', c['blocked'])
        _add_list(model, "Monitored Categories", 'monitor', c['monitored'])
        _add_list(model, "Warning Categories", 'warning', c['warning'])
        _add_list(model, "Authenticate Categories", 'authenticate', c['authenticate'])

    return _profile_section('webfilter', "FORTIGATE WEBFILTER PROFILE REPORT",
                            "No webfilter profiles are currently used in firewall policies.",
                            profiles, profile_policies, include_unused, fill)


def build_dns_section(profiles: List[Dict], categories: Dict[int, str],
                      profile_policies: Dict[str, List[Dict[str, any]]],
                      domain_filter_names: Dict[int, str],
                      include_unused: bool = False) -> Dict:
    def fill(profile, model):
        c, settings = categorise_dns_profile(profile, categories, domain_filter_names)
        _add_list(model, "Allowed Categories", 'allow', c['allowed'], show_none=False)
        _add_list(model, "Blocked Categories", 'block', c['blocked'])
        _add_list(model, "Monitored Categories", 'monitor', c['monitored'])
        model['settings'] = [
            ("Domain Filter Table", settings['domain_filter_table'] or 'None'),
            ("Block Botnet", settings['block_botnet']),
            ("Safe Search", settings['safe_search']),
            ("External IP Blocklist", settings['external_ip_blocklist'] or 'None'),
        ]

    return _profile_section('dnsfilter', "FORTIGATE DNS FILTER PROFILE REPORT",
                            "No DNS filter profiles are currently used in firewall policies.",
                            profiles, profile_policies, include_unused, fill)


def build_app_section(app_lists: List[Dict],
                      profile_policies: Dict[str, List[Dict[str, any]]],
                      app_names: Dict[int, str],
                      category_names: Dict[int, str],
                      include_unused: bool = False) -> Dict:
    action_order = ['monitor', 'allow', 'block', 'reset']

    def fill(app_list, model):
        c = categorise_app_list(app_list, app_names, category_names)
        for key in action_order + [k for k in c if k not in action_order]:
            data = c.get(key)
            if not data or (not data['categories'] and not data['applications']):
                continue
            label = key.capitalize()
            if data['categories']:
                _add_list(model, f"{label} - Categories", key, data['categories'], show_none=False)
            if data['applications']:
                _add_list(model, f"{label} - Applications", key, data['applications'], show_none=False)

    return _profile_section('appcontrol', "FORTIGATE APPLICATION CONTROL REPORT",
                            "No application control profiles are currently used in firewall policies.",
                            app_lists, profile_policies, include_unused, fill)


def build_clash_section(clashes: List[Dict]) -> Dict:
    return {'key': 'clash', 'title': "WEB/DNS FILTER CLASH REPORT", 'clashes': clashes}


# --------------------------------------------------------------------------------
# Text renderer
# --------------------------------------------------------------------------------

def _section_header(title: str) -> List[str]:
    return ["=" * 80, title, "=" * 80, ""]


def _policy_refs_line(policy_info: List[Dict[str, any]]) -> str:
    """Format policy references as '"name" (id: X), ...' sorted by ID."""
    refs = []
    for pol in sorted(policy_info, key=lambda x: x['id']):
        refs.append(f'"{pol["name"]}" (id: {pol["id"]})')
    return ", ".join(refs)


def _unused_banner(lines: List[str]):
    """Append a prominent banner marking the start of the unused-profiles section."""
    lines.append("#" * 80)
    lines.append("#  CONFIGURED BUT UNUSED PROFILES")
    lines.append("#" * 80)
    lines.append("")


def _category_block(lines: List[str], label: str, items: List[str], show_none: bool = True):
    """Append a sorted bulleted category list (or 'label: None') to lines."""
    if items:
        lines.append(f"  {label}:")
        for item in sorted(items):
            lines.append(f"    - {item}")
    elif show_none:
        lines.append(f"  {label}: None")


def render_profile_section_text(section: Dict) -> str:
    lines = _section_header(section['title'])

    if not section['used'] and not section['unused']:
        lines.append(section['empty_message'])
        return "\n".join(lines)

    def render(p: Dict):
        lines.append(f"Profile: {p['name']}")
        if p['used']:
            lines.append(f"  Used in Policies: {_policy_refs_line(p['policies'])}")
        else:
            lines.append("  Used in Policies: NONE (configured but not referenced by any policy)")
        if p['comment']:
            lines.append(f"  Comment: {p['comment']}")
        lines.append("-" * 80)
        for lst in p['lists']:
            _category_block(lines, lst['label'], lst['items'], lst['show_none'])
        if p['settings']:
            lines.append("  Settings:")
            for label, value in p['settings']:
                lines.append(f"    - {label}: {value}")
        lines.append("")

    for p in section['used']:
        render(p)
    if section['unused']:
        _unused_banner(lines)
        for p in section['unused']:
            render(p)

    lines.append("=" * 80)
    return "\n".join(lines)


def render_clash_section_text(section: Dict) -> str:
    lines = _section_header(section['title'])
    clashes = section['clashes']

    if not clashes:
        lines.append("No web/DNS category action clashes found.")
        lines.append("")
        lines.append("=" * 80)
        return "\n".join(lines)

    for clash in clashes:
        lines.append(f'Policy: "{clash["policy_name"]}" (id: {clash["policy_id"]})')
        lines.append(f"  Web Filter Profile: {clash['web_profile']}")
        lines.append(f"  DNS Filter Profile: {clash['dns_profile']}")
        lines.append(f"  Clashing Categories ({len(clash['clashes'])}):")
        for cat_name, web_action, dns_action in clash['clashes']:
            lines.append(f"    - {cat_name} — webfilter: {web_action}, dnsfilter: {dns_action}")
        lines.append("")

    lines.append("=" * 80)
    return "\n".join(lines)


def render_section_text(section: Dict) -> str:
    if section['key'] == 'policies':
        return generate_policy_report(section['policies'])
    if section['key'] == 'clash':
        return render_clash_section_text(section)
    return render_profile_section_text(section)

# --------------------------------------------------------------------------------
# Firewall policies
#
# Parsing (parse_policy) turns the raw cmdb/firewall/policy JSON into a plain,
# format-agnostic dict. Rendering (generate_policy_report) only reads that dict,
# so other output formats (HTML, Markdown, PDF) can reuse the parsed data.
# --------------------------------------------------------------------------------

# Security profile fields on a policy, in display order: (API field, label).
POLICY_PROFILE_FIELDS = [
    ('ssl-ssh-profile',     'SSL/SSH Inspection'),
    ('av-profile',          'AntiVirus'),
    ('webfilter-profile',   'Web Filter'),
    ('dnsfilter-profile',   'DNS Filter'),
    ('application-list',    'Application Control'),
    ('ips-sensor',          'IPS'),
    ('file-filter-profile', 'File Filter'),
    ('emailfilter-profile', 'Email Filter'),
    ('dlp-profile',         'DLP'),
    ('waf-profile',         'Web Application Firewall'),
    ('voip-profile',        'VoIP'),
    ('icap-profile',        'ICAP'),
    ('videofilter-profile', 'Video Filter'),
]


def _names(value) -> List[str]:
    """Return the member names from an API list field such as srcaddr
    ([{'name': 'all', ...}, ...]). Tolerates plain strings and missing fields."""
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    names = []
    for item in value:
        if isinstance(item, dict):
            name = item.get('name')
            if name:
                names.append(str(name))
        elif item:
            names.append(str(item))
    return names


def _enabled(value) -> bool:
    return str(value or '').lower() == 'enable'


def parse_policy(policy: Dict, sequence: int) -> Dict:
    """Normalise one firewall policy from the API into a format-agnostic dict.

    `sequence` is the 1-based position in the API result, which is the order
    FortiOS evaluates policies in (not necessarily policy ID order).
    """
    # IPv4 and IPv6 addresses live in separate fields on 7.x consolidated policies.
    src_addr = _names(policy.get('srcaddr')) + _names(policy.get('srcaddr6'))
    dst_addr = _names(policy.get('dstaddr')) + _names(policy.get('dstaddr6'))

    # Internet Service objects can stand in for addresses (and services).
    src_isdb = (_names(policy.get('internet-service-src-name'))
                + _names(policy.get('internet-service-src-group'))
                + _names(policy.get('internet-service-src-custom'))
                + _names(policy.get('internet-service-src-custom-group'))
                if _enabled(policy.get('internet-service-src')) else [])
    dst_isdb = (_names(policy.get('internet-service-name'))
                + _names(policy.get('internet-service-group'))
                + _names(policy.get('internet-service-custom'))
                + _names(policy.get('internet-service-custom-group'))
                if _enabled(policy.get('internet-service')) else [])

    action = (policy.get('action') or 'deny').lower()
    utm_enabled = _enabled(policy.get('utm-status'))

    profiles: List[Tuple[str, str]] = []
    profile_group = None
    if action == 'accept' and utm_enabled:
        if (policy.get('profile-type') or 'single').lower() == 'group':
            profile_group = policy.get('profile-group') or None
        else:
            for field, label in POLICY_PROFILE_FIELDS:
                value = policy.get(field)
                if value:
                    profiles.append((label, str(value)))

    nat_enabled = action == 'accept' and _enabled(policy.get('nat'))
    nat_pools = (_names(policy.get('poolname')) + _names(policy.get('poolname6'))
                 if nat_enabled and _enabled(policy.get('ippool')) else [])

    return {
        'sequence': sequence,
        'id': policy.get('policyid', policy.get('id')),
        'name': policy.get('name') or 'Unnamed Policy',
        'enabled': (policy.get('status') or 'enable').lower() != 'disable',
        'action': action,
        'src_intf': _names(policy.get('srcintf')),
        'dst_intf': _names(policy.get('dstintf')),
        'src_addr': src_addr,
        'src_addr_negate': _enabled(policy.get('srcaddr-negate')),
        'src_internet_services': src_isdb,
        'dst_addr': dst_addr,
        'dst_addr_negate': _enabled(policy.get('dstaddr-negate')),
        'dst_internet_services': dst_isdb,
        'users': _names(policy.get('users')),
        'groups': _names(policy.get('groups')),
        'services': _names(policy.get('service')),
        'service_negate': _enabled(policy.get('service-negate')),
        'schedule': policy.get('schedule') or 'always',
        'nat': nat_enabled,
        'nat_pools': nat_pools,
        'inspection_mode': policy.get('inspection-mode') or None,
        'utm_enabled': utm_enabled,
        'profile_group': profile_group,
        'profiles': profiles,
        'log_traffic': policy.get('logtraffic') or None,
        'comment': (policy.get('comments') or '').strip(),
    }


def parse_policies(policies: List[Dict]) -> List[Dict]:
    """Normalise every policy, keeping the API (evaluation) order."""
    return [parse_policy(p, seq) for seq, p in enumerate(policies, start=1)]


def _join(items: List[str], negate: bool = False, empty: str = 'None') -> str:
    text = ", ".join(items) if items else empty
    return f"NOT ({text})" if negate and items else text


def generate_policy_report(parsed_policies: List[Dict]) -> str:
    """Generate the formatted firewall policy text report from parse_policies() output."""
    lines = _section_header("FORTIGATE FIREWALL POLICY REPORT")

    if not parsed_policies:
        lines.append("No firewall policies are configured in this VDOM.")
        lines.append("")
        lines.append("=" * 80)
        return "\n".join(lines)

    disabled = sum(1 for p in parsed_policies if not p['enabled'])
    lines.append(f"Policies: {len(parsed_policies)} "
                 f"({len(parsed_policies) - disabled} enabled, {disabled} disabled), "
                 f"listed in evaluation order")
    lines.append("")

    for pol in parsed_policies:
        state = "" if pol['enabled'] else "  [DISABLED]"
        lines.append(f'#{pol["sequence"]}  Policy: "{pol["name"]}" (id: {pol["id"]}){state}')
        lines.append(f"  Action: {pol['action'].upper()}")
        lines.append("-" * 80)
        lines.append(f"  Interfaces: {_join(pol['src_intf'], empty='any')} -> "
                     f"{_join(pol['dst_intf'], empty='any')}")

        src = _join(pol['src_addr'], pol['src_addr_negate'])
        if pol['src_internet_services']:
            src = (f"{src}; Internet Services: {', '.join(pol['src_internet_services'])}"
                   if pol['src_addr'] else f"Internet Services: {', '.join(pol['src_internet_services'])}")
        lines.append(f"  Source: {src}")
        if pol['users'] or pol['groups']:
            who = []
            if pol['users']:
                who.append(f"users: {', '.join(pol['users'])}")
            if pol['groups']:
                who.append(f"groups: {', '.join(pol['groups'])}")
            lines.append(f"  Source Identity: {'; '.join(who)}")

        dst = _join(pol['dst_addr'], pol['dst_addr_negate'])
        if pol['dst_internet_services']:
            dst = (f"{dst}; Internet Services: {', '.join(pol['dst_internet_services'])}"
                   if pol['dst_addr'] else f"Internet Services: {', '.join(pol['dst_internet_services'])}")
        lines.append(f"  Destination: {dst}")

        if pol['services']:
            lines.append(f"  Service: {_join(pol['services'], pol['service_negate'])}")
        elif pol['dst_internet_services']:
            lines.append("  Service: (defined by Internet Service)")
        else:
            lines.append("  Service: None")

        lines.append(f"  Schedule: {pol['schedule']}")

        if pol['action'] == 'accept':
            if pol['nat']:
                nat = f"enabled (IP pool: {', '.join(pol['nat_pools'])})" if pol['nat_pools'] \
                    else "enabled (outgoing interface address)"
            else:
                nat = "disabled"
            lines.append(f"  NAT: {nat}")
            if pol['inspection_mode']:
                lines.append(f"  Inspection Mode: {pol['inspection_mode']}")
            if not pol['utm_enabled']:
                lines.append("  Security Profiles: None (security profiles disabled)")
            elif pol['profile_group']:
                lines.append(f"  Security Profiles: profile group \"{pol['profile_group']}\"")
            elif pol['profiles']:
                lines.append("  Security Profiles:")
                for label, value in pol['profiles']:
                    lines.append(f"    - {label}: {value}")
            else:
                lines.append("  Security Profiles: None")

        if pol['log_traffic']:
            lines.append(f"  Log Traffic: {pol['log_traffic']}")
        if pol['comment']:
            lines.append(f"  Comment: {pol['comment']}")
        lines.append("")

    lines.append("=" * 80)
    return "\n".join(lines)


# --------------------------------------------------------------------------------
# HTML renderer
#
# Turns the section dicts (see "Report model" above) into a single
# self-contained HTML page: no external CSS, fonts or scripts, so the file can be
# emailed, archived or opened offline. Styling follows macs4days.com: a dark
# slate palette, Inter/system sans-serif type, rounded "surface" cards and pill
# badges, with a sky-blue accent.
# --------------------------------------------------------------------------------

# Palette (Tailwind slate/sky/emerald/rose/amber values, as used on macs4days.com).
CSS = """
:root {
  --bg: #020617;            /* slate-950 */
  --surface: rgba(15, 23, 42, 0.9);   /* slate-900 */
  --surface-2: rgba(30, 41, 59, 0.6); /* slate-800 */
  --border: #1e293b;        /* slate-800 */
  --border-2: #334155;      /* slate-700 */
  --text: #f1f5f9;          /* slate-100 */
  --heading: #ffffff;
  --body: #cbd5e1;          /* slate-300 */
  --muted: #94a3b8;         /* slate-400 */
  --accent: #38bdf8;        /* sky-400 */
  --ok: #6ee7b7;   --ok-bg: rgba(16, 185, 129, 0.1);  --ok-bd: rgba(16, 185, 129, 0.4);
  --bad: #fda4af;  --bad-bg: rgba(244, 63, 94, 0.1);  --bad-bd: rgba(244, 63, 94, 0.4);
  --info: #7dd3fc; --info-bg: rgba(14, 165, 233, 0.1); --info-bd: rgba(14, 165, 233, 0.4);
  --warn: #fcd34d; --warn-bg: rgba(245, 158, 11, 0.1); --warn-bd: rgba(245, 158, 11, 0.4);
  --sans: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  color-scheme: dark;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body { margin: 0; background: var(--bg); color: var(--text); font: 400 15px/1.5 var(--sans); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1280px; margin: 0 auto; padding: 0 24px 48px; }

/* Header */
.site-header { border-bottom: 1px solid rgba(51, 65, 85, 0.6); margin-bottom: 28px;
  position: sticky; top: 0; background: rgba(2, 6, 23, 0.85); backdrop-filter: blur(8px); z-index: 5; }
.site-header .wrap { display: flex; align-items: center; gap: 24px; padding-top: 14px; padding-bottom: 14px; flex-wrap: wrap; }
.brand { display: flex; align-items: center; gap: 10px; color: var(--text); font-weight: 600; }
.brand-mark { width: 34px; height: 34px; border-radius: 10px; display: grid; place-items: center;
  background: var(--surface-2); border: 1px solid var(--border-2); color: var(--accent); }
.brand small { display: block; color: var(--muted); font-weight: 400; font-size: 12px; line-height: 1.1; }
.site-nav { display: flex; gap: 6px; flex-wrap: wrap; font-size: 14px; }
.site-nav a { color: var(--body); padding: 6px 12px; border-radius: 9999px; }
.site-nav a:hover { background: var(--surface-2); color: var(--heading); text-decoration: none; }

/* Hero */
h1 { color: var(--heading); font-size: 30px; font-weight: 600; letter-spacing: -0.02em; margin: 0; }
h2 { color: var(--heading); font-size: 20px; font-weight: 600; margin: 0; }
h3 { color: var(--heading); font-size: 16px; font-weight: 600; margin: 0; }
.lede { color: var(--body); font-size: 17px; font-weight: 500; margin: 6px 0 16px; }
.pills { display: flex; gap: 8px; flex-wrap: wrap; }
.pill { display: inline-flex; align-items: center; gap: 6px; height: 32px; padding: 0 12px;
  border-radius: 9999px; border: 1px solid var(--border-2); background: var(--surface-2);
  color: var(--muted); font-size: 13px; font-weight: 500; }
.pill b { color: var(--text); font-weight: 600; }

/* Cards */
.surface-card { background: var(--surface); border: 1px solid var(--border); border-radius: 24px;
  padding: 20px; box-shadow: 0 10px 30px -12px rgba(15, 23, 42, 0.8); }
section.report { margin-top: 32px; scroll-margin-top: 90px; }
.section-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px;
  margin-bottom: 14px; flex-wrap: wrap; }
.section-head p { margin: 2px 0 0; color: var(--muted); font-size: 14px; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-top: 24px; }
.stat { padding: 16px 18px; }
.stat .num { font-size: 26px; font-weight: 600; color: var(--heading); line-height: 1.1; }
.stat .lbl { color: var(--muted); font-size: 13px; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: 16px; }
.empty { color: var(--muted); }
.subhead { margin: 26px 0 12px; color: var(--muted); font-size: 13px; font-weight: 600;
  text-transform: uppercase; letter-spacing: 0.08em; }

/* Badges & chips */
.badge { display: inline-flex; align-items: center; height: 22px; padding: 0 9px; border-radius: 9999px;
  font-size: 12px; font-weight: 600; border: 1px solid var(--border-2); background: var(--surface-2);
  color: var(--muted); white-space: nowrap; text-transform: uppercase; letter-spacing: 0.03em; }
.b-ok { color: var(--ok); background: var(--ok-bg); border-color: var(--ok-bd); }
.b-bad { color: var(--bad); background: var(--bad-bg); border-color: var(--bad-bd); }
.b-info { color: var(--info); background: var(--info-bg); border-color: var(--info-bd); }
.b-warn { color: var(--warn); background: var(--warn-bg); border-color: var(--warn-bd); }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip { display: inline-block; padding: 2px 9px; border-radius: 9999px; font-size: 12.5px;
  background: var(--surface-2); border: 1px solid var(--border); color: var(--body); }
.neg { color: var(--bad); font-weight: 600; font-size: 12px; margin-right: 4px; }
.muted { color: var(--muted); }
.mono { font-family: var(--mono); font-size: 13px; }

/* Profile cards */
.profile header { display: flex; justify-content: space-between; align-items: start; gap: 10px; }
.profile .comment { color: var(--body); font-size: 14px; margin: 6px 0 0; }
.profile .used-in { margin: 12px 0 4px; font-size: 13px; color: var(--muted); }
.profile details { border-top: 1px solid var(--border); padding: 10px 0 0; margin-top: 10px; }
.profile summary { cursor: pointer; display: flex; align-items: center; gap: 8px; list-style: none;
  font-size: 14px; font-weight: 600; color: var(--text); }
.profile summary::-webkit-details-marker { display: none; }
.profile summary::before { content: "\\25B8"; color: var(--muted); font-size: 11px; transition: transform .15s; }
.profile details[open] summary::before { transform: rotate(90deg); }
.profile summary .count { margin-left: auto; color: var(--muted); font-weight: 500; font-size: 13px; }
.profile details .chips { margin: 10px 0 2px 18px; }
.profile .none { font-size: 14px; color: var(--muted); border-top: 1px solid var(--border);
  padding-top: 10px; margin-top: 10px; display: flex; gap: 8px; align-items: center; }
dl.settings { display: grid; grid-template-columns: max-content 1fr; gap: 6px 16px; margin: 12px 0 0;
  padding-top: 12px; border-top: 1px solid var(--border); font-size: 14px; }
dl.settings dt { color: var(--muted); }
dl.settings dd { margin: 0; color: var(--text); }

/* Tables */
.table-wrap { overflow-x: auto; border-radius: 24px; border: 1px solid var(--border); background: var(--surface); }
table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
th { text-align: left; font-weight: 600; color: var(--muted); font-size: 12px; text-transform: uppercase;
  letter-spacing: 0.05em; padding: 12px 14px; border-bottom: 1px solid var(--border-2);
  background: rgba(30, 41, 59, 0.35); white-space: nowrap; position: sticky; top: 0; }
td { padding: 12px 14px; border-bottom: 1px solid var(--border); vertical-align: top; color: var(--body); }
tr:last-child td { border-bottom: 0; }
tbody tr:hover td { background: rgba(30, 41, 59, 0.35); }
tr.disabled td { opacity: 0.55; }
td .name { color: var(--heading); font-weight: 600; }
td .sub { color: var(--muted); font-size: 12.5px; margin-top: 3px; }
td ul { margin: 0; padding: 0; list-style: none; }
td li { white-space: nowrap; }
td li + li { margin-top: 2px; }
.seq { color: var(--muted); font-variant-numeric: tabular-nums; }
.arrow { color: var(--accent); padding: 0 4px; }
.search { height: 38px; min-width: 260px; padding: 0 14px; border-radius: 9999px; border: 1px solid var(--border-2);
  background: var(--surface-2); color: var(--text); font: inherit; font-size: 14px; outline: none; }
.search:focus { border-color: var(--accent); }
footer { margin-top: 40px; color: var(--muted); font-size: 13px; text-align: center; }

@media print {
  :root { --bg: #fff; --surface: #fff; --surface-2: #f1f5f9; --border: #e2e8f0; --border-2: #cbd5e1;
    --text: #0f172a; --heading: #020617; --body: #334155; --muted: #64748b; color-scheme: light; }
  .site-header { position: static; background: #fff; }
  .site-nav, .search { display: none; }
  .surface-card, .table-wrap { box-shadow: none; break-inside: avoid; }
  details > *:not(summary) { display: block !important; }
}
"""

JS = """
document.querySelectorAll('[data-filter]').forEach(function (input) {
  var table = document.getElementById(input.getAttribute('data-filter'));
  var counter = document.getElementById(input.getAttribute('data-filter') + '-count');
  input.addEventListener('input', function () {
    var q = input.value.trim().toLowerCase(), shown = 0, rows = table.tBodies[0].rows;
    for (var i = 0; i < rows.length; i++) {
      var hit = !q || rows[i].textContent.toLowerCase().indexOf(q) !== -1;
      rows[i].style.display = hit ? '' : 'none';
      if (hit) shown++;
    }
    if (counter) counter.textContent = q ? shown + ' of ' + rows.length + ' shown' : '';
  });
});
"""

SECTION_NAV = {
    'policies': 'Policies',
    'webfilter': 'Web Filter',
    'dnsfilter': 'DNS Filter',
    'appcontrol': 'App Control',
    'clash': 'Web/DNS Clashes',
}

SECTION_INTRO = {
    'policies': 'Listed in evaluation order. Disabled policies are dimmed.',
    'webfilter': 'Web filter profiles referenced by firewall policies.',
    'dnsfilter': 'DNS filter profiles referenced by firewall policies.',
    'appcontrol': 'Application control lists referenced by firewall policies. '
                  'Categories with no explicit entry are monitored by default.',
    'clash': 'FortiGuard categories that a policy’s web filter and DNS filter '
             'profiles treat differently.',
}

ACTION_CLASS = {
    'accept': 'b-ok', 'allow': 'b-ok', 'pass': 'b-ok',
    'deny': 'b-bad', 'block': 'b-bad', 'reset': 'b-bad',
    'monitor': 'b-info',
    'warning': 'b-warn', 'authenticate': 'b-warn',
}


def _e(value) -> str:
    return escape(str(value), quote=True)


def _badge(action: str, text: str = None) -> str:
    cls = ACTION_CLASS.get((action or '').lower(), '')
    return f'<span class="badge {cls}">{_e(text or action)}</span>'


def _ul(items: List[str], negate: bool = False, empty: str = '<span class="muted">none</span>') -> str:
    if not items:
        return empty
    neg = '<span class="neg">NOT</span>' if negate else ''
    return neg + '<ul>' + ''.join(f'<li>{_e(i)}</li>' for i in items) + '</ul>'


def _chips(items: List[str]) -> str:
    return '<div class="chips">' + ''.join(f'<span class="chip">{_e(i)}</span>' for i in items) + '</div>'


# ------------------------------------------------------------------ policies

def _policy_row(p: Dict) -> str:
    name = f'<div class="name">{_e(p["name"])}</div>'
    if p['comment']:
        name += f'<div class="sub">{_e(p["comment"])}</div>'
    status = '' if p['enabled'] else ' <span class="badge">Disabled</span>'

    src = _ul(p['src_addr'], p['src_addr_negate'], empty='')
    if p['src_internet_services']:
        src += '<div class="sub">Internet Service</div>' + _ul(p['src_internet_services'])
    if p['users'] or p['groups']:
        src += '<div class="sub">Identity</div>' + _ul(p['users'] + p['groups'])
    src = src or '<span class="muted">none</span>'

    dst = _ul(p['dst_addr'], p['dst_addr_negate'], empty='')
    if p['dst_internet_services']:
        dst += '<div class="sub">Internet Service</div>' + _ul(p['dst_internet_services'])
    dst = dst or '<span class="muted">none</span>'

    if p['services']:
        svc = _ul(p['services'], p['service_negate'])
    elif p['dst_internet_services']:
        svc = '<span class="muted">via Internet Service</span>'
    else:
        svc = '<span class="muted">none</span>'

    if p['action'] != 'accept':
        nat = profiles = '<span class="muted">—</span>'
    else:
        if p['nat']:
            nat = ('<span class="badge b-info">NAT</span><div class="sub">'
                   + (_e(', '.join(p['nat_pools'])) if p['nat_pools'] else 'interface address')
                   + '</div>')
        else:
            nat = '<span class="muted">off</span>'
        if not p['utm_enabled']:
            profiles = '<span class="muted">disabled</span>'
        elif p['profile_group']:
            profiles = f'<div class="sub">group</div>{_e(p["profile_group"])}'
        elif p['profiles']:
            profiles = '<ul>' + ''.join(
                f'<li><span class="muted">{_e(label)}:</span> {_e(value)}</li>'
                for label, value in p['profiles']) + '</ul>'
        else:
            profiles = '<span class="muted">none</span>'
        if p['inspection_mode']:
            profiles += f'<div class="sub">{_e(p["inspection_mode"])}-based inspection</div>'

    intf = (f'{_e(", ".join(p["src_intf"]) or "any")}<span class="arrow">→</span>'
            f'{_e(", ".join(p["dst_intf"]) or "any")}')

    return (f'<tr class="{"" if p["enabled"] else "disabled"}">'
            f'<td class="seq">{p["sequence"]}</td>'
            f'<td class="mono">{_e(p["id"])}</td>'
            f'<td>{name}</td>'
            f'<td>{_badge(p["action"])}{status}</td>'
            f'<td style="white-space:nowrap">{intf}</td>'
            f'<td>{src}</td><td>{dst}</td><td>{svc}</td>'
            f'<td>{_e(p["schedule"])}</td>'
            f'<td>{nat}</td><td>{profiles}</td>'
            f'<td>{_e(p["log_traffic"] or "")}</td></tr>')


def _policies_section(section: Dict) -> str:
    policies = section['policies']
    if not policies:
        return '<div class="surface-card empty">No firewall policies are configured in this VDOM.</div>'
    head = ''.join(f'<th>{h}</th>' for h in
                   ['#', 'ID', 'Name', 'Action', 'Interfaces', 'Source', 'Destination',
                    'Service', 'Schedule', 'NAT', 'Security Profiles', 'Log'])
    rows = ''.join(_policy_row(p) for p in policies)
    return (f'<div class="table-wrap"><table id="policy-table"><thead><tr>{head}</tr></thead>'
            f'<tbody>{rows}</tbody></table></div>')


# ------------------------------------------------------------------ profiles

def _profile_card(p: Dict) -> str:
    out = ['<article class="surface-card profile"><header>',
           f'<h3>{_e(p["name"])}</h3>',
           '' if p['used'] else '<span class="badge b-warn">Unused</span>',
           '</header>']
    if p['comment']:
        out.append(f'<p class="comment">{_e(p["comment"])}</p>')
    if p['used']:
        refs = [f'{pol["name"]} (id {pol["id"]})' for pol in p['policies']]
        out.append(f'<div class="used-in">Used in {len(refs)} '
                   f'polic{"y" if len(refs) == 1 else "ies"}</div>{_chips(refs)}')
    else:
        out.append('<div class="used-in">Not referenced by any policy</div>')

    for lst in p['lists']:
        label = _badge(lst['action'], lst['label'])
        if lst['items']:
            # Collapse long lists (e.g. the implicit app-control "monitor" set).
            open_attr = ' open' if len(lst['items']) <= 12 else ''
            out.append(f'<details{open_attr}><summary>{label}'
                       f'<span class="count">{len(lst["items"])}</span></summary>'
                       f'{_chips(lst["items"])}</details>')
        elif lst['show_none']:
            out.append(f'<div class="none">{label}<span>None</span></div>')

    if p['settings']:
        out.append('<dl class="settings">' + ''.join(
            f'<dt>{_e(k)}</dt><dd>{_e(v)}</dd>' for k, v in p['settings']) + '</dl>')
    out.append('</article>')
    return ''.join(out)


def _html_profile_section(section: Dict) -> str:
    if not section['used'] and not section['unused']:
        return f'<div class="surface-card empty">{_e(section["empty_message"])}</div>'
    out = []
    if section['used']:
        out.append('<div class="grid">' + ''.join(_profile_card(p) for p in section['used']) + '</div>')
    if section['unused']:
        out.append('<div class="subhead">Configured but unused</div>')
        out.append('<div class="grid">' + ''.join(_profile_card(p) for p in section['unused']) + '</div>')
    return ''.join(out)


# ------------------------------------------------------------------ clashes

def _clash_section(section: Dict) -> str:
    clashes = section['clashes']
    if not clashes:
        return '<div class="surface-card empty">No web/DNS category action clashes found.</div>'
    rows = []
    for c in clashes:
        span = len(c['clashes'])
        for i, (cat, web, dns) in enumerate(c['clashes']):
            lead = ''
            if i == 0:
                lead = (f'<td rowspan="{span}"><div class="name">{_e(c["policy_name"])}</div>'
                        f'<div class="sub">id {_e(c["policy_id"])}</div></td>'
                        f'<td rowspan="{span}">{_e(c["web_profile"])}</td>'
                        f'<td rowspan="{span}">{_e(c["dns_profile"])}</td>')
            rows.append(f'<tr>{lead}<td>{_e(cat)}</td><td>{_badge(web)}</td><td>{_badge(dns)}</td></tr>')
    head = ''.join(f'<th>{h}</th>' for h in
                   ['Policy', 'Web Filter Profile', 'DNS Filter Profile', 'Category',
                    'Web Filter', 'DNS Filter'])
    return (f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


# ------------------------------------------------------------------ page

def _section_summary(section: Dict) -> str:
    key = section['key']
    if key == 'policies':
        pols = section['policies']
        off = sum(1 for p in pols if not p['enabled'])
        return f'{len(pols)} policies · {len(pols) - off} enabled · {off} disabled'
    if key == 'clash':
        n = len(section['clashes'])
        return f'{n} polic{"y" if n == 1 else "ies"} with clashes'
    used, unused = len(section['used']), len(section['unused'])
    return f'{used} in use' + (f' · {unused} unused' if unused else '')


def _stats(sections: List[Dict]) -> str:
    cards = []
    for s in sections:
        key = s['key']
        if key == 'policies':
            num = len(s['policies'])
            lbl = 'Firewall policies'
        elif key == 'clash':
            num = len(s['clashes'])
            lbl = 'Policies with web/DNS clashes'
        else:
            num = len(s['used'])
            lbl = f'{SECTION_NAV[key]} profiles in use'
        cards.append(f'<a class="surface-card stat" href="#{key}" style="text-decoration:none">'
                     f'<div class="num">{num}</div><div class="lbl">{_e(lbl)}</div></a>')
    return '<div class="stats">' + ''.join(cards) + '</div>'


RENDERERS = {
    'policies': _policies_section,
    'webfilter': _html_profile_section,
    'dnsfilter': _html_profile_section,
    'appcontrol': _html_profile_section,
    'clash': _clash_section,
}

LOGO = ('<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>')


def render_html(sections: List[Dict], meta: Dict) -> str:
    """Render the report sections as one self-contained HTML document.

    meta: {'host', 'vdom', 'generated', 'include_unused'}
    """
    nav = ''.join(f'<a href="#{s["key"]}">{SECTION_NAV[s["key"]]}</a>' for s in sections)

    body = []
    for s in sections:
        key = s['key']
        tools = ''
        if key == 'policies' and s['policies']:
            tools = ('<div style="display:flex;align-items:center;gap:10px">'
                     '<span id="policy-table-count" class="muted" style="font-size:13px"></span>'
                     '<input class="search" type="search" placeholder="Filter policies…" '
                     'data-filter="policy-table" aria-label="Filter policies"></div>')
        body.append(
            f'<section class="report" id="{key}">'
            f'<div class="section-head"><div><h2>{_e(SECTION_NAV[key])}</h2>'
            f'<p>{_e(SECTION_INTRO[key])} {_e(_section_summary(s))}.</p></div>{tools}</div>'
            f'{RENDERERS[key](s)}</section>')

    title = f'FortiGate report · {meta["host"]} · {meta["vdom"]}'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<style>{CSS}</style>
</head>
<body>
<header class="site-header"><div class="wrap">
  <a class="brand" href="#top"><span class="brand-mark">{LOGO}</span>
    <span>fortireport<small>FortiGate config report</small></span></a>
  <nav class="site-nav">{nav}</nav>
</div></header>
<main class="wrap" id="top">
  <h1>FortiGate Configuration Report</h1>
  <p class="lede">Firewall policies and the security profiles they use.</p>
  <div class="pills">
    <span class="pill">Device <b>{_e(meta['host'])}</b></span>
    <span class="pill">VDOM <b>{_e(meta['vdom'])}</b></span>
    <span class="pill">Generated <b>{_e(meta['generated'])}</b></span>
    {'<span class="pill">Including unused profiles</span>' if meta.get('include_unused') else ''}
  </div>
  {_stats(sections)}
  {''.join(body)}
  <footer>Generated by fortireport</footer>
</main>
<script>{JS}</script>
</body>
</html>
"""


def list_app_categories(fg: 'FortiGateAPI', examples: int = 6):
    """Print every application category ID present on the device with a few
    example application names, so APP_CATEGORIES can be verified/extended."""
    print("Fetching application signatures...")
    applications = fg.get_applications()
    print(f"Retrieved {len(applications)} application signatures.\n")

    by_category: Dict[int, List[str]] = {}
    for sig in applications:
        cat_id = sig.get('category')
        if not isinstance(cat_id, int):
            continue
        by_category.setdefault(cat_id, [])
        if 'name' in sig:
            by_category[cat_id].append(sig['name'])

    print("=" * 80)
    print("APPLICATION CATEGORY IDS")
    print("=" * 80)
    for cat_id in sorted(by_category):
        name = APP_CATEGORIES.get(cat_id, "<unmapped>")
        samples = ", ".join(by_category[cat_id][:examples])
        print(f"  id {cat_id:>3}  {name:<22} ({len(by_category[cat_id])} apps)  e.g. {samples}")
    print("=" * 80)


class ReportWriter:
    """Routes progress/status messages to stdout only, and report text to
    stdout (unless very_quiet) and to the output file, if one was given."""

    def __init__(self, output_file: Optional[str] = None, very_quiet: bool = False):
        self.very_quiet = very_quiet
        self._fh = open(output_file, 'w') if output_file else None

    def status(self, msg: str = "") -> None:
        """Progress/info message: stdout only, never written to the output file."""
        if not self.very_quiet:
            print(msg)

    def report(self, text: str) -> None:
        """Report text: goes to stdout (unless very_quiet) and to the output file."""
        if not self.very_quiet:
            print(text)
        if self._fh:
            self._fh.write(text + "\n")

    def close(self) -> None:
        if self._fh:
            self._fh.close()


def main():
    parser = argparse.ArgumentParser(
        description='Connect to FortiGate API',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='Examples:\n'
               '  read -rs FGT_API_KEY && export FGT_API_KEY   # prompts silently, never touches\n'
               '                                                # the command line or shell history\n'
               '  python fortireport.py --fqdn dc-abc-fw01.xy.com:8443 --vdom FG-traffic\n'
               '  python fortireport.py --fqdn dc-abc-fw01.xy.com:8443 --vdom FG-traffic --api-key YOUR_API_KEY\n'
               '  python fortireport.py --fqdn dc-abc-fw01.xy.com:8443 -o report.txt --very-quiet'
    )

    parser.add_argument('-f', '--fqdn', required=True,
                        help='Fully Qualified Domain Name with optional port (FQDN[:PORT])')
    parser.add_argument('-v', '--vdom', default=None,
                        help="Virtual Domain name (default: 'root', FortiGate's default VDOM)")
    parser.add_argument('-k', '--api-key', default=None,
                        help='API key for authentication. Passing this leaves it visible in '
                             'shell history and process listings; prefer setting the '
                             'FGT_API_KEY environment variable instead (see examples below).')
    parser.add_argument('-p', '--policies', action='store_true',
                        help='Include the firewall policy report')
    parser.add_argument('-w', '--webfilter', action='store_true',
                        help='Include the WebFilter profile report')
    parser.add_argument('-d', '--dnsfilter', action='store_true',
                        help='Include the DNS Filter profile report')
    parser.add_argument('-a', '--appcontrol', action='store_true',
                        help='Include the Application Control report')
    parser.add_argument('-c', '--check-clash', action='store_true',
                        help='Include the Web/DNS filter clash report')
    parser.add_argument('-u', '--include-unused', action='store_true',
                        help='Also list profiles that are configured but not referenced by '
                             'any policy, in a "CONFIGURED BUT UNUSED PROFILES" section at the '
                             'end of each report (default: only used profiles are shown)')
    parser.add_argument('-l', '--list-app-categories', action='store_true',
                        help='List application category IDs with example app names and exit '
                             '(helps map/verify the APP_CATEGORIES table) ')
    parser.add_argument('-b', '--ca-bundle', metavar='PATH',
                        help='Verify the FortiGate\'s TLS certificate against this CA bundle '
                             '(e.g. the internal CA that issued it). By default TLS verification '
                             'is skipped, since FortiGate appliances typically ship with a '
                             'self-signed certificate.')
    parser.add_argument('-o', '--output-file', metavar='PATH',
                        help='Also write report text to this file (progress/status messages '
                             'are never written to it, only stdout).')
    parser.add_argument('-F', '--format', choices=['text', 'html'], default='text',
                        help="Report output format (default: 'text'). 'html' produces a single "
                             "self-contained HTML page; combine with -o to save it, e.g. "
                             "-F html -o report.html")
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='Suppress the "Defaults used:" summary printed for any omitted '
                             'argument.')
    parser.add_argument('-Q', '--very-quiet', action='store_true',
                        help='Suppress all stdout output (progress messages, the "Defaults '
                             'used:" summary, and report text). Requires --output-file/-o, '
                             'since otherwise there would be no output at all.')

    args = parser.parse_args()

    if args.very_quiet and not args.output_file:
        parser.error('--very-quiet requires --output-file/-o (otherwise there would be no '
                     'output at all)')

    # Default: with no section flag, run everything.
    do_pol = args.policies
    do_web = args.webfilter
    do_dns = args.dnsfilter
    do_app = args.appcontrol
    do_clash = args.check_clash
    sections_defaulted = not (do_pol or do_web or do_dns or do_app or do_clash)
    if sections_defaulted:
        do_pol = do_web = do_dns = do_app = do_clash = True

    fqdn = args.fqdn
    vdom = args.vdom or 'root'
    api_key = args.api_key or os.environ.get('FGT_API_KEY')
    api_key_from_env = not args.api_key and api_key
    if not api_key:
        parser.error('an API key is required: pass --api-key or set FGT_API_KEY')

    defaults_used = []
    if not args.vdom:
        defaults_used.append("--vdom (defaulted to 'root')")
    if sections_defaulted:
        defaults_used.append('--policies/--webfilter/--dnsfilter/--appcontrol/--check-clash '
                             '(none given, defaulting to all)')
    if not args.ca_bundle:
        defaults_used.append('--ca-bundle (not given, TLS certificate verification disabled)')
    if api_key_from_env:
        defaults_used.append('--api-key (not given, using FGT_API_KEY environment variable)')

    if defaults_used and not args.quiet and not args.very_quiet:
        print('Defaults used:')
        for line in defaults_used:
            print(f'  - {line}')
        print()

    try:
        writer = ReportWriter(args.output_file, very_quiet=args.very_quiet)
    except OSError as e:
        parser.error(f'cannot open --output-file {args.output_file!r}: {e}')

    writer.status(f"Connecting to {fqdn} (VDOM: {vdom})...")
    fg = FortiGateAPI(fqdn, api_key, vdom, ca_bundle=args.ca_bundle)

    if args.list_app_categories:
        list_app_categories(fg)
        writer.close()
        return

    writer.status("Fetching firewall policies...")
    policies = fg.get_firewall_policies()
    writer.status(f"Retrieved {len(policies)} policies.")

    # FortiGuard categories are shared by webfilter, DNS filter and the clash check.
    categories = {}
    if do_web or do_dns or do_clash:
        writer.status("Fetching FortiGuard categories...")
        categories = fg.get_webfilter_categories()
        writer.status(f"Retrieved {len(categories)} categories.")

    # The clash check needs both web and DNS profile data regardless of section flags.
    web_profiles = []
    if do_web or do_clash:
        writer.status("Fetching webfilter profiles...")
        web_profiles = fg.get_webfilter_profiles()
        writer.status(f"Retrieved {len(web_profiles)} webfilter profiles.")

    dns_profiles = []
    if do_dns or do_clash:
        writer.status("Fetching DNS filter profiles...")
        dns_profiles = fg.get_dnsfilter_profiles()
        writer.status(f"Retrieved {len(dns_profiles)} DNS filter profiles.")

    domain_filter_names = {}
    if do_dns:
        domain_filter_names = fg.get_dnsfilter_domain_filters()

    app_lists = []
    app_names = {}
    app_category_names = dict(APP_CATEGORIES)
    if do_app:
        writer.status("Fetching application control lists...")
        app_lists = fg.get_application_lists()
        writer.status(f"Retrieved {len(app_lists)} application control lists.")
        writer.status("Fetching application signatures...")
        applications = fg.get_applications()
        writer.status(f"Retrieved {len(applications)} application signatures.")
        # Build signature id -> name, and discover the full set of categories
        # present on this box so unconfigured (implicitly monitored) categories
        # still appear in the report.
        for sig in applications:
            if 'id' in sig and 'name' in sig:
                app_names[sig['id']] = sig['name']
            cat_id = sig.get('category')
            if isinstance(cat_id, int):
                app_category_names.setdefault(cat_id, APP_CATEGORIES.get(cat_id, f"Category-{cat_id}"))

    writer.status("\nGenerating report...\n")

    sections: List[Dict] = []

    if do_pol:
        sections.append({'key': 'policies', 'title': "FORTIGATE FIREWALL POLICY REPORT",
                         'policies': parse_policies(policies)})

    if do_web:
        web_pol = get_profile_policy_mapping(policies, 'webfilter-profile')
        sections.append(build_webfilter_section(web_profiles, categories, web_pol,
                                                args.include_unused))

    if do_dns:
        dns_pol = get_profile_policy_mapping(policies, 'dnsfilter-profile')
        sections.append(build_dns_section(dns_profiles, categories, dns_pol,
                                          domain_filter_names, args.include_unused))

    if do_app:
        app_pol = get_profile_policy_mapping(policies, 'application-list')
        sections.append(build_app_section(app_lists, app_pol, app_names, app_category_names,
                                          args.include_unused))

    if do_clash:
        web_by_name = {p['name']: p for p in web_profiles if 'name' in p}
        dns_by_name = {p['name']: p for p in dns_profiles if 'name' in p}
        sections.append(build_clash_section(
            find_webdns_clashes(policies, web_by_name, dns_by_name, categories)))

    if args.format == 'html':
        meta = {
            'host': fg.host,
            'vdom': vdom,
            'generated': datetime.now().astimezone().strftime('%Y-%m-%d %H:%M %Z'),
            'include_unused': args.include_unused,
        }
        writer.report(render_html(sections, meta))
    else:
        for section in sections:
            writer.report(render_section_text(section))
            # The clash section has always been printed last with no trailing blank line.
            if section['key'] != 'clash':
                writer.report("")

    writer.close()


if __name__ == "__main__":
    main()
