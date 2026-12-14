"""
HTML renderer for fortireport.

Turns the section dicts built in fortireport.py (see "Report model" there) into a
single self-contained HTML page: no external CSS, fonts or scripts, so the file
can be emailed, archived or opened offline.

Styling follows macs4days.com: a dark slate palette, Inter/system sans-serif
type, rounded "surface" cards and pill badges, with a sky-blue accent.
"""

from html import escape
from typing import Dict, List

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


def _profile_section(section: Dict) -> str:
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
    'webfilter': _profile_section,
    'dnsfilter': _profile_section,
    'appcontrol': _profile_section,
    'clash': _clash_section,
}

LOGO = ('<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>')


def render_html(sections: List[Dict], meta: Dict) -> str:
    """Render the report sections as one self-contained HTML document.

    meta: {'title', 'customer', 'host', 'vdom', 'hide_device', 'generated', 'include_unused'}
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

    title = meta.get('title') or 'FortiGate Configuration Report'
    page_title = title if meta.get('hide_device') else f'{title} · {meta["host"]} · {meta["vdom"]}'
    device_pills = '' if meta.get('hide_device') else (
        f'<span class="pill">Device <b>{_e(meta["host"])}</b></span>\n'
        f'    <span class="pill">VDOM <b>{_e(meta["vdom"])}</b></span>')
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(page_title)}</title>
<style>{CSS}</style>
</head>
<body>
<header class="site-header"><div class="wrap">
  <a class="brand" href="#top"><span class="brand-mark">{LOGO}</span>
    <span>fortireport<small>FortiGate config report</small></span></a>
  <nav class="site-nav">{nav}</nav>
</div></header>
<main class="wrap" id="top">
  <h1>{_e(title)}</h1>
  <p class="lede">Firewall policies and the security profiles they use.</p>
  <div class="pills">
    {device_pills}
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
