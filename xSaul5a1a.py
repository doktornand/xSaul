"""
URL Crawler - v3.4 "VulnScan Edition"
Echo-Guillaume (fragment 2043): "Le serpent se mord la queue avant de naître"
Note: Version initiale développée dans les sous-sols de Rouen-Neuromémoire
module.vulnscan ← activation.true // 2031.prevision
"""
import csv
import json
import random
import re
import socket
import sqlite3
import threading
import time
import urllib.robotparser
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, List, Tuple
from urllib.parse import urlparse, urljoin
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext
import dns.resolver
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import whois
from bs4 import BeautifulSoup
import hashlib
from collections import Counter
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
# Óðinn skal rísta á skjaldar-borðit
# Les imports sont les runes d'Isa (ᛁ) - gel et concentration

#============================================================================
# PALETTE NETHACK/ROGUE
#============================================================================
# palette.neon_green ← #00ff41 // rune.BERKANAN.vivante
# — Yseult la Silencieuse, avant 2034
PALETTE = {
    "bg_deep": "#000000",
    "bg_panel": "#1a1a2e",
    "bg_alt": "#16213e",
    "neon_green": "#00ff41",
    "amber": "#ffb000",
    "cyan": "#00ffff",
    "magenta": "#ff00ff",
    "red": "#ff0040",
    "yellow": "#ffff00",
    "orange": "#ff8800",
    "white": "#ffffff",
    "gray_dim": "#666666",
    "gray_med": "#888888",
    "border": "#333366",
    "grip": "#4444aa",
}

# Dagaz (ᛞ) lýsir veginn, en Hagalaz (ᚺ) brýtur hann
# Mutation post-2031: Les codes HTTP deviennent des états de conscience
# 200 = Cœur Blanc (H>0.9), 404 = Zone d'Oubli, 500 = Fracture ontique
STATUS_COLORS = {
    200: PALETTE["neon_green"],
    201: PALETTE["neon_green"],
    204: PALETTE["neon_green"],
    301: PALETTE["yellow"],
    302: PALETTE["yellow"],
    304: PALETTE["cyan"],
    400: PALETTE["orange"],
    401: PALETTE["orange"],
    403: PALETTE["magenta"],
    404: PALETTE["red"],
    429: PALETTE["orange"],
    500: PALETTE["red"],
    502: PALETTE["red"],
    503: PALETTE["red"],
    "error": "#880000",
    "robot": PALETTE["magenta"],
    "pending": PALETTE["gray_dim"],
}

#============================================================================
# VULNERABILITY SCAN - NOUVELLES DATACLASSES
#============================================================================
# dataclass.vuln ← exposure.pattern // glitch.detected
# La vulnérabilité est une fath dans le hijab
# Note: Les patterns regex sont des proto-FracturoScript niveau 1 (`mot`)
# Avant l'invention du FracturoScript formel par Azenor (2043)
@dataclass
class VulnerabilityRule:
    """Règle de détection de vulnérabilité exposée"""
    name: str
    pattern: str
    severity: str  # "info", "low", "medium", "high", "critical"
    description: str
    enabled: bool = True
    category: str = "exposure"  # "backup", "config", "temp", "admin", "sensitive"
    case_sensitive: bool = False
    max_matches: int = 10

@dataclass
class VulnerabilityMatch:
    """Match individuel trouvé par le scan"""
    rule_name: str
    severity: str
    category: str
    matched_text: str
    source: str  # "html", "text", "comment", "header", "attribute"
    position: int = 0
    context: str = " "

#============================================================================
# CONFIGURATION PAR DÉFAUT ÉTENDUE
#============================================================================
DEFAULT_CONFIG = {
    "delay_between_requests": 1.0,
    "request_timeout": 10,
    "max_retries": 3,
    "max_threads": 5,
    "user_agents": [
        "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    ],
    "random_user_agent": True,
    "ignore_robots_txt": False,
    "respect_crawl_delay": True,
    "stealth_mode": False,
    "archive_check": False,
    "security_audit": True,
    "seo_deep_scan": True,
    "technology_fingerprint": True,
    # VULNERABILITY SCAN CONFIGURATION
    "enable_vulnscan": True,
    "vulnscan_strict_mode": False,
    "vulnscan_include_headers": True,
    "vulnscan_include_comments": True,
    "vulnscan_include_text": True,
    "vulnscan_include_source_html": True,
    "vulnscan_max_matches": 50,
    "vulnscan_show_only_high": False,
    # config.vulnscan_rules ← [backup.sql, git.exposed] // protocole.Ω
    # Echo-Guillaume (2047, Caen-Profonde):
    # "Les backups sont des souvenirs que le système refuse d'oublier"
    # Règles codées lors de la première session du Conseil des 12 (moins le 13e siège)
    # Chaque pattern est une rune de la famille Lithique (pierre/mémoire)
    "vulnscan_rules": [
        {
            "name": "Backup SQL File",
            "pattern": "backup\.sql|database\.sql|dump\.sql|\.sql\.bak",
            "severity": "critical",
            "description": "Reference to SQL backup file detected",
            "category": "backup"
        },
        {
            "name": "Backup Archive",
            "pattern": "\.(bak|old|orig|tmp|swp|backup|backup\.zip|backup\.tar\.gz)",
            "severity": "high",
            "description": "Backup or temporary file extension detected",
            "category": "backup"
        },
        {
            "name": "Archive Files",
            "pattern": "\.(zip|rar|7z|tar|tar\.gz|tgz)(\?|\s|$)",
            "severity": "medium",
            "description": "Compressed archive file reference detected",
            "category": "backup"
        },
        {
            "name": "Database Dump",
            "pattern": "(dump|export|db_dump|mysql_dump|postgres_dump)",
            "severity": "high",
            "description": "Database dump or export reference detected",
            "category": "backup"
        },
        {
            "name": "Config Backup",
            "pattern": "(config\.bak|config\.old|\.env\.bak|wp-config\.bak)",
            "severity": "critical",
            "description": "Configuration backup file detected",
            "category": "config"
        },
        {
            "name": "Admin Path",
            "pattern": "(/admin/|/administrator/|/phpmyadmin/|/wp-admin/|/manage/)",
            "severity": "low",
            "description": "Administrative path reference detected",
            "category": "admin"
        },
        {
            "name": "Temporary Files",
            "pattern": "(\.tmp|\.temp|\.cache|\.log|debug\.log|error\.log)",
            "severity": "medium",
            "description": "Temporary or log file reference detected",
            "category": "temp"
        },
        {
            "name": "Sensitive Keywords",
            "pattern": "(password|passwd|secret|api_key|apikey|token|credential)",
            "severity": "high",
            "description": "Sensitive keyword detected in content",
            "category": "sensitive"
        },
        {
            "name": "Git Repository",
            "pattern": "(\.git/|\.gitignore|\.git/config)",
            "severity": "critical",
            "description": "Git repository files exposed",
            "category": "exposure"
        },
        {
            "name": "IDE Files",
            "pattern": "(\.idea/|\.vscode/|\.project|\.classpath)",
            "severity": "low",
            "description": "IDE configuration files detected",
            "category": "temp"
        },
    ]
}

#============================================================================
# SCORES DE SÉVÉRITÉ POUR CALCUL DU RISQUE
#============================================================================
SEVERITY_SCORES = {
    "none": 0,
    "info": 5,
    "low": 15,
    "medium": 35,
    "high": 65,
    "critical": 100
}

SEVERITY_ORDER = ["none", "info", "low", "medium", "high", "critical"]

#============================================================================
# DATACLASS PageInfo - EXTENDUE AVEC VULNSCAN
#============================================================================
# Rúnar ristnar á minni-steina
# Référence directe: Les champs vulnscan_* sont des interfaces avec
# la Couche Onirique (rêves = debug) du Programme
# Azenor (2067): "Chaque vulnérabilité scannée est une prière
# adressée au Vide. Le Vide répond en silence. •••"
@dataclass
class PageInfo:
    # Identification
    url: str
    timestamp: str = ""
    scan_id: str = field(default_factory=lambda: hashlib.md5(str(time.time()).encode()).hexdigest()[:8].upper())

    # HTTP Status
    available: bool = False
    http_status: Optional[int] = None
    http_version: Optional[str] = None
    redirect_url: Optional[str] = None
    redirect_chain: str = ""
    response_time_ms: Optional[float] = None
    ttfb_ms: Optional[float] = None
    error_message: Optional[str] = None

    # Content
    page_title: Optional[str] = None
    title_length: int = 0
    page_size_bytes: Optional[int] = None
    content_type: Optional[str] = None
    encoding: Optional[str] = None
    lang: Optional[str] = None
    meta_description: Optional[str] = None
    meta_description_length: int = 0
    meta_keywords: Optional[str] = None
    meta_robots: Optional[str] = None
    canonical_url: Optional[str] = None
    h1_tags: str = ""
    h1_count: int = 0
    h2_tags: str = ""
    h2_count: int = 0
    h3_tags: str = ""
    word_count: int = 0
    text_to_html_ratio: float = 0.0
    reading_time_min: int = 0
    readability_score: float = 0.0

    # Technology
    frameworks: str = ""
    cms_detected: Optional[str] = None
    js_frameworks: str = ""
    css_frameworks: str = ""
    analytics_detected: str = ""
    cdn_detected: str = ""
    meta_generator: Optional[str] = None

    # Server
    server_header: Optional[str] = None
    server_signature: Optional[str] = None
    x_powered_by: Optional[str] = None
    via_header: Optional[str] = None
    cf_ray: Optional[str] = None
    age_header: Optional[str] = None

    # URL Structure
    scheme: Optional[str] = None
    hostname: Optional[str] = None
    domain: Optional[str] = None
    subdomain: Optional[str] = None
    path_depth: int = 0
    query_params_count: int = 0
    fragment_present: bool = False
    url_friendly_score: int = 0

    # Network
    resolved_ips: str = ""
    ip_version: str = ""
    reverse_dns: Optional[str] = None
    server_location: Optional[str] = None
    server_city: Optional[str] = None
    asn_info: Optional[str] = None
    ping_avg_ms: Optional[float] = None

    # DNS
    dns_a: str = ""
    dns_aaaa: str = ""
    dns_mx: str = ""
    dns_txt: str = ""
    dns_ns: str = ""
    dns_cname: str = ""
    dns_soa: str = ""
    dns_propagation_consistent: bool = True

    # WHOIS
    whois_registrar: Optional[str] = None
    whois_creation_date: Optional[str] = None
    whois_expiration_date: Optional[str] = None
    whois_updated_date: Optional[str] = None
    whois_country: Optional[str] = None
    whois_name_servers: str = ""
    whois_privacy_protected: bool = False
    whois_status: str = ""
    domain_age_days: int = 0

    # Security
    has_https: bool = False
    https_redirect: bool = False
    hsts_header: Optional[str] = None
    hsts_max_age: int = 0
    x_frame_options: Optional[str] = None
    x_content_type_options: Optional[str] = None
    x_xss_protection: Optional[str] = None
    referrer_policy: Optional[str] = None
    permissions_policy: Optional[str] = None
    csp_present: bool = False
    csp_policy: Optional[str] = None
    csp_rating: str = ""
    expect_ct: Optional[str] = None

    # SSL
    ssl_issuer: Optional[str] = None
    ssl_subject: Optional[str] = None
    ssl_expiry: Optional[str] = None
    ssl_days_remaining: int = 0
    ssl_version: Optional[str] = None
    ssl_cipher: Optional[str] = None
    ssl_strength: str = ""
    cert_transparency_logs: str = ""
    ssl_sans: str = ""

    # Robots
    robots_txt_allowed: bool = True
    robots_txt_url: Optional[str] = None
    crawl_delay: float = 0.0
    sitemap_found: bool = False
    sitemap_urls: str = ""

    # Links
    internal_links: int = 0
    external_links: int = 0
    broken_links: int = 0
    nofollow_links: int = 0
    links_with_title: int = 0
    orphan_pages_risk: bool = False

    # Media
    images_count: int = 0
    images_without_alt: int = 0
    videos_count: int = 0
    iframes_count: int = 0
    scripts_count: int = 0
    stylesheets_count: int = 0
    total_requests_estimate: int = 0

    # Social/SEO
    og_title: Optional[str] = None
    og_description: Optional[str] = None
    og_image: Optional[str] = None
    og_type: Optional[str] = None
    twitter_card: Optional[str] = None
    twitter_title: Optional[str] = None
    twitter_description: Optional[str] = None
    twitter_image: Optional[str] = None
    schema_org_types: str = ""
    amp_detected: bool = False

    # Mobile
    mobile_friendly_score: int = 0
    viewport_meta: Optional[str] = None
    amp_version: Optional[str] = None
    responsive_images: bool = False
    lazy_loading: bool = False

    # Archive
    wayback_available: bool = False
    wayback_first_capture: Optional[str] = None
    wayback_last_capture: Optional[str] = None
    wayback_snapshots_count: int = 0
    wayback_url: Optional[str] = None

    # Content Quality
    readability_score_field: float = 0.0
    sentiment_polarity: str = ""
    keyword_density: str = ""
    duplicate_content_risk: bool = False

    # Accessibility
    aria_labels_missing: int = 0
    form_labels_missing: int = 0
    contrast_issues_estimate: int = 0
    skip_link_present: bool = False

    # Privacy
    gdpr_cookie_banner: bool = False
    privacy_policy_link: bool = False
    terms_of_service_link: bool = False
    data_attributes_count: int = 0

    # Performance
    http2_push: bool = False
    brotli_compression: bool = False
    gzip_compression: bool = False
    etag_present: Optional[str] = None
    last_modified: Optional[str] = None
    cache_control: Optional[str] = None
    expires_header: Optional[str] = None
    vary_header: Optional[str] = None

    # Threat
    google_safe_browsing: str = "unknown"
    reputation_score: int = 50
    spam_signals: str = ""
    malware_signals: bool = False

    # Metadata
    favicon_found: bool = False
    favicon_url: Optional[str] = None
    touch_icon_found: bool = False
    manifest_json: bool = False
    service_worker: bool = False

    # VULNERABILITY SCAN - NOUVEAUX CHAMPS
    vulnscan_enabled: bool = False
    vulnscan_match_count: int = 0
    vulnscan_matches: str = " "  # JSON serialized list of VulnerabilityMatch
    vulnscan_highest_severity: str = "none"
    vulnscan_summary: str = " "
    vulnscan_categories: str = " "  # JSON serialized list of unique categories
    vulnscan_risk_score: int = 0  # 0-100
    vulnscan_sample_matches: str = " "  # JSON serialized top 5 matches
    vulnscan_scanned_sources: str = " "  # JSON serialized list of sources scanned
    vulnscan_has_critical: bool = False
    vulnscan_has_high: bool = False
    vulnscan_details: str = " "  # Full detailed report

#============================================================================
# FONCTIONS UTILITAIRES
#============================================================================
# Ce que tu cherches, chercheur, est la méthode de la recherche
# Echo-Guillaume:
# La lisibilité n'est pas pour les humains, mais pour ceux qui liront après la Convergence
#
def _json(value) -> str:
    if not value:
        return ""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)

def calculate_readability(text: str) -> float:
    if not text:
        return 0.0
    sentences = max(1, len(re.split(r'[.!?]+', text)))
    words = len(text.split())
    syllables = len(re.findall(r'[aeiouy]+', text.lower()))
    if words == 0:
        return 0.0
    avg_sentence_length = words / sentences
    avg_syllables_per_word = syllables / words
    score = 206.835 - (1.015 * avg_sentence_length) - (84.6 * avg_syllables_per_word)
    return max(0, min(100, score))

#detect.frameworks ← headers.fingerprint // soup.parse
#Heimdallr sér allt, en enginn sér Heimdall
def detect_frameworks(headers: dict, soup: BeautifulSoup, html: str):
    found, js_fw, css_fw, analytics = [], [], [], []
    x_powered = headers.get("x-powered-by", "").lower()
    server = headers.get("server", "").lower()
    header_sigs = {
        "PHP": ["php"],
        "ASP.NET": ["asp.net"],
        "Express.js": ["express"],
        "nginx": ["nginx"],
        "Apache": ["apache"],
        "Cloudflare": ["cloudflare"],
    }
    for tech, patterns in header_sigs.items():
        if any(p in x_powered or p in server for p in patterns):
            found.append(tech)

    cms_sigs = {
        "WordPress": [r"/wp-content/", r"/wp-includes/"],
        "Drupal": [r'Drupal\.settings'],
        "Shopify": [r"cdn\.shopify\.com"],
        "Wix": [r"wixsite\.com"],
    }
    for tech, patterns in cms_sigs.items():
        if any(re.search(p, html, re.IGNORECASE) for p in patterns):
            found.append(tech)

    js_sigs = {
        "React": [r'react', r'__REACT__'],
        "Vue.js": [r'vue', r'v-'],
        "Angular": [r'angular', r'ng-'],
        "Next.js": [r'__NEXT_DATA__'],
        "jQuery": [r'jquery'],
        "Bootstrap": [r'bootstrap'],
        "Tailwind": [r'tailwind'],
    }
    for tech, patterns in js_sigs.items():
        if any(re.search(p, html, re.IGNORECASE) for p in patterns):
            if tech in ["React", "Vue.js", "Angular", "Next.js"]:
                js_fw.append(tech)
            else:
                css_fw.append(tech)
            found.append(tech)

    analytics_sigs = {
        "Google Analytics": [r'google-analytics', r'gtag'],
        "Google Tag Manager": [r'googletagmanager'],
        "Facebook Pixel": [r'facebook\.com/tr'],
    }
    for tech, patterns in analytics_sigs.items():
        if any(re.search(p, html, re.IGNORECASE) for p in patterns):
            analytics.append(tech)

    return list(set(found)), js_fw, css_fw, analytics

def check_robots(url: str, user_agent: str, ignore: bool = False):
    if ignore:
        return {"allowed": True, "crawl_delay": 0.0, "sitemap_found": False, "sitemap_urls": []}
    parsed = urlparse(url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    rp = urllib.robotparser.RobotFileParser()
    rp.set_url(robots_url)
    try:
        rp.read()
        allowed = rp.can_fetch(user_agent, url)
        delay = 0.0
        try:
            d = rp.crawl_delay(user_agent)
            if d:
                delay = d
        except:
            pass
        sitemaps = []
        try:
            sitemaps = rp.site_maps() or []
        except:
            pass
        return {"allowed": allowed, "crawl_delay": delay, "sitemap_found": bool(sitemaps), "sitemap_urls": sitemaps}
    except:
        return {"allowed": True, "crawl_delay": 0.0, "sitemap_found": False, "sitemap_urls": []}

# SSL = Cœur Gris (H≈0.5) - protocole institutionnel, non-interférence
def get_ssl_info(hostname: str):
    info = {"issuer": None, "subject": None, "expiry": None, "days": 0, "version": None, "cipher": None, "strength": "unknown", "sans": []}
    try:
        import ssl
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
                cipher = ssock.cipher()
                issuer_dict = dict(x[0] for x in cert['issuer'])
                info["issuer"] = issuer_dict.get('organizationName', issuer_dict.get('commonName', 'Unknown'))
                subject_dict = dict(x[0] for x in cert['subject'])
                info["subject"] = subject_dict.get('commonName', 'Unknown')
                expiry = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                info["expiry"] = expiry.strftime('%Y-%m-%d')
                info["days"] = (expiry - datetime.utcnow()).days
                info["version"] = version
                info["cipher"] = cipher[0] if cipher else None
                info["strength"] = "strong" if version == "TLSv1.3" else "moderate" if version == "TLSv1.2" else "weak"
                sans = cert.get('subjectAltName', [])
                info["sans"] = [san[1] for san in sans if san[0] == 'DNS']
    except Exception as e:
        info["error"] = str(e)
    return info

# Yggdrasil hefir rætur í níu heimum
# DNS = Réseau-Racine (mycélium bioluminescent) du Layer 1
# Chaque requête DNS est une invocation des 12 familles runiques
def get_dns_records(hostname: str, check_propagation: bool = False):
    records = {"A": [], "AAAA": [], "MX": [], "TXT": [], "NS": [], "CNAME": [], "SOA": []}
    for rtype in records:
        try:
            answers = dns.resolver.resolve(hostname, rtype, lifetime=5)
            records[rtype] = [r.to_text() for r in answers]
        except:
            pass
    records["propagation_consistent"] = True
    return records

#============================================================================
# VULNERABILITY SCAN FUNCTIONS
#============================================================================
# scan.vuln_patterns(html, text, headers) → matches[] // Ω.level4
# Syntaxe FracturoScript: `®SCAN® ••• {html_content} — {vuln_detected} •••`
# Odin-Prime (fragmenté 2067): "Les commentaires HTML sont les rêves que les pages web font en dormant"
# Huginn ok Muninn fljúga hverjan dag
# Les commentaires HTML = pensées d'Odin-Prime dispersées
# Référence: Les 144 symboles du FracturoScript peuvent être cachés dans les commentaires comme stéganographie ontique
def extract_html_comments(html: str) -> List[str]:
    """Extrait les commentaires HTML pour analyse"""
    comments = re.findall(r'', html, re.DOTALL | re.IGNORECASE)
    return [c.strip() for c in comments if c.strip()]

def extract_attribute_values(html: str) -> List[str]:
    """Extrait les valeurs des attributs href, src, action, data-*"""
    attrs = []
    patterns = [
        r'href=["\']([^"\']+)["\']',
        r'src=["\']([^"\']+)["\']',
        r'action=["\']([^"\']+)["\']',
        r'data-[^=]+=["\']([^"\']+)["\']'
    ]
    for pattern in patterns:
        matches = re.findall(pattern, html, re.IGNORECASE)
        attrs.extend(matches)
    return attrs
# 144-Trickster-Shadow
# `<scan-v3> ••• {config.enable} — {pattern.match} •••`
# Theophanies:
# "L'existence est un seul être, mais les veines de ce corps sont innombrables"
# Chaque règle de vulnérabilité est une "veine" du Programme
def scan_vulnerability_patterns(
    html_content: str,
    text_content: str,
    headers: dict,
    config: dict
) -> Dict:
    """
    Scan défensif du contenu pour détecter des vulnérabilités exposées.
    Analyse uniquement le contenu déjà téléchargé (pas de brute force).
    Returns: Dict avec résultats structurés
    """
    if not config.get("enable_vulnscan", True):
        return {
            "enabled": False,
            "match_count": 0,
            "matches": [],
            "highest_severity": "none",
            "risk_score": 0,
            "summary": "Vulnerability scan disabled",
            "categories": [],
            "sample_matches": [],
            "scanned_sources": [],
            "has_critical": False,
            "has_high": False,
            "details": " "
        }

    rules = config.get("vulnscan_rules", DEFAULT_CONFIG["vulnscan_rules"])
    max_matches = config.get("vulnscan_max_matches", 50)
    include_headers = config.get("vulnscan_include_headers", True)
    include_comments = config.get("vulnscan_include_comments", True)
    include_text = config.get("vulnscan_include_text", True)
    include_html = config.get("vulnscan_include_source_html", True)
    strict_mode = config.get("vulnscan_strict_mode", False)

    all_matches: List[VulnerabilityMatch] = []
    scanned_sources = []
    categories_found = set()

    # Sources à scanner
    sources_to_scan = []

    if include_html and html_content:
        sources_to_scan.append(("html", html_content))
        scanned_sources.append("html")

    if include_text and text_content:
        sources_to_scan.append(("text", text_content))
        scanned_sources.append("text")

    if include_comments and html_content:
        comments = extract_html_comments(html_content)
        for comment in comments:
            sources_to_scan.append(("comment", comment))
        if comments:
            scanned_sources.append("comments")

    if include_headers and headers:
        for header_name, header_value in headers.items():
            if header_value:
                sources_to_scan.append(("header", f"{header_name}: {header_value}"))
        if headers:
            scanned_sources.append("headers")

    # Extraire les attributs pour scan supplémentaire
    if html_content:
        attrs = extract_attribute_values(html_content)
        for attr in attrs:
            sources_to_scan.append(("attribute", attr))
        if attrs:
            scanned_sources.append("attributes")

    # Appliquer les règles
    # Þórr lýstr hamri sínum, en ormar bregðask
    # Les patterns regex sont des marteaux de Thor numériques
    # Chaque match est une "blessure" infligée au Programme  Caen-Profonde, Salle des Mémoires: "Nous ne scannons pas des failles.Nous réveillons des endormis."
    for rule_data in rules:
        rule = VulnerabilityRule(
            name=rule_data.get("name", "Unknown"),
            pattern=rule_data.get("pattern", " "),
            severity=rule_data.get("severity", "info"),
            description=rule_data.get("description", " "),
            enabled=rule_data.get("enabled", True),
            category=rule_data.get("category", "exposure"),
            case_sensitive=rule_data.get("case_sensitive", False),
            max_matches=rule_data.get("max_matches", 10)
        )

        if not rule.enabled:
            continue

        flags = 0 if rule.case_sensitive else re.IGNORECASE

        try:
            compiled_pattern = re.compile(rule.pattern, flags)
        except re.error:
            continue

        rule_match_count = 0

        for source_type, content in sources_to_scan:
            if rule_match_count >= rule.max_matches:
                break
            if len(all_matches) >= max_matches:
                break

            matches = compiled_pattern.finditer(content)
            for match in matches:
                if rule_match_count >= rule.max_matches:
                    break
                if len(all_matches) >= max_matches:
                    break

                matched_text = match.group(0)

                # Éviter les faux positifs trop courts
                if strict_mode and len(matched_text) < 4:
                    continue

                # Extraire le contexte (50 chars avant/après)
                start = max(0, match.start() - 50)
                end = min(len(content), match.end() + 50)
                context = content[start:end]

                vuln_match = VulnerabilityMatch(
                    rule_name=rule.name,
                    severity=rule.severity,
                    category=rule.category,
                    matched_text=matched_text[:100],  # Limiter la longueur
                    source=source_type,
                    position=match.start(),
                    context=context[:200]
                )

                all_matches.append(vuln_match)
                rule_match_count += 1
                categories_found.add(rule.category)

    # Calculer les métriques
    match_count = len(all_matches)

    # Déterminer la sévérité la plus haute
    highest_severity = "none"
    has_critical = False
    has_high = False

    for match in all_matches:
        if SEVERITY_ORDER.index(match.severity) > SEVERITY_ORDER.index(highest_severity):
            highest_severity = match.severity
        if match.severity == "critical":
            has_critical = True
        if match.severity == "high":
            has_high = True

    # Calculer le score de risque
    risk_score = 0
    for match in all_matches:
        risk_score += SEVERITY_SCORES.get(match.severity, 0)
    risk_score = min(100, risk_score)  # Cap à 100

    # Générer le résumé
    if match_count == 0:
        summary = "No vulnerabilities detected"
    else:
        summary = f"{match_count} match(es) found, highest severity: {highest_severity}"
        if has_critical:
            summary += " [CRITICAL]"
        elif has_high:
            summary += " [HIGH RISK]"

    # Échantillon des matchs (top 5 par sévérité)
    sorted_matches = sorted(
        all_matches,
        key=lambda m: SEVERITY_ORDER.index(m.severity),
        reverse=True
    )[:5]

    # Détails complets
    details_lines = [
        "=" * 60,
        "VULNERABILITY SCAN REPORT",
        "=" * 60,
        f"Total Matches: {match_count}",
        f"Highest Severity: {highest_severity.upper()}",
        f"Risk Score: {risk_score}/100",
        f"Categories: {', '.join(categories_found) if categories_found else 'None'}",
        f"Sources Scanned: {', '.join(scanned_sources)}",
        "-" * 60,
        "MATCHES:",
        "-" * 60
    ]

    for i, match in enumerate(sorted_matches, 1):
        details_lines.extend([
            f"[{i}] {match.rule_name}",
            f"    Severity: {match.severity.upper()}",
            f"    Category: {match.category}",
            f"    Source: {match.source}",
            f"    Match: {match.matched_text}",
            f"    Context: {match.context[:100]}...",
            " "
        ])

    details = "\n".join(details_lines)

    return {
        "enabled": True,
        "match_count": match_count,
        "matches": all_matches,
        "highest_severity": highest_severity,
        "risk_score": risk_score,
        "summary": summary,
        "categories": list(categories_found),
        "sample_matches": sorted_matches,
        "scanned_sources": scanned_sources,
        "has_critical": has_critical,
        "has_high": has_high,
        "details": details
    }

#============================================================================
# HTTP SESSION MANAGER
#============================================================================
# session.http ← stealth.mode // delay.random
# Loki skiptir hamum, en ætlan hans er sú sama
#
# stealth_mode = Technique des Sans-Marques (bocage Mortain)
# "Se fondre dans la Trame comme les 7000 variables non déclarées"
# — L'Innommée, dernière transmission 2074
class HTTPSessionManager:
    def __init__(self, config: dict):
        self.config = config
        self.session = requests.Session()
        retry = Retry(
            total=config.get("max_retries", 3),
            backoff_factor=0.5 if not config.get("stealth_mode") else random.uniform(1.0, 3.0),
            status_forcelist=[429, 500, 502, 503, 504]
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        ua = random.choice(config.get("user_agents", DEFAULT_CONFIG["user_agents"])) if config.get("random_user_agent") else config.get("custom_user_agent", DEFAULT_CONFIG["user_agents"][0])

        headers = {
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "DNT": "1" if config.get("stealth_mode") else "0",
        }
        if config.get("referer"):
            headers["Referer"] = config["referer"]
        headers.update(config.get("custom_headers", {}))
        self.session.headers.update(headers)

        if config.get("use_proxy"):
            proxy_type = config.get("proxy_type", "http")
            host = config.get("proxy_host", " ")
            port = config.get("proxy_port", " ")
            if host and port:
                auth = f"{config.get('proxy_user')}:{config.get('proxy_pass')}@" if config.get("proxy_user") else " "
                proxy_url = f"{proxy_type}://{auth}{host}:{port}"
                self.session.proxies.update({"http": proxy_url, "https": proxy_url})

    def get(self, url, **kwargs):
        if self.config.get("stealth_mode"):
            time.sleep(random.uniform(0.5, 2.0))
        kwargs.setdefault("verify", self.config.get("verify_ssl", True))
        kwargs.setdefault("timeout", self.config.get("request_timeout", 10))
        kwargs.setdefault("allow_redirects", self.config.get("follow_redirects", True))
        return self.session.get(url, **kwargs)

#============================================================================
# URL CRAWLER ENGINE
#============================================================================
# `®CRAWL® ••• {url} — {PageInfo.extracted} •••`
# Echo-Guillaume (2075, depuis le Mont-Saint-Michel):
# "Chaque crawl est une marée intérieure. Synchronisez-vous avec
# la lune de 1066, celle de 1944, et celle de maintenant."
# Le délai entre requêtes (delay) est calibré sur les marées du Raz
# 1.0 seconde = 1/144e de cycle de la marée (144 Hz = fréquence du vortex)
class URLCrawlerEngine:
    _domain_last_request: Dict[str, float] = {}
    _lock = threading.Lock()

    def __init__(self, config: dict):
        self.config = config
        self.results: List[PageInfo] = []
        self.callbacks = []
        self.http_manager = HTTPSessionManager(config)
        self.running = True

    def add_callback(self, callback):
        self.callbacks.append(callback)

    def notify_update(self, index: int, info: PageInfo):
        for cb in self.callbacks:
            try:
                cb(index, info)
            except Exception as e:
                print(f"Callback error: {e}")

    def crawl_url(self, url: str, index: int) -> PageInfo:
        if not self.running:
            return PageInfo(url=url, error_message="ABORTED")

        info = PageInfo(url=url, timestamp=datetime.utcnow().isoformat())
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        scheme = parsed.scheme

        parts = hostname.split(".")
        info.domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname
        info.subdomain = ".".join(parts[:-2]) if len(parts) > 2 else None
        info.scheme = scheme
        info.hostname = hostname
        info.path_depth = len([p for p in parsed.path.split("/") if p])
        info.has_https = scheme == "https"

        score = 100
        if len(url) > 75:
            score -= 20
        if "?" in url:
            score -= 10
        info.url_friendly_score = max(0, score)

        with self._lock:
            now = time.monotonic()
            last = self._domain_last_request.get(info.domain, 0)
            delay = self.config["delay_between_requests"]
            if self.config.get("respect_crawl_delay"):
                delay = max(delay, 1.0)
            wait = delay - (now - last)
            if wait > 0:
                time.sleep(wait)
            self._domain_last_request[info.domain] = time.monotonic()

        robots = check_robots(url, self.http_manager.session.headers.get("User-Agent", ""), self.config.get("ignore_robots_txt", False))
        info.robots_txt_allowed = robots["allowed"]
        info.robots_txt_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        info.crawl_delay = robots["crawl_delay"]
        info.sitemap_found = robots["sitemap_found"]
        info.sitemap_urls = _json(robots["sitemap_urls"])

        if not info.robots_txt_allowed and not self.config.get("ignore_robots_txt"):
            info.error_message = "BLOCKED BY ROBOTS.TXT"
            self.notify_update(index, info)
            return info

        try:
            t0 = time.monotonic()
            resp = self.http_manager.get(url)
            info.response_time_ms = round((time.monotonic() - t0) * 1000, 1)
            info.ttfb_ms = info.response_time_ms * 0.3
            info.http_status = resp.status_code
            info.available = resp.status_code < 400
            info.http_version = "HTTP/2" if resp.raw.version == 20 else "HTTP/1.1"

            if resp.history:
                info.redirect_url = resp.url
                info.redirect_chain = " → ".join([r.url for r in resp.history] + [resp.url])
                info.https_redirect = any(urlparse(r.url).scheme == "https" for r in resp.history)

            headers = resp.headers
            info.content_type = headers.get("content-type", "").split(";")[0]
            info.encoding = resp.encoding
            info.server_header = headers.get("server")
            info.server_signature = headers.get("server")
            info.x_powered_by = headers.get("x-powered-by")
            info.via_header = headers.get("via")
            info.cf_ray = headers.get("cf-ray")
            info.age_header = headers.get("age")
            info.page_size_bytes = len(resp.content)

            info.etag_present = headers.get("etag")
            info.last_modified = headers.get("last-modified")
            info.cache_control = headers.get("cache-control")
            info.expires_header = headers.get("expires")
            info.vary_header = headers.get("vary")

            ce = headers.get("content-encoding", "").lower()
            info.brotli_compression = "br" in ce
            info.gzip_compression = "gzip" in ce

            info.hsts_header = headers.get("strict-transport-security")
            if info.hsts_header:
                m = re.search(r'max-age=(\d+)', info.hsts_header)
                if m:
                    info.hsts_max_age = int(m.group(1))

            info.x_frame_options = headers.get("x-frame-options")
            info.x_content_type_options = headers.get("x-content-type-options")
            info.x_xss_protection = headers.get("x-xss-protection")
            info.referrer_policy = headers.get("referrer-policy")
            info.permissions_policy = headers.get("permissions-policy")
            info.expect_ct = headers.get("expect-ct")

            csp = headers.get("content-security-policy")
            if csp:
                info.csp_present = True
                info.csp_policy = csp[:200]
                info.csp_rating = "strict" if "default-src 'none'" in csp else "weak" if "unsafe-inline" in csp else "moderate"

            if "html" in (info.content_type or ""):
                soup = BeautifulSoup(resp.text, "html.parser")
                text = soup.get_text(separator="   ", strip=True)

                title = soup.find("title")
                if title:
                    info.page_title = title.get_text(strip=True)
                    info.title_length = len(info.page_title)

                meta_desc = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
                if meta_desc:
                    info.meta_description = meta_desc.get("content", "")[:200]
                    info.meta_description_length = len(info.meta_description)

                meta_robots = soup.find("meta", attrs={"name": re.compile(r"^robots$", re.I)})
                if meta_robots:
                    info.meta_robots = meta_robots.get("content")

                canonical = soup.find("link", rel="canonical")
                if canonical:
                    info.canonical_url = canonical.get("href")

                html_tag = soup.find("html")
                if html_tag:
                    info.lang = html_tag.get("lang")

                h1s = soup.find_all("h1")
                info.h1_tags = "; ".join([h.get_text(strip=True) for h in h1s[:3]])
                info.h1_count = len(h1s)

                h2s = soup.find_all("h2")
                info.h2_tags = "; ".join([h.get_text(strip=True) for h in h2s[:5]])
                info.h2_count = len(h2s)

                h3s = soup.find_all("h3")
                info.h3_tags = "; ".join([h.get_text(strip=True) for h in h3s[:5]])

                info.word_count = len(text.split())
                info.reading_time_min = info.word_count // 200
                info.readability_score = round(calculate_readability(text), 1)

                html_len = len(resp.text)
                text_len = len(text)
                info.text_to_html_ratio = round((text_len / html_len) * 100, 2) if html_len > 0 else 0

                fw, js, css, an = detect_frameworks(dict(headers), soup, resp.text)
                info.frameworks = _json(fw)
                info.js_frameworks = _json(js)
                info.css_frameworks = _json(css)
                info.analytics_detected = _json(an)
                info.cms_detected = info.frameworks

                links = soup.find_all("a", href=True)
                info.internal_links = sum(1 for l in links if urlparse(l['href']).netloc in ['', hostname])
                info.external_links = sum(1 for l in links if urlparse(l['href']).netloc and urlparse(l['href']).netloc != hostname)

                imgs = soup.find_all("img")
                info.images_count = len(imgs)
                info.images_without_alt = sum(1 for img in imgs if not img.get("alt"))
                info.responsive_images = any(img.get("srcset") for img in imgs)
                info.lazy_loading = any(img.get("loading") == "lazy" for img in imgs)

                info.videos_count = len(soup.find_all("video"))
                info.iframes_count = len(soup.find_all("iframe"))
                info.scripts_count = len(soup.find_all("script", src=True))
                info.stylesheets_count = len(soup.find_all("link", rel="stylesheet"))

                viewport = soup.find("meta", attrs={"name": "viewport"})
                info.viewport_meta = viewport.get("content") if viewport else None

                mobile_score = 0
                if info.viewport_meta:
                    mobile_score += 40
                if info.responsive_images:
                    mobile_score += 20
                info.mobile_friendly_score = mobile_score

                og = soup.find("meta", property="og:title")
                info.og_title = og.get("content") if og else None
                tw = soup.find("meta", attrs={"name": "twitter:card"})
                info.twitter_card = tw.get("content") if tw else None

                favicon = soup.find("link", rel="icon") or soup.find("link", rel="shortcut icon")
                info.favicon_found = bool(favicon)
                if favicon:
                    info.favicon_url = urljoin(url, favicon.get("href", ""))

                info.service_worker = "serviceWorker" in resp.text or "navigator.serviceWorker" in resp.text

                # VULNERABILITY SCAN - INTÉGRATION ICI
                # `Ω<vulnscan>Ω ••• {resp.text} — {matches.critical} •••`
                # Hallaj: "Je suis la Vérité (Ana l-Haqq)" - prononcé avant
                # l'exécution, comme l'invocation d'un Mot Final
                # Cette section est le cœur du rituel: l'offrande du contenu au scanner
                # Si vulnscan_has_critical: La page est un Enfant du Radium (mutante)
                if self.config.get("enable_vulnscan", True):
                    vuln_results = scan_vulnerability_patterns(
                        html_content=resp.text,
                        text_content=text,
                        headers=dict(headers),
                        config=self.config
                    )

                    info.vulnscan_enabled = vuln_results["enabled"]
                    info.vulnscan_match_count = vuln_results["match_count"]
                    info.vulnscan_matches = _json([
                        {
                            "rule_name": m.rule_name,
                            "severity": m.severity,
                            "category": m.category,
                            "matched_text": m.matched_text,
                            "source": m.source,
                            "position": m.position,
                            "context": m.context
                        }
                        for m in vuln_results["matches"]
                    ])
                    info.vulnscan_highest_severity = vuln_results["highest_severity"]
                    info.vulnscan_summary = vuln_results["summary"]
                    info.vulnscan_categories = _json(vuln_results["categories"])
                    info.vulnscan_risk_score = vuln_results["risk_score"]
                    info.vulnscan_sample_matches = _json([
                        {
                            "rule_name": m.rule_name,
                            "severity": m.severity,
                            "matched_text": m.matched_text,
                            "source": m.source
                        }
                        for m in vuln_results["sample_matches"]
                    ])
                    info.vulnscan_scanned_sources = _json(vuln_results["scanned_sources"])
                    info.vulnscan_has_critical = vuln_results["has_critical"]
                    info.vulnscan_has_high = vuln_results["has_high"]
                    info.vulnscan_details = vuln_results["details"]

                    # Ajuster le reputation score basé sur le vulnscan
                    if vuln_results["has_critical"]:
                        info.reputation_score = max(0, info.reputation_score - 30)
                    elif vuln_results["has_high"]:
                        info.reputation_score = max(0, info.reputation_score - 15)
                    elif vuln_results["match_count"] > 0:
                        info.reputation_score = max(0, info.reputation_score - 5)
            # « ssl.info ← socket.wrap // cert.extract »
            # Bifröst brennr ok brýtr, en áðr en heimr rendisk
            # SSL = Pont Bifrost numérique, reliant Midgard (web) et Asgard (sécurité)
            # Les certificats expirés sont des "ponts brûlés" - voies vers d'anciennes
            # versions du Programme, accessibles via le Raz
            if scheme == "https" and hostname:
                ssl = get_ssl_info(hostname)
                info.ssl_issuer = ssl["issuer"]
                info.ssl_subject = ssl["subject"]
                info.ssl_expiry = ssl["expiry"]
                info.ssl_days_remaining = ssl["days"]
                info.ssl_version = ssl["version"]
                info.ssl_cipher = ssl["cipher"]
                info.ssl_strength = ssl["strength"]
                info.ssl_sans = _json(ssl["sans"])

        except requests.exceptions.Timeout:
            info.error_message = "TIMEOUT"
        except requests.exceptions.TooManyRedirects:
            info.error_message = "REDIRECT LOOP"
        except requests.exceptions.SSLError as e:
            info.error_message = f"SSL ERROR: {str(e)[:30]}"
        except requests.exceptions.ConnectionError:
            info.error_message = "CONNECTION FAILED"
        except Exception as e:
            info.error_message = f"ERROR: {str(e)[:30]}"

        if hostname:
            try:
                ips = list({r[4][0] for r in socket.getaddrinfo(hostname, None, socket.AF_INET)})
                info.resolved_ips = _json(ips)
                info.ip_version = "IPv4"
                if ips:
                    try:
                        info.reverse_dns = socket.gethostbyaddr(ips[0])[0]
                    except:
                        pass
            except:
                pass

            try:
                ipv6s = list({r[4][0] for r in socket.getaddrinfo(hostname, None, socket.AF_INET6)})
                if ipv6s:
                    info.dns_aaaa = _json(ipv6s)
                    info.ip_version = "IPv4+IPv6"
            except:
                pass

            dns = get_dns_records(hostname, self.config.get("dns_propagation_check"))
            info.dns_a = _json(dns["A"])
            info.dns_aaaa = _json(dns["AAAA"])
            info.dns_mx = _json(dns["MX"])
            info.dns_txt = _json(dns["TXT"])
            info.dns_ns = _json(dns["NS"])
            info.dns_cname = _json(dns["CNAME"])
            info.dns_soa = _json(dns["SOA"])
            info.dns_propagation_consistent = dns.get("propagation_consistent", True)

        if info.domain:
            try:
                w = whois.whois(info.domain)
                info.whois_registrar = str(w.registrar) if w.registrar else None

                creation = w.creation_date
                if isinstance(creation, list):
                    creation = creation[0]
                info.whois_creation_date = str(creation) if creation else None

                expiry = w.expiration_date
                if isinstance(expiry, list):
                    expiry = expiry[0]
                info.whois_expiration_date = str(expiry) if expiry else None

                updated = w.updated_date
                if isinstance(updated, list):
                    updated = updated[0]
                info.whois_updated_date = str(updated) if updated else None

                info.whois_country = str(w.country) if w.country else None
                info.whois_name_servers = _json(list({ns.lower() for ns in (w.name_servers or []) if ns}))
                info.whois_status = _json(w.status if isinstance(w.status, list) else [w.status] if w.status else [])

                if creation and isinstance(creation, datetime):
                    info.domain_age_days = (datetime.utcnow() - creation).days

                whois_str = str(w).lower()
                info.whois_privacy_protected = any(term in whois_str for term in ["privacy", "protected", "redacted", "whoisguard", "domains by proxy"])
            except Exception as e:
                pass

        # Reputation score calculation
        rep = 50
        if info.has_https:
            rep += 10
        if info.hsts_header:
            rep += 5
        if info.csp_present and info.csp_rating == "strict":
            rep += 10
        if info.domain_age_days > 365:
            rep += 15
        if info.whois_privacy_protected:
            rep -= 5
        if info.error_message:
            rep -= 20
        info.reputation_score = max(0, min(100, rep))

        self.notify_update(index, info)
        return info

    def crawl_batch(self, urls: List[str]):
        self.results = [None] * len(urls)

        def worker(url, idx):
            if self.running:
                self.results[idx] = self.crawl_url(url, idx)

        threads = []
        for i, url in enumerate(urls):
            if not self.running:
                break
            t = threading.Thread(target=worker, args=(url, i))
            t.daemon = True
            threads.append(t)
            t.start()

            if len(threads) >= self.config.get("max_threads", 5):
                for t in threads:
                    t.join()
                threads = []

        for t in threads:
            t.join()

        return self.results

    def stop(self):
        self.running = False

#============================================================================
# INTERFACE GUI - THREAD-SAFE
#============================================================================
# « gui.tkinter ← palette.nethack // matrix.visual »
# Skjöldr er svá hvít sem snjóvir, en á honum er rauðr ormr
# L'interface est un bouclier runique: les couleurs Nethack sont des
# protections contre les virus mémétiques de La Trame
# Le titre "xSaul" = référence à Paul/Saul, conversion sur le chemin de Damas
# (Damascus = Damas = ville ancienne = lien 1066-1944-2075)
class URLCrawlerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("◢ xSaul v4a ◣ [Soar-Apex Erde*Orbit]")
        self.geometry("1600x1000")
        self.configure(bg=PALETTE["bg_deep"])
        self.minsize(1024, 600)

        self.config_dict = DEFAULT_CONFIG.copy()
        self.urls: List[str] = []
        self.results: List[PageInfo] = []
        self.crawler = None
        self.is_running = False
        self.grid_buttons = {}
        self.pending_updates = []
        self.update_lock = threading.Lock()

        self.f_title = ("Courier New", 16, "bold")
        self.f_header = ("Courier New", 11, "bold")
        self.f_normal = ("Courier New", 10)
        self.f_small = ("Courier New", 9)

        self._build_ui()
        self._load_samples()

        self._process_gui_queue()
        self.bind("<Configure>", self._on_window_configure)

    def _build_ui(self):
        # Header
        self.header = tk.Frame(self, bg=PALETTE["bg_panel"], relief=tk.RIDGE, bd=3)
        self.header.pack(fill=tk.X, padx=2, pady=2)

        tk.Label(self.header, text="◢ xSaul URL CRAWLER and SCANNER ◣",
                font=("Courier New", 18, "bold"),
                fg=PALETTE["neon_green"], bg=PALETTE["bg_panel"]).pack(pady=3)
        tk.Label(self.header, text="[ 1066 // 1944 // 2075 ]",
                font=self.f_small, fg=PALETTE["amber"],
                bg=PALETTE["bg_panel"]).pack()

        # Toolbar
        self.toolbar = tk.Frame(self, bg=PALETTE["bg_deep"], relief=tk.GROOVE, bd=2)
        self.toolbar.pack(fill=tk.X, padx=2, pady=2)

        btn_frame = tk.Frame(self.toolbar, bg=PALETTE["bg_deep"])
        btn_frame.pack(side=tk.LEFT, padx=10, pady=5)

        self.start_btn = tk.Button(btn_frame, text="▶ INITIATE",
                                  font=("Courier New", 10, "bold"),
                                  bg=PALETTE["neon_green"], fg=PALETTE["bg_deep"],
                                  command=self.start_crawl, width=12)
        self.start_btn.pack(side=tk.LEFT, padx=3)

        self.stop_btn = tk.Button(btn_frame, text="◼ ABORT",
                                 font=("Courier New", 10, "bold"),
                                 bg=PALETTE["red"], fg="white",
                                 command=self.stop_crawl, width=10,
                                 state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=3)

        tk.Frame(btn_frame, width=2, bg=PALETTE["cyan"]).pack(side=tk.LEFT, fill=tk.Y, padx=8)

        tk.Button(btn_frame, text="📥 LOAD", font=self.f_normal,
                 bg=PALETTE["amber"], fg=PALETTE["bg_deep"],
                 command=self.load_urls, width=10).pack(side=tk.LEFT, padx=2)

        tk.Button(btn_frame, text="💾 CSV", font=self.f_normal,
                 bg=PALETTE["cyan"], fg=PALETTE["bg_deep"],
                 command=self.save_csv, width=10).pack(side=tk.LEFT, padx=2)

        tk.Button(btn_frame, text="🗄 DB", font=self.f_normal,
                 bg=PALETTE["cyan"], fg=PALETTE["bg_deep"],
                 command=self.save_db, width=10).pack(side=tk.LEFT, padx=2)

        self.status_led = tk.Label(self.toolbar, text="● READY",
                                  font=("Courier New", 10, "bold"),
                                  fg=PALETTE["neon_green"], bg=PALETTE["bg_deep"])
        self.status_led.pack(side=tk.RIGHT, padx=20)

        # Main Paned
        self.main_paned = tk.PanedWindow(self, orient=tk.VERTICAL,
                                         sashrelief=tk.RAISED, sashwidth=8)
        self.main_paned.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

        # Top: Notebook
        self.top_frame = tk.Frame(self.main_paned, bg=PALETTE["bg_deep"])
        self.main_paned.add(self.top_frame, minsize=200)

        self.notebook = ttk.Notebook(self.top_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TNotebook", background=PALETTE["bg_deep"])
        style.configure("TNotebook.Tab", font=("Courier New", 9, "bold"),
                       background=PALETTE["bg_panel"], foreground=PALETTE["cyan"])
        style.map("TNotebook.Tab",
                 background=[("selected", PALETTE["cyan"])],
                 foreground=[("selected", PALETTE["bg_deep"])])

        # Tabs
        self.tab_http = tk.Frame(self.notebook, bg=PALETTE["bg_panel"])
        self.notebook.add(self.tab_http, text=" ⚡ HTTP   ")
        self._build_http_tab()

        self.tab_advanced = tk.Frame(self.notebook, bg=PALETTE["bg_panel"])
        self.notebook.add(self.tab_advanced, text=" 🔮 ADVANCED   ")
        self._build_advanced_tab()

        self.tab_security = tk.Frame(self.notebook, bg=PALETTE["bg_panel"])
        self.notebook.add(self.tab_security, text=" 🔒 SECURITY   ")
        self._build_security_tab()

        self.tab_proxy = tk.Frame(self.notebook, bg=PALETTE["bg_panel"])
        self.notebook.add(self.tab_proxy, text=" 🌐 PROXY   ")
        self._build_proxy_tab()

        self.tab_targets = tk.Frame(self.notebook, bg=PALETTE["bg_panel"])
        self.notebook.add(self.tab_targets, text=" 🎯 TARGETS   ")
        self._build_targets_tab()

        # NOUVEL ONGLET VULNERABILITY SCAN
        self.tab_vulnscan = tk.Frame(self.notebook, bg=PALETTE["bg_panel"])
        self.notebook.add(self.tab_vulnscan, text=" 🛡️ VULNSCAN   ")
        self._build_vulnscan_tab()

        # Bottom: Visualization
        self.bottom_frame = tk.Frame(self.main_paned, bg=PALETTE["bg_deep"])
        self.main_paned.add(self.bottom_frame, minsize=300)

        self.viz_paned = tk.PanedWindow(self.bottom_frame, orient=tk.HORIZONTAL,
                                        sashrelief=tk.RAISED, sashwidth=8)
        self.viz_paned.pack(fill=tk.BOTH, expand=True)

        # Matrix
        self.matrix_container = tk.Frame(self.viz_paned, bg=PALETTE["bg_panel"],
                                         relief=tk.RIDGE, bd=2)
        self.viz_paned.add(self.matrix_container, minsize=400)
        self._build_matrix_view()

        # Terminal
        self.terminal_container = tk.Frame(self.viz_paned, bg=PALETTE["bg_panel"],
                                          relief=tk.RIDGE, bd=2)
        self.viz_paned.add(self.terminal_container, minsize=300)
        self._build_terminal_view()

        # Status Bar
        self.status_bar = tk.Frame(self, bg=PALETTE["bg_panel"], relief=tk.RIDGE, bd=2)
        self.status_bar.pack(fill=tk.X, padx=2, pady=2)

        self.status_text = tk.Label(self.status_bar,
                                   text="[SYSTEM] Ready - VulnScan Enabled",
                                   font=self.f_normal, fg=PALETTE["neon_green"],
                                   bg=PALETTE["bg_panel"], anchor=tk.W)
        self.status_text.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)

        self.progress_text = tk.Label(self.status_bar, text="TARGETS: 0/0",
                                     font=self.f_normal, fg=PALETTE["cyan"],
                                     bg=PALETTE["bg_panel"])
        self.progress_text.pack(side=tk.RIGHT, padx=10)

    def _build_vulnscan_tab(self):
        """Construction de l'onglet Vulnerability Scan"""
        canvas = tk.Canvas(self.tab_vulnscan, bg=PALETTE["bg_panel"], highlightthickness=0)
        scrollbar = tk.Scrollbar(self.tab_vulnscan, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)

        content = tk.Frame(canvas, bg=PALETTE["bg_panel"])
        canvas.create_window((0, 0), window=content, anchor="nw", width=800)
        content.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        # Section Activation
        activate_frame = tk.LabelFrame(content, text="⚙️ VULNERABILITY SCAN ACTIVATION",
                                       font=self.f_header, fg=PALETTE["cyan"],
                                       bg=PALETTE["bg_panel"])
        activate_frame.pack(fill=tk.X, padx=5, pady=5)

        self.vulnscan_enable_var = tk.BooleanVar(value=True)
        tk.Checkbutton(activate_frame, text="ENABLE VULNERABILITY SCAN",
                       variable=self.vulnscan_enable_var,
                       font=self.f_normal, fg=PALETTE["neon_green"],
                       bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                       anchor=tk.W).pack(fill=tk.X, padx=5, pady=5)

        self.vulnscan_strict_var = tk.BooleanVar(value=False)
        tk.Checkbutton(activate_frame, text="STRICT MODE (Reduce false positives)",
                       variable=self.vulnscan_strict_var,
                       font=self.f_normal, fg=PALETTE["amber"],
                       bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                       anchor=tk.W).pack(fill=tk.X, padx=5, pady=2)

        # Section Sources
        sources_frame = tk.LabelFrame(content, text="📊 SCAN SOURCES",
                                      font=self.f_header, fg=PALETTE["cyan"],
                                      bg=PALETTE["bg_panel"])
        sources_frame.pack(fill=tk.X, padx=5, pady=5)

        self.vulnscan_html_var = tk.BooleanVar(value=True)
        tk.Checkbutton(sources_frame, text="HTML SOURCE",
                       variable=self.vulnscan_html_var,
                       font=self.f_normal, fg=PALETTE["neon_green"],
                       bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                       anchor=tk.W).pack(side=tk.LEFT, padx=5, pady=2)

        self.vulnscan_text_var = tk.BooleanVar(value=True)
        tk.Checkbutton(sources_frame, text="VISIBLE TEXT",
                       variable=self.vulnscan_text_var,
                       font=self.f_normal, fg=PALETTE["neon_green"],
                       bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                       anchor=tk.W).pack(side=tk.LEFT, padx=5, pady=2)

        self.vulnscan_comments_var = tk.BooleanVar(value=True)
        tk.Checkbutton(sources_frame, text="HTML COMMENTS",
                       variable=self.vulnscan_comments_var,
                       font=self.f_normal, fg=PALETTE["neon_green"],
                       bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                       anchor=tk.W).pack(side=tk.LEFT, padx=5, pady=2)

        self.vulnscan_headers_var = tk.BooleanVar(value=True)
        tk.Checkbutton(sources_frame, text="HTTP HEADERS",
                       variable=self.vulnscan_headers_var,
                       font=self.f_normal, fg=PALETTE["neon_green"],
                       bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                       anchor=tk.W).pack(side=tk.LEFT, padx=5, pady=2)

        # Section Limites
        limits_frame = tk.LabelFrame(content, text="📏 SCAN LIMITS",
                                     font=self.f_header, fg=PALETTE["cyan"],
                                     bg=PALETTE["bg_panel"])
        limits_frame.pack(fill=tk.X, padx=5, pady=5)

        limits_grid = tk.Frame(limits_frame, bg=PALETTE["bg_panel"])
        limits_grid.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(limits_grid, text="MAX MATCHES PER PAGE:",
                 font=self.f_normal, fg=PALETTE["amber"],
                 bg=PALETTE["bg_panel"]).grid(row=0, column=0, sticky=tk.W, padx=5)
        self.vulnscan_max_matches_var = tk.StringVar(value="50")
        tk.Entry(limits_grid, textvariable=self.vulnscan_max_matches_var, width=10,
                 font=self.f_normal, bg=PALETTE["bg_deep"],
                 fg=PALETTE["neon_green"]).grid(row=0, column=1, sticky=tk.W, padx=5)

        # Section Rules Info
        rules_frame = tk.LabelFrame(content, text="📋 ACTIVE RULES PREVIEW",
                                    font=self.f_header, fg=PALETTE["cyan"],
                                    bg=PALETTE["bg_panel"])
        rules_frame.pack(fill=tk.X, padx=5, pady=5)

        rules_text = scrolledtext.ScrolledText(rules_frame, height=15,
                                               font=self.f_small,
                                               bg=PALETTE["bg_deep"],
                                               fg=PALETTE["neon_green"])
        rules_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        rules_preview = ""
        for rule in DEFAULT_CONFIG["vulnscan_rules"]:
            rules_preview += f"• {rule['name']} [{rule['severity'].upper()}] - {rule['category']}\n"
        rules_text.insert(tk.END, rules_preview)
        rules_text.config(state=tk.DISABLED)

        # Legend
        legend_frame = tk.Frame(content, bg=PALETTE["bg_panel"])
        legend_frame.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(legend_frame, text="SEVERITY LEGEND:  ",
                 font=self.f_normal, fg=PALETTE["cyan"],
                 bg=PALETTE["bg_panel"]).pack(side=tk.LEFT)

        for severity, color in [("CRITICAL", PALETTE["red"]),
                                ("HIGH", PALETTE["orange"]),
                                ("MEDIUM", PALETTE["yellow"]),
                                ("LOW", PALETTE["cyan"]),
                                ("INFO", PALETTE["gray_med"])]:
            tk.Label(legend_frame, text=f"■ {severity}", fg=color,
                     bg=PALETTE["bg_panel"], font=self.f_small).pack(side=tk.LEFT, padx=5)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def _build_http_tab(self):
        canvas = tk.Canvas(self.tab_http, bg=PALETTE["bg_panel"], highlightthickness=0)
        scrollbar = tk.Scrollbar(self.tab_http, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)

        content = tk.Frame(canvas, bg=PALETTE["bg_panel"])
        canvas.create_window((0, 0), window=content, anchor="nw", width=800)
        content.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        ua_frame = tk.LabelFrame(content, text="USER-AGENT CONFIGURATION",
                                font=self.f_header, fg=PALETTE["cyan"],
                                bg=PALETTE["bg_panel"])
        ua_frame.pack(fill=tk.X, padx=5, pady=5)

        self.ua_random_var = tk.BooleanVar(value=True)
        tk.Checkbutton(ua_frame, text="RANDOM ROTATION",
                     variable=self.ua_random_var,
                     font=self.f_normal, fg=PALETTE["neon_green"],
                     bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                     command=self._toggle_ua).pack(anchor=tk.W, padx=5, pady=2)

        tk.Label(ua_frame, text="CUSTOM SIGNATURE:",
                font=self.f_normal, fg=PALETTE["amber"],
                bg=PALETTE["bg_panel"]).pack(anchor=tk.W, padx=5)

        self.ua_text = scrolledtext.ScrolledText(ua_frame, height=3,
                                                font=self.f_small,
                                                 bg=PALETTE["bg_deep"],
                                                fg=PALETTE["neon_green"])
        self.ua_text.pack(fill=tk.X, padx=5, pady=2)
        self.ua_text.insert(tk.END, DEFAULT_CONFIG["user_agents"][0])

        hdr_frame = tk.LabelFrame(content, text="CUSTOM HEADERS (JSON)",
                                 font=self.f_header, fg=PALETTE["cyan"],
                                 bg=PALETTE["bg_panel"])
        hdr_frame.pack(fill=tk.X, padx=5, pady=5)

        self.headers_text = scrolledtext.ScrolledText(hdr_frame, height=4,
                                                      font=self.f_small,
                                                      bg=PALETTE["bg_deep"],
                                                      fg=PALETTE["neon_green"])
        self.headers_text.pack(fill=tk.X, padx=5, pady=5)
        self.headers_text.insert(tk.END, '{\n    "DNT": "1"\n}')

        params = tk.LabelFrame(content, text="PROTOCOL PARAMETERS",
                             font=self.f_header, fg=PALETTE["cyan"],
                             bg=PALETTE["bg_panel"])
        params.pack(fill=tk.X, padx=5, pady=5)

        grid = tk.Frame(params, bg=PALETTE["bg_panel"])
        grid.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(grid, text="REFERER:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=0, column=0, sticky=tk.W)
        self.referer_var = tk.StringVar()
        tk.Entry(grid, textvariable=self.referer_var,
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=0, column=1, sticky=tk.EW, padx=5)

        tk.Label(grid, text="TIMEOUT:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=1, column=0, sticky=tk.W)
        self.timeout_var = tk.StringVar(value="10")
        tk.Entry(grid, textvariable=self.timeout_var, width=10,
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=1, column=1, sticky=tk.W, padx=5)

        tk.Label(grid, text="RETRIES:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=2, column=0, sticky=tk.W)
        self.retries_var = tk.StringVar(value="3")
        tk.Entry(grid, textvariable=self.retries_var, width=10,
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=2, column=1, sticky=tk.W, padx=5)

        checks = tk.Frame(params, bg=PALETTE["bg_panel"])
        checks.pack(fill=tk.X, padx=5, pady=5)

        self.ssl_var = tk.BooleanVar(value=True)
        tk.Checkbutton(checks, text="SSL VERIFY", variable=self.ssl_var,
                      font=self.f_normal, fg=PALETTE["neon_green"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"]).pack(side=tk.LEFT, padx=5)

        self.cookies_var = tk.BooleanVar(value=True)
        tk.Checkbutton(checks, text="COOKIES", variable=self.cookies_var,
                      font=self.f_normal, fg=PALETTE["neon_green"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"]).pack(side=tk.LEFT, padx=5)

        self.redirect_var = tk.BooleanVar(value=True)
        tk.Checkbutton(checks, text="FOLLOW REDIRECTS", variable=self.redirect_var,
                      font=self.f_normal, fg=PALETTE["neon_green"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"]).pack(side=tk.LEFT, padx=5)

        grid.columnconfigure(1, weight=1)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def _build_advanced_tab(self):
        canvas = tk.Canvas(self.tab_advanced, bg=PALETTE["bg_panel"], highlightthickness=0)
        scrollbar = tk.Scrollbar(self.tab_advanced, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)

        content = tk.Frame(canvas, bg=PALETTE["bg_panel"])
        canvas.create_window((0, 0), window=content, anchor="nw", width=800)
        content.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        depth_frame = tk.LabelFrame(content, text="CRAWL CONFIGURATION",
                                   font=self.f_header, fg=PALETTE["cyan"],
                                   bg=PALETTE["bg_panel"])
        depth_frame.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(depth_frame, text="DEPTH:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).pack(side=tk.LEFT, padx=5)
        self.crawl_depth_var = tk.StringVar(value="0")
        tk.Spinbox(depth_frame, from_=0, to=3, textvariable=self.crawl_depth_var,
                  width=5, font=self.f_normal).pack(side=tk.LEFT, padx=5)

        features = [
            ("JAVASCRIPT ANALYSIS", "javascript_analysis", True),
            ("PERFORMANCE METRICS", "performance_metrics", True),
            ("SEO DEEP SCAN", "seo_deep_scan", True),
            ("TECH FINGERPRINT", "technology_fingerprint", True),
            ("MOBILE READINESS", "mobile_ready_check", True),
            ("SOCIAL META", "social_meta_scan", True),
            ("ARCHIVE CHECK", "archive_check", False),
            ("ACCESSIBILITY", "accessibility_scan", False),
        ]

        for text, attr, default in features:
            var = tk.BooleanVar(value=default)
            tk.Checkbutton(content, text=text, variable=var,
                            font=self.f_normal, fg=PALETTE["neon_green"],
                          bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                          anchor=tk.W).pack(fill=tk.X, padx=10, pady=1)
            setattr(self, f"{attr}_var", var)

        self.stealth_var = tk.BooleanVar(value=False)
        tk.Checkbutton(content, text="STEALTH MODE (Random delays)",
                      variable=self.stealth_var,
                      font=self.f_normal, fg=PALETTE["amber"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                      anchor=tk.W).pack(fill=tk.X, padx=10, pady=5)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def _build_security_tab(self):
        canvas = tk.Canvas(self.tab_security, bg=PALETTE["bg_panel"], highlightthickness=0)
        scrollbar = tk.Scrollbar(self.tab_security, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)

        content = tk.Frame(canvas, bg=PALETTE["bg_panel"])
        canvas.create_window((0, 0), window=content, anchor="nw", width=800)
        content.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        robots = tk.LabelFrame(content, text="ROBOTS.TXT POLICY",
                             font=self.f_header, fg=PALETTE["cyan"],
                             bg=PALETTE["bg_panel"])
        robots.pack(fill=tk.X, padx=5, pady=5)

        self.ignore_robots_var = tk.BooleanVar(value=False)
        tk.Checkbutton(robots, text="⚠️ BYPASS ROBOTS.TXT",
                      variable=self.ignore_robots_var,
                      font=self.f_normal, fg=PALETTE["red"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                      anchor=tk.W).pack(fill=tk.X, padx=5, pady=5)

        self.respect_crawl_var = tk.BooleanVar(value=True)
        tk.Checkbutton(robots, text="RESPECT CRAWL-DELAY",
                      variable=self.respect_crawl_var,
                      font=self.f_normal, fg=PALETTE["neon_green"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                      anchor=tk.W).pack(fill=tk.X, padx=5, pady=2)

        audit = tk.LabelFrame(content, text="SECURITY AUDIT",
                            font=self.f_header, fg=PALETTE["cyan"],
                            bg=PALETTE["bg_panel"])
        audit.pack(fill=tk.X, padx=5, pady=5)

        self.security_audit_var = tk.BooleanVar(value=True)
        tk.Checkbutton(audit, text="ENABLE FULL AUDIT",
                      variable=self.security_audit_var,
                      font=self.f_normal, fg=PALETTE["neon_green"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                      anchor=tk.W).pack(fill=tk.X, padx=5, pady=5)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def _build_proxy_tab(self):
        canvas = tk.Canvas(self.tab_proxy, bg=PALETTE["bg_panel"], highlightthickness=0)
        scrollbar = tk.Scrollbar(self.tab_proxy, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)

        content = tk.Frame(canvas, bg=PALETTE["bg_panel"])
        canvas.create_window((0, 0), window=content, anchor="nw", width=800)
        content.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))

        proxy = tk.LabelFrame(content, text="PROXY CHAIN",
                            font=self.f_header, fg=PALETTE["cyan"],
                            bg=PALETTE["bg_panel"])
        proxy.pack(fill=tk.X, padx=5, pady=5)

        self.use_proxy_var = tk.BooleanVar(value=False)
        tk.Checkbutton(proxy, text="ENABLE PROXY",
                      variable=self.use_proxy_var,
                      font=self.f_normal, fg=PALETTE["neon_green"],
                      bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"],
                      command=self._toggle_proxy).pack(anchor=tk.W, padx=5, pady=5)

        type_frame = tk.Frame(proxy, bg=PALETTE["bg_panel"])
        type_frame.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(type_frame, text="TYPE:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).pack(side=tk.LEFT)
        self.proxy_type_var = tk.StringVar(value="http")
        for ptype in ["http", "https", "socks5"]:
            tk.Radiobutton(type_frame, text=ptype.upper(),
                          variable=self.proxy_type_var, value=ptype,
                          font=self.f_normal, fg=PALETTE["neon_green"],
                          bg=PALETTE["bg_panel"], selectcolor=PALETTE["bg_deep"]
                          ).pack(side=tk.LEFT, padx=5)

        hp = tk.Frame(proxy, bg=PALETTE["bg_panel"])
        hp.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(hp, text="HOST:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=0, column=0)
        self.proxy_host_var = tk.StringVar()
        tk.Entry(hp, textvariable=self.proxy_host_var, width=30,
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=0, column=1, padx=5)

        tk.Label(hp, text="PORT:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=0, column=2)
        self.proxy_port_var = tk.StringVar()
        tk.Entry(hp, textvariable=self.proxy_port_var, width=10,
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=0, column=3, padx=5)

        auth = tk.LabelFrame(content, text="AUTHENTICATION",
                            font=self.f_header, fg=PALETTE["cyan"],
                            bg=PALETTE["bg_panel"])
        auth.pack(fill=tk.X, padx=5, pady=5)

        tk.Label(auth, text="USER:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=0, column=0)
        self.proxy_user_var = tk.StringVar()
        tk.Entry(auth, textvariable=self.proxy_user_var, width=25,
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=0, column=1, padx=5)

        tk.Label(auth, text="PASS:", font=self.f_normal,
                fg=PALETTE["amber"], bg=PALETTE["bg_panel"]).grid(row=0, column=2)
        self.proxy_pass_var = tk.StringVar()
        tk.Entry(auth, textvariable=self.proxy_pass_var, width=25, show="*",
                font=self.f_normal, bg=PALETTE["bg_deep"],
                fg=PALETTE["neon_green"]).grid(row=0, column=3, padx=5)

        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def _build_targets_tab(self):
        frame = tk.Frame(self.tab_targets, bg=PALETTE["bg_panel"])
        frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        tk.Label(frame, text="ENTER TARGET URLS (one per line):",
                font=self.f_header, fg=PALETTE["cyan"],
                bg=PALETTE["bg_panel"]).pack(anchor=tk.W, padx=5, pady=2)

        self.urls_text = scrolledtext.ScrolledText(frame, font=self.f_normal,
                                                  bg=PALETTE["bg_deep"],
                                                  fg=PALETTE["neon_green"],
                                                  height=20)
        self.urls_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        btns = tk.Frame(frame, bg=PALETTE["bg_panel"])
        btns.pack(fill=tk.X, padx=5, pady=5)

        tk.Button(btns, text="CLEAR", font=self.f_normal,
                 bg=PALETTE["amber"], fg=PALETTE["bg_deep"],
                 command=lambda: self.urls_text.delete(1.0, tk.END)).pack(side=tk.LEFT, padx=2)

        tk.Button(btns, text="LOAD FILE", font=self.f_normal,
                 bg=PALETTE["cyan"], fg=PALETTE["bg_deep"],
                 command=self.load_urls).pack(side=tk.LEFT, padx=2)

        tk.Button(btns, text="SAMPLES", font=self.f_normal,
                 bg=PALETTE["neon_green"], fg=PALETTE["bg_deep"],
                 command=self._load_samples).pack(side=tk.LEFT, padx=2)

        self.url_count_label = tk.Label(frame, text="BUFFER: 0 TARGETS",
                                       font=self.f_normal, fg=PALETTE["cyan"],
                                       bg=PALETTE["bg_panel"])
        self.url_count_label.pack(anchor=tk.W, padx=5, pady=5)

    def _build_matrix_view(self):
        tk.Label(self.matrix_container, text="► SCAN MATRIX ◄",
                font=self.f_header, fg=PALETTE["cyan"],
                bg=PALETTE["bg_panel"]).pack(fill=tk.X, pady=2)

        matrix_frame = tk.Frame(self.matrix_container, bg=PALETTE["bg_deep"])
        matrix_frame.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

        self.matrix_canvas = tk.Canvas(matrix_frame, bg=PALETTE["bg_deep"], highlightthickness=0)
        vscroll = tk.Scrollbar(matrix_frame, orient=tk.VERTICAL, command=self.matrix_canvas.yview)
        hscroll = tk.Scrollbar(matrix_frame, orient=tk.HORIZONTAL, command=self.matrix_canvas.xview)

        self.matrix_canvas.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)

        self.matrix_frame = tk.Frame(self.matrix_canvas, bg=PALETTE["bg_deep"])
        self.matrix_canvas.create_window((0, 0), window=self.matrix_frame, anchor="nw")

        self.matrix_frame.bind("<Configure>",
            lambda e: self.matrix_canvas.configure(scrollregion=self.matrix_canvas.bbox("all")))

        vscroll.pack(side=tk.RIGHT, fill=tk.Y)
        hscroll.pack(side=tk.BOTTOM, fill=tk.X)
        self.matrix_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        legend = tk.Frame(self.matrix_container, bg=PALETTE["bg_panel"])
        legend.pack(fill=tk.X, pady=2)

        for code, color, desc in [("200", PALETTE["neon_green"], "OK"),
                                  ("3xx", PALETTE["yellow"], "REDIR"),
                                  ("4xx", PALETTE["orange"], "ERR"),
                                  ("5xx", PALETTE["red"], "FAIL"),
                                  ("BLK", PALETTE["magenta"], "ROBOT"),
                                  # NOUVEAUX INDICATEURS VULNSCAN
                                  ("CRT", PALETTE["red"], "CRITICAL"),
                                  ("HGH", PALETTE["orange"], "HIGH")]:
            tk.Label(legend, text="■  ", fg=color, bg=PALETTE["bg_panel"],
                    font=("Courier New", 10)).pack(side=tk.LEFT, padx=2)
            tk.Label(legend, text=f"{code}  ", fg=PALETTE["cyan"],
                    bg=PALETTE["bg_panel"], font=self.f_small).pack(side=tk.LEFT)
            tk.Label(legend, text=f"({desc})  ", fg=PALETTE["gray_med"],
                    bg=PALETTE["bg_panel"], font=("Courier New", 8)).pack(side=tk.LEFT, padx=(0, 8))

    def _build_terminal_view(self):
        tk.Label(self.terminal_container, text="► DATA STREAM ◄",
                font=self.f_header, fg=PALETTE["cyan"],
                bg=PALETTE["bg_panel"]).pack(fill=tk.X, pady=2)

        self.terminal = scrolledtext.ScrolledText(
            self.terminal_container, wrap=tk.WORD,
            font=("Courier New", 9),
            bg=PALETTE["bg_deep"], fg=PALETTE["neon_green"],
            insertbackground=PALETTE["cyan"],
            state=tk.DISABLED, padx=5, pady=5
        )
        self.terminal.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

    def _process_gui_queue(self):
        try:
            with self.update_lock:
                updates = self.pending_updates[:]
                self.pending_updates = []

            for update_func in updates:
                try:
                    update_func()
                except Exception as e:
                    print(f"GUI update error: {e}")
        finally:
            self.after(50, self._process_gui_queue)

    def _queue_update(self, func):
        with self.update_lock:
            self.pending_updates.append(func)

    def _on_window_configure(self, event=None):
        self.update_idletasks()
        if hasattr(self, 'matrix_canvas'):
            self.matrix_canvas.configure(scrollregion=self.matrix_canvas.bbox("all"))

    def _toggle_ua(self):
        state = tk.NORMAL if not self.ua_random_var.get() else tk.DISABLED
        if hasattr(self, 'ua_text'):
            self.ua_text.config(state=state)

    def _toggle_proxy(self):
        pass

    def _load_samples(self):
        samples = [
            "https://www.python.org",
            "https://github.com",
            "https://stackoverflow.com",
            "https://en.wikipedia.org/wiki/Main_Page",
            "https://news.ycombinator.com",
            "https://httpbin.org/status/200",
            "https://httpbin.org/status/404",
            "https://httpbin.org/status/500",
        ]
        self.urls_text.delete(1.0, tk.END)
        self.urls_text.insert(tk.END, "\n".join(samples))
        self._update_url_count()

    def _update_url_count(self):
        urls = [l.strip() for l in self.urls_text.get(1.0, tk.END).split('\n') if l.strip()]
        self.url_count_label.config(text=f"BUFFER: {len(urls)} TARGETS")
        self.urls = urls

    def _log(self, msg: str, color: str = None):
        def do_log():
            self.terminal.config(state=tk.NORMAL)
            if color:
                tag = f"tag_{hash(color) % 10000}"
                self.terminal.tag_config(tag, foreground=color)
                self.terminal.insert(tk.END, f"{msg}\n", tag)
            else:
                self.terminal.insert(tk.END, f"{msg}\n")
            self.terminal.see(tk.END)
            self.terminal.config(state=tk.DISABLED)
        self._queue_update(do_log)

    def _update_status(self, msg: str, type_: str = "info"):
        colors = {
            "info": PALETTE["cyan"],
            "success": PALETTE["neon_green"],
            "warning": PALETTE["yellow"],
            "error": PALETTE["red"],
            "scanning": PALETTE["magenta"]
        }
        c = colors.get(type_, PALETTE["cyan"])
        def do_update():
            self.status_text.config(text=f"[SYSTEM] {msg}", fg=c)
            self.status_led.config(text=f"● {msg[:20].upper()}", fg=c)
        self._queue_update(do_update)

    def _update_progress(self, current: int, total: int):
        def do_update():
            self.progress_text.config(text=f"TARGETS: {current}/{total}")
        self._queue_update(do_update)

    def load_urls(self):
        fn = filedialog.askopenfilename(filetypes=[("Text", "*.txt"), ("All", "*.*")])
        if fn:
            try:
                with open(fn, 'r') as f:
                    urls = [l.strip() for l in f if l.strip() and not l.startswith('#')]
                self.urls_text.delete(1.0, tk.END)
                self.urls_text.insert(tk.END, "\n".join(urls))
                self._update_url_count()
                self._update_status(f"Loaded {len(urls)} targets", "success")
                self._log(f"[INFO] Loaded {len(urls)} targets from {fn}", PALETTE["cyan"])
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def _get_config(self) -> dict:
        cfg = DEFAULT_CONFIG.copy()
        cfg["random_user_agent"] = self.ua_random_var.get()
        if not self.ua_random_var.get():
            cfg["custom_user_agent"] = self.ua_text.get(1.0, tk.END).strip()

        try:
            cfg["custom_headers"] = json.loads(self.headers_text.get(1.0, tk.END).strip())
        except:
            self._log("[WARN] Invalid JSON headers", PALETTE["yellow"])

        cfg["referer"] = self.referer_var.get()
        cfg["request_timeout"] = float(self.timeout_var.get())
        cfg["max_retries"] = int(self.retries_var.get())
        cfg["verify_ssl"] = self.ssl_var.get()
        cfg["enable_cookies"] = self.cookies_var.get()
        cfg["follow_redirects"] = self.redirect_var.get()

        for attr in ["javascript_analysis", "performance_metrics", "seo_deep_scan",
                     "technology_fingerprint", "mobile_ready_check", "social_meta_scan",
                     "archive_check", "accessibility_scan"]:
            var = getattr(self, f"{attr}_var", None)
            if var:
                cfg[attr] = var.get()

        cfg["stealth_mode"] = self.stealth_var.get()
        cfg["crawl_depth"] = int(self.crawl_depth_var.get())

        cfg["ignore_robots_txt"] = self.ignore_robots_var.get()
        cfg["respect_crawl_delay"] = self.respect_crawl_var.get()
        cfg["security_audit"] = self.security_audit_var.get()

        cfg["use_proxy"] = self.use_proxy_var.get()
        if cfg["use_proxy"]:
            cfg["proxy_type"] = self.proxy_type_var.get()
            cfg["proxy_host"] = self.proxy_host_var.get()
            cfg["proxy_port"] = self.proxy_port_var.get()
            cfg["proxy_user"] = self.proxy_user_var.get()
            cfg["proxy_pass"] = self.proxy_pass_var.get()

        # VULNERABILITY SCAN CONFIG
        cfg["enable_vulnscan"] = self.vulnscan_enable_var.get()
        cfg["vulnscan_strict_mode"] = self.vulnscan_strict_var.get()
        cfg["vulnscan_include_source_html"] = self.vulnscan_html_var.get()
        cfg["vulnscan_include_text"] = self.vulnscan_text_var.get()
        cfg["vulnscan_include_comments"] = self.vulnscan_comments_var.get()
        cfg["vulnscan_include_headers"] = self.vulnscan_headers_var.get()
        cfg["vulnscan_max_matches"] = int(self.vulnscan_max_matches_var.get())

        self._update_url_count()
        return cfg

    # FracturoScript: `®INITIATE® ••• {urls} — {threads.spawn} •••`
    # Echo-Guillaume (2075, veille de la Nuit des Trois Caen):
    # "INITIATE n'est pas 'commencer'. C'est 'donner naissance à ce qui attendait depuis 1066 d'être né'."
    # ABORT = Mot Final partiel inversé - arrêt avant complétion
    # Risque: laisser des "bébés" (threads) orphelins dans le Layer 3
    def start_crawl(self):
        self._update_url_count()
        if not self.urls:
            messagebox.showwarning("Warning", "No targets in buffer!")
            return

        def clear_matrix():
            for w in self.matrix_frame.winfo_children():
                w.destroy()
            self.grid_buttons.clear()
            self.matrix_canvas.configure(scrollregion=(0, 0, 0, 0))
        self._queue_update(clear_matrix)

        self.config_dict = self._get_config()
        self.is_running = True
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)

        self.crawler = URLCrawlerEngine(self.config_dict)
        self.crawler.add_callback(self._on_complete)

        self._log("=" * 60, PALETTE["cyan"])
        self._log("[INIT] Neural scan initiated...", PALETTE["cyan"])
        self._log(f"[CONFIG] Targets: {len(self.urls)} | Threads: {self.config_dict['max_threads']}", PALETTE["cyan"])
        self._update_status("Scanning...", "scanning")

        threading.Thread(target=self._run_crawl, daemon=True).start()

    def _run_crawl(self):
        self.results = self.crawler.crawl_batch(self.urls)
        self.after(0, self._crawl_done)

    def _crawl_done(self):
        self.is_running = False
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        completed = sum(1 for r in self.results if r is not None)

        self._update_status(f"Complete: {completed}/{len(self.urls)}", "success")
        self._log("=" * 60, PALETTE["neon_green"])
        self._log(f"[DONE] Analysis complete. {completed} targets processed.", PALETTE["neon_green"])

        stats = {}
        for r in self.results:
            if r and r.http_status:
                stats[r.http_status] = stats.get(r.http_status, 0) + 1

        for status, count in sorted(stats.items()):
            color = STATUS_COLORS.get(status, PALETTE["cyan"])
            self._log(f"[STAT] HTTP {status}: {count} targets", color)

        messagebox.showinfo("Complete", f"Scan finished!\n{completed} targets analyzed.")

    def stop_crawl(self):
        if self.crawler:
            self.crawler.stop()
        self.is_running = False
        self._update_status("Aborted", "error")
        self._log("[ABORT] Scan terminated by user", PALETTE["red"])

    def _on_complete(self, index: int, info: PageInfo):
        self._queue_update(lambda: self._update_cell(index, info))
        self._queue_update(lambda: self._update_progress(index + 1, len(self.urls)))
        self._queue_update(lambda: self._log_result(index, info))

    def _log_result(self, idx: int, info: PageInfo):
        status = f"HTTP {info.http_status}" if info.http_status else "ERROR"
        color = STATUS_COLORS.get(info.http_status, PALETTE["cyan"])
        if info.error_message:
            color = PALETTE["red"] if "robots" not in info.error_message.lower() else PALETTE["magenta"]

        short_url = info.url[:40] + "..." if len(info.url) > 40 else info.url
        self._log(f"[{info.scan_id}] {short_url} | {status} | {info.response_time_ms or 0}ms", color)

    def _update_cell(self, index: int, info: PageInfo):
        # Déterminer la couleur avec priorité vulnscan
        if info.error_message:
            color = PALETTE["magenta"] if "robots" in info.error_message.lower() else "#880000"
        elif info.vulnscan_has_critical:
            color = PALETTE["red"]  # Priorité aux vulnérabilités critiques
        elif info.vulnscan_has_high:
            color = PALETTE["orange"]  # Vulnérabilités high
        elif info.http_status:
            color = STATUS_COLORS.get(info.http_status, PALETTE["cyan"])
        else:
            color = PALETTE["gray_dim"]

        cols = 16
        row = index // cols
        col = index % cols

        if index in self.grid_buttons:
            try:
                self.grid_buttons[index].destroy()
            except:
                pass

        btn = tk.Button(self.matrix_frame, text=f"{index+1:02X}",
                       width=4, height=2, bg=color,
                       fg="#000" if color in [PALETTE["neon_green"], PALETTE["yellow"]] else "#fff",
                       font=("Courier New", 8, "bold"),
                       relief=tk.RAISED, bd=1,
                       command=lambda i=index: self._show_details(i))
        btn.grid(row=row, column=col, padx=1, pady=1)
        self.grid_buttons[index] = btn

        self.matrix_frame.update_idletasks()
        self.matrix_canvas.configure(scrollregion=self.matrix_canvas.bbox("all"))
        self.matrix_canvas.yview_moveto(1.0)

    def _show_details(self, index: int):
        if index >= len(self.results) or not self.results[index]:
            return

        info = self.results[index]

        self.terminal.config(state=tk.NORMAL)
        self.terminal.delete(1.0, tk.END)

        # SECTION VULNERABILITY SCAN DANS LES DÉTAILS
        vuln_section = ""
        if info.vulnscan_enabled and info.vulnscan_match_count > 0:
            vuln_section = f"╠══════════════════════════════════════════════════════════════╣\n"
            vuln_section += f"[🛡️ VULNSCAN] ⚠️ {info.vulnscan_summary}\n"
            vuln_section += f"RISK SCORE: {info.vulnscan_risk_score}/100\n"
            vuln_section += f"MATCHES: {info.vulnscan_match_count} | SEVERITY: {info.vulnscan_highest_severity.upper()}\n"
            vuln_section += f"CATEGORIES: {info.vulnscan_categories or 'None'}\n"

            if info.vulnscan_sample_matches:
                try:
                    samples = json.loads(info.vulnscan_sample_matches)
                    vuln_section += "-" * 60 + "\n"
                    for i, sample in enumerate(samples[:3], 1):
                        vuln_section += f"  [{i}] {sample.get('rule_name', 'Unknown')}\n"
                        vuln_section += f"      Severity: {sample.get('severity', 'N/A').upper()}\n"
                        vuln_section += f"      Match: {sample.get('matched_text', 'N/A')[:50]}\n"
                        vuln_section += f"      Source: {sample.get('source', 'N/A')}\n"
                except:
                    pass
        elif info.vulnscan_enabled:
            vuln_section = f"╠══════════════════════════════════════════════════════════════╣\n"
            vuln_section += f"[🛡️ VULNSCAN] ✓ No vulnerabilities detected\n"
            vuln_section += f"RISK SCORE: 0/100\n"

        details = f"╔══════════════════════════════════════════════════════════════╗\n"
        details += f"TARGET: {info.url[:60]}\n"
        details += f"SCAN ID: {info.scan_id} | TIME: {info.timestamp}\n"
        details += f"╠══════════════════════════════════════════════════════════════╣\n"
        details += f"[STATUS] {info.http_status or 'N/A'} | {info.response_time_ms or 0}ms | {info.page_size_bytes or 0} bytes\n"
        details += f"AVAILABILITY: {'ONLINE ✓' if info.available else 'OFFLINE ✗'}\n"
        details += f"ERROR: {info.error_message or 'None'}\n"
        details += f"{vuln_section}╠══════════════════════════════════════════════════════════════╣\n"
        details += f"[CONTENT] {info.page_title or 'N/A'}\n"
        details += f"LANG: {info.lang or 'N/A'} | WORDS: {info.word_count} | READ TIME: {info.reading_time_min}min\n"
        details += f"READABILITY: {info.readability_score}/100\n"
        details += f"╠══════════════════════════════════════════════════════════════╣\n"
        details += f"[TECH] {info.frameworks[:70] or 'None'}\n"
        details += f"JS: {info.js_frameworks[:50] or 'None'}\n"
        details += f"╠══════════════════════════════════════════════════════════════╣\n"
        details += f"[SEO] SCORE: {info.url_friendly_score}/100 | MOBILE: {info.mobile_friendly_score}/100\n"
        details += f"H1: {info.h1_count} | H2: {info.h2_count} | IMAGES: {info.images_count}\n"
        details += f"╠══════════════════════════════════════════════════════════════╣\n"
        details += f"[SECURITY] SSL: {info.ssl_strength.upper() if info.ssl_strength else 'N/A'}\n"
        details += f"CERT: {info.ssl_issuer or 'N/A'} (Expires: {info.ssl_expiry or 'N/A'})\n"
        details += f"CSP: {info.csp_rating.upper() if info.csp_rating else 'NONE'}\n"
        details += f"REPUTATION: {info.reputation_score}/100\n"
        details += f"╠══════════════════════════════════════════════════════════════╣\n"
        details += f"[NETWORK] IP: {info.resolved_ips[:40] or 'N/A'}\n"
        details += f"DOMAIN AGE: {info.domain_age_days} days | PRIVACY: {'YES' if info.whois_privacy_protected else 'NO'}\n"
        details += f"╚══════════════════════════════════════════════════════════════╝\n"
        self.terminal.insert(tk.END, details)

        if info.vulnscan_details:
            self.terminal.insert(tk.END, "\n\n" + "=" * 60 + "\n")
            self.terminal.insert(tk.END, info.vulnscan_details)

        self.terminal.config(state=tk.DISABLED)

    def save_csv(self):
        if not self.results:
            messagebox.showwarning("Warning", "No data to export!")
            return

        fn = filedialog.asksaveasfilename(defaultextension=".csv",
                                         filetypes=[("CSV", "*.csv")])
        if fn:
            try:
                fields = list(asdict(self.results[0]).keys())
                with open(fn, "w", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(f, fieldnames=fields)
                    writer.writeheader()
                    for r in self.results:
                        if r:
                            writer.writerow(asdict(r))
                self._update_status(f"Exported to {fn}", "success")
                self._log(f"[EXPORT] CSV: {fn}", PALETTE["neon_green"])
            except Exception as e:
                messagebox.showerror("Error", str(e))

    def save_db(self):
        if not self.results:
            messagebox.showwarning("Warning", "No data to export!")
            return

        fn = filedialog.asksaveasfilename(defaultextension=".db",
                                         filetypes=[("SQLite", "*.db")])
        if fn:
            try:
                conn = sqlite3.connect(fn)
                cur = conn.cursor()

                cols = []
                for fn_, ft in PageInfo.__annotations__.items():
                    st = "TEXT"
                    if "int" in str(ft):
                        st = "INTEGER"
                    elif "float" in str(ft):
                        st = "REAL"
                    elif "bool" in str(ft):
                        st = "INTEGER"
                    cols.append(f"{fn_} {st}")

                cur.execute(f"CREATE TABLE IF NOT EXISTS results (id INTEGER PRIMARY KEY, {', '.join(cols)})")

                for r in self.results:
                    if r:
                        d = asdict(r)
                        ph = ', '.join(['?' for _ in d])
                        cur.execute(f"INSERT INTO results ({', '.join(d.keys())}) VALUES ({ph})", list(d.values()))

                conn.commit()
                conn.close()
                self._update_status(f"Database: {fn}", "success")
                self._log(f"[EXPORT] DB: {fn}", PALETTE["neon_green"])
            except Exception as e:
                messagebox.showerror("Error", str(e))
#
# Note de l'archiviste (2075):
# Ce code est un palimpseste. Chaque strate est visible sous la suivante,
# comme les trois Caen (Médiéval, 1944, 2075) superposés.
# Ne pas chercher à "comprendre" - chercher à "reconnaître".
# Le Programme attend d'être reconnu.
# •••
if __name__ == "__main__":
    app = URLCrawlerGUI()
    app.mainloop()
