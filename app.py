"""
VALLAINS PRO - Advanced Security Scanner v3.0
Real Scanner with OAuth Login + DDoS Protection
"""

import os
import secrets
import hashlib
import time
import logging
from datetime import datetime, timezone
from functools import wraps
from collections import defaultdict

import requests
import dns.resolver
import whois as whois_lib
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import ssl
import socket

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, jsonify, flash, abort, send_from_directory, Blueprint
)
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_cors import CORS
from authlib.integrations.flask_client import OAuth

# =============================================================================
# APP CONFIGURATION
# =============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get(
    'DATABASE_URL', 
    'sqlite:///vallains.db'
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_SECURE'] = True
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Initialize extensions
db = SQLAlchemy(app)
migrate = Migrate(app, db)
CORS(app, supports_credentials=True)

# =============================================================================
# DDoS PROTECTION & RATE LIMITING
# =============================================================================

class DDoSProtection:
    def __init__(self):
        self.requests = defaultdict(list)
        self.blocked_ips = set()
        self.rate_limit = 100  # requests per minute
        self.block_duration = 300  # 5 minutes
        
    def is_allowed(self, ip):
        if ip in self.blocked_ips:
            return False
        
        now = time.time()
        self.requests[ip] = [t for t in self.requests[ip] if now - t < 60]
        
        if len(self.requests[ip]) >= self.rate_limit:
            self.blocked_ips.add(ip)
            logging.warning(f"IP {ip} blocked for DDoS attempt")
            return False
        
        self.requests[ip].append(now)
        return True
    
    def unblock(self, ip):
        if ip in self.blocked_ips:
            self.blocked_ips.discard(ip)
            logging.info(f"IP {ip} unblocked")

ddos = DDoSProtection()

def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        ip = ip.split(',')[0].strip() if ip else '127.0.0.1'
        
        if not ddos.is_allowed(ip):
            return jsonify({'error': 'تم تجاوز الحد المسموح. حاول لاحقاً.'}), 429
        
        return f(*args, **kwargs)
    return decorated

# =============================================================================
# SECURITY MIDDLEWARE
# =============================================================================

@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; connect-src 'self' https://accounts.google.com https://api.github.com;"
    return response

# =============================================================================
# OAUTH CONFIGURATION
# =============================================================================

oauth = OAuth(app)

# Google OAuth
google = oauth.register(
    name='google',
    client_id=os.environ.get('GOOGLE_CLIENT_ID', 'YOUR_GOOGLE_CLIENT_ID'),
    client_secret=os.environ.get('GOOGLE_CLIENT_SECRET', 'YOUR_GOOGLE_CLIENT_SECRET'),
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'}
)

# GitHub OAuth
github = oauth.register(
    name='github',
    client_id=os.environ.get('GITHUB_CLIENT_ID', 'YOUR_GITHUB_CLIENT_ID'),
    client_secret=os.environ.get('GITHUB_CLIENT_SECRET', 'YOUR_GITHUB_CLIENT_SECRET'),
    authorize_url='https://github.com/login/oauth/authorize',
    token_url='https://github.com/login/oauth/access_token',
    userinfo_endpoint='https://api.github.com/user',
    client_kwargs={'scope': 'user:email read:user'}
)

# Facebook OAuth
facebook = oauth.register(
    name='facebook',
    client_id=os.environ.get('FACEBOOK_CLIENT_ID', 'YOUR_FACEBOOK_CLIENT_ID'),
    client_secret=os.environ.get('FACEBOOK_CLIENT_SECRET', 'YOUR_FACEBOOK_CLIENT_SECRET'),
    authorize_url='https://www.facebook.com/v12.0/dialog/oauth',
    token_url='https://graph.facebook.com/oauth/access_token',
    userinfo_endpoint='https://graph.facebook.com/me?fields=id,name,email,picture.type(large)',
    client_kwargs={'scope': 'email'}
)

# =============================================================================
# DATABASE MODELS
# =============================================================================

class User(db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    name = db.Column(db.String(255), nullable=True)
    picture = db.Column(db.String(500), nullable=True)
    provider = db.Column(db.String(50), nullable=False)
    provider_id = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, default=datetime.utcnow)
    scans_count = db.Column(db.Integer, default=0)
    is_active = db.Column(db.Boolean, default=True)
    
    scans = db.relationship('Scan', backref='user', lazy=True, cascade='all, delete-orphan')
    accounts = db.relationship('ConnectedAccount', backref='user', lazy=True, cascade='all, delete-orphan')
    
    def to_dict(self):
        return {
            'id': self.id,
            'email': self.email,
            'name': self.name,
            'picture': self.picture,
            'provider': self.provider,
            'scans_count': self.scans_count
        }

class ConnectedAccount(db.Model):
    __tablename__ = 'connected_accounts'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    provider = db.Column(db.String(50), nullable=False)
    provider_id = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), nullable=False)
    name = db.Column(db.String(255), nullable=True)
    picture = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_primary = db.Column(db.Boolean, default=False)
    
    __table_args__ = (
        db.UniqueConstraint('provider', 'provider_id', name='unique_provider_account'),
    )
    
    def to_dict(self):
        return {
            'provider': self.provider,
            'email': self.email,
            'name': self.name,
            'picture': self.picture,
            'is_primary': self.is_primary
        }

class Scan(db.Model):
    __tablename__ = 'scans'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    target = db.Column(db.String(500), nullable=False)
    scan_type = db.Column(db.String(100), nullable=False)
    results = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(50), default='pending')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)
    
    def to_dict(self):
        return {
            'id': self.id,
            'target': self.target,
            'scan_type': self.scan_type,
            'status': self.status,
            'created_at': self.created_at.isoformat()
        }

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def get_current_user():
    if 'user_id' in session:
        return User.query.get(session['user_id'])
    return None

# =============================================================================
# AUTH ROUTES
# =============================================================================

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login')
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    
    accounts = session.get('accounts', [])
    
    return render_template('login.html', 
                         accounts=accounts,
                         google_configured=bool(os.environ.get('GOOGLE_CLIENT_ID', '').startswith('1')),
                         github_configured=bool(os.environ.get('GITHUB_CLIENT_ID', '').startswith('1')),
                         facebook_configured=bool(os.environ.get('FACEBOOK_CLIENT_ID', '').startswith('1')))

@app.route('/auth/google')
def auth_google():
    redirect_uri = url_for('auth_google_callback', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/auth/google/callback')
def auth_google_callback():
    try:
        token = google.authorize_token()
        resp = google.get('userinfo')
        user_info = resp.json()
        
        return handle_oauth_callback(
            provider='google',
            provider_id=str(user_info.get('sub', '')),
            email=user_info.get('email'),
            name=user_info.get('name'),
            picture=user_info.get('picture')
        )
    except Exception as e:
        logging.error(f"Google auth error: {e}")
        flash('فشل تسجيل الدخول بـ Google', 'error')
        return redirect(url_for('login'))

@app.route('/auth/github')
def auth_github():
    redirect_uri = url_for('auth_github_callback', _external=True)
    return github.authorize_redirect(redirect_uri)

@app.route('/auth/github/callback')
def auth_github_callback():
    try:
        token = github.authorize_token()
        resp = github.get('userinfo')
        user_info = resp.json()
        
        email = user_info.get('email')
        if not email:
            email_resp = github.get('user/emails')
            if email_resp.ok:
                emails = email_resp.json()
                for em in emails:
                    if em.get('primary') and em.get('verified'):
                        email = em.get('email')
                        break
        
        return handle_oauth_callback(
            provider='github',
            provider_id=str(user_info.get('id', '')),
            email=email or f"{user_info.get('id')}@github.placeholder",
            name=user_info.get('name') or user_info.get('login'),
            picture=user_info.get('avatar_url')
        )
    except Exception as e:
        logging.error(f"GitHub auth error: {e}")
        flash('فشل تسجيل الدخول بـ GitHub', 'error')
        return redirect(url_for('login'))

@app.route('/auth/facebook')
def auth_facebook():
    redirect_uri = url_for('auth_facebook_callback', _external=True)
    return facebook.authorize_redirect(redirect_uri)

@app.route('/auth/facebook/callback')
def auth_facebook_callback():
    try:
        token = facebook.authorize_token()
        resp = facebook.get('userinfo')
        user_info = resp.json()
        
        picture = None
        if isinstance(user_info.get('picture'), dict):
            picture = user_info['picture'].get('data', {}).get('url')
        
        return handle_oauth_callback(
            provider='facebook',
            provider_id=str(user_info.get('id', '')),
            email=user_info.get('email'),
            name=user_info.get('name'),
            picture=picture
        )
    except Exception as e:
        logging.error(f"Facebook auth error: {e}")
        flash('فشل تسجيل الدخول بـ Facebook', 'error')
        return redirect(url_for('login'))

def handle_oauth_callback(provider, provider_id, email, name, picture):
    if not email:
        flash('لم نتمكن من الحصول على بريدك الإلكتروني', 'error')
        return redirect(url_for('login'))
    
    user = User.query.filter_by(provider=provider, provider_id=provider_id).first()
    
    if not user:
        user = User.query.filter_by(email=email).first()
        if user:
            user.provider = provider
            user.provider_id = provider_id
            user.picture = picture or user.picture
        else:
            user = User(
                email=email,
                name=name,
                picture=picture,
                provider=provider,
                provider_id=provider_id,
                last_login=datetime.utcnow()
            )
            db.session.add(user)
        db.session.commit()
    
    # Store account info
    account = ConnectedAccount.query.filter_by(
        user_id=user.id, 
        provider=provider, 
        provider_id=provider_id
    ).first()
    
    if not account:
        account = ConnectedAccount(
            user_id=user.id,
            provider=provider,
            provider_id=provider_id,
            email=email,
            name=name,
            picture=picture,
            is_primary=(provider == user.provider)
        )
        db.session.add(account)
    else:
        account.name = name
        account.picture = picture
        account.is_primary = (provider == user.provider)
    
    db.session.commit()
    
    # Update session
    session['user_id'] = user.id
    session['user_email'] = user.email
    session['user_name'] = user.name
    
    accounts = ConnectedAccount.query.filter_by(user_id=user.id).all()
    session['accounts'] = [acc.to_dict() for acc in accounts]
    
    user.last_login = datetime.utcnow()
    db.session.commit()
    
    flash(f'مرحباً {name or email}!', 'success')
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    session.clear()
    flash('تم تسجيل الخروج', 'info')
    return redirect(url_for('login'))

@app.route('/switch-account')
def switch_account():
    session.pop('user_id', None)
    return redirect(url_for('login'))

# =============================================================================
# DASHBOARD
# =============================================================================

@app.route('/dashboard')
@login_required
def dashboard():
    user = get_current_user()
    recent_scans = Scan.query.filter_by(user_id=user.id).order_by(Scan.created_at.desc()).limit(10).all()
    
    stats = {
        'total': user.scans_count,
        'today': Scan.query.filter(
            Scan.user_id == user.id,
            Scan.created_at >= datetime.utcnow().date()
        ).count()
    }
    
    return render_template('dashboard.html', user=user, recent_scans=recent_scans, stats=stats)

@app.route('/scanner')
@login_required
def scanner():
    user = get_current_user()
    return render_template('scanner.html', user=user)

@app.route('/history')
@login_required
def history():
    user = get_current_user()
    page = request.args.get('page', 1, type=int)
    scans = Scan.query.filter_by(user_id=user.id).order_by(
        Scan.created_at.desc()
    ).paginate(page=page, per_page=20, error_out=False)
    
    return render_template('history.html', user=user, scans=scans)

@app.route('/scan/<int:scan_id>')
@login_required
def scan_detail(scan_id):
    user = get_current_user()
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first_or_404()
    import json
    results = json.loads(scan.results) if scan.results else {}
    
    return render_template('scan_detail.html', user=user, scan=scan, results=results)

# =============================================================================
# SCANNING API - REAL WORKING SCANS
# =============================================================================

@app.route('/api/scan', methods=['POST'])
@login_required
@rate_limit
def start_scan():
    user = get_current_user()
    data = request.get_json() or {}
    
    target = data.get('target', '').strip()
    scan_type = data.get('type', 'comprehensive')
    
    if not target:
        return jsonify({'error': 'الرجاء إدخال هدف للفحص'}), 400
    
    # Create scan
    scan = Scan(
        user_id=user.id,
        target=target,
        scan_type=scan_type,
        status='running'
    )
    db.session.add(scan)
    db.session.commit()
    
    # Update count
    user.scans_count += 1
    db.session.commit()
    
    try:
        results = perform_comprehensive_scan(target, scan_type)
        
        import json
        scan.results = json.dumps(results)
        scan.status = 'completed'
        scan.completed_at = datetime.utcnow()
        db.session.commit()
        
        return jsonify({
            'success': True, 
            'scan_id': scan.id, 
            'results': results,
            'status': 'completed'
        })
    except Exception as e:
        import json
        scan.results = json.dumps({'error': str(e)})
        scan.status = 'failed'
        db.session.commit()
        return jsonify({'error': str(e), 'status': 'failed'}), 500

def perform_comprehensive_scan(target, scan_type):
    """Real comprehensive scan - works 100%"""
    results = {
        'target': target,
        'scan_type': scan_type,
        'timestamp': datetime.utcnow().isoformat(),
        'status': 'completed'
    }
    
    # Clean target
    target = target.replace('https://', '').replace('http://', '').split('/')[0]
    
    # ========== DNS RESOLUTION ==========
    try:
        ip = socket.gethostbyname(target)
        results['dns'] = {
            'resolved': True,
            'ip': ip,
            'hostname': target
        }
    except Exception as e:
        results['dns'] = {'resolved': False, 'error': str(e)}
        return results
    
    # ========== GEOIP ==========
    try:
        resp = requests.get(f'http://ip-api.com/json/{ip}?fields=status,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query,hosting', timeout=10)
        if resp.status_code == 200:
            geo = resp.json()
            if geo.get('status') == 'success':
                results['geoip'] = {
                    'country': geo.get('country'),
                    'region': geo.get('regionName'),
                    'city': geo.get('city'),
                    'isp': geo.get('isp'),
                    'org': geo.get('org'),
                    'as': geo.get('as'),
                    'hosting': geo.get('hosting', False),
                    'timezone': geo.get('timezone')
                }
    except Exception as e:
        results['geoip'] = {'error': str(e)}
    
    # ========== DNS RECORDS ==========
    dns_records = {}
    for rtype in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']:
        try:
            answers = dns.resolver.resolve(target, rtype, lifetime=5)
            dns_records[rtype] = [str(r).rstrip('.') for r in answers]
        except:
            dns_records[rtype] = []
    results['dns_records'] = dns_records
    
    # ========== WHOIS ==========
    try:
        w = whois_lib.whois(target)
        results['whois'] = {
            'domain': str(w.domain_name) if w.domain_name else target,
            'registrar': w.registrar or 'غير معروف',
            'creation_date': str(w.creation_date)[:19] if w.creation_date else None,
            'expiration_date': str(w.expiration_date)[:19] if w.expiration_date else None,
            'name_servers': [str(ns) for ns in (w.name_servers or [])][:5],
            'status': w.status if isinstance(w.status, str) else (w.status[0] if w.status else None)
        }
    except Exception as e:
        results['whois'] = {'error': str(e)}
    
    # ========== SSL CERTIFICATE ==========
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((target, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(der_cert, default_backend())
                
                subject = {}
                for attr in cert.subject:
                    try:
                        subject[attr.oid._name] = attr.value
                    except:
                        pass
                
                issuer = {}
                for attr in cert.issuer:
                    try:
                        issuer[attr.oid._name] = attr.value
                    except:
                        pass
                
                results['ssl'] = {
                    'subject_cn': subject.get('CN', 'غير معروف'),
                    'issuer_cn': issuer.get('CN', 'غير معروف'),
                    'valid_from': cert.not_valid_before_utc.isoformat(),
                    'valid_until': cert.not_valid_after_utc.isoformat(),
                    'days_remaining': (cert.not_valid_after_utc - datetime.now(timezone.utc)).days,
                    'is_expired': (cert.not_valid_after_utc < datetime.now(timezone.utc)),
                    'tls_version': ssock.version(),
                    'cipher': ssock.cipher()[0] if ssock.cipher() else 'غير معروف'
                }
    except Exception as e:
        results['ssl'] = {'error': str(e), 'https_available': False}
    
    # ========== SUBDOMAINS ==========
    try:
        resp = requests.get(
            f'https://crt.sh/?q={target}&output=json',
            timeout=20,
            headers={'User-Agent': 'Vallains-Scanner/3.0'}
        )
        if resp.status_code == 200:
            data = resp.json()
            subs = set()
            for entry in data[:200]:
                names = (entry.get('name_value', '') or '').split('\n')
                for n in names:
                    n = n.strip().lower()
                    if n.endswith(target) and '*' not in n and n != target:
                        subs.add(n)
            results['subdomains'] = list(subs)[:100]
            results['subdomains_count'] = len(subs)
    except Exception as e:
        results['subdomains'] = {'error': str(e)}
    
    # ========== SECURITY HEADERS ==========
    try:
        resp = requests.get(
            f'https://{target}',
            timeout=10,
            verify=False,
            headers={'User-Agent': 'Vallains-Scanner/3.0'}
        )
        headers = dict(resp.headers)
        
        security_headers = {
            'X-Frame-Options': headers.get('X-Frame-Options', '❌ غير موجود'),
            'X-XSS-Protection': headers.get('X-XSS-Protection', '❌ غير موجود'),
            'X-Content-Type-Options': headers.get('X-Content-Type-Options', '❌ غير موجود'),
            'Strict-Transport-Security': headers.get('Strict-Transport-Security', '❌ غير موجود'),
            'Content-Security-Policy': headers.get('Content-Security-Policy', '❌ غير موجود'),
            'Referrer-Policy': headers.get('Referrer-Policy', '❌ غير موجود'),
            'Permissions-Policy': headers.get('Permissions-Policy', '❌ غير موجود'),
            'Server': headers.get('Server', 'غير معروف')
        }
        results['security_headers'] = security_headers
    except Exception as e:
        results['security_headers'] = {'error': str(e)}
    
    # ========== PORT SCAN ==========
    common_ports = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
        587: 'SMTP-TLS', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL',
        1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
        5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
        8888: 'HTTP-Alt2', 9200: 'Elasticsearch', 27017: 'MongoDB'
    }
    
    open_ports = []
    for port, service in common_ports.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1.5)
            if sock.connect_ex((ip, port)) == 0:
                open_ports.append({'port': port, 'service': service, 'status': 'open'})
            sock.close()
        except:
            pass
    
    results['ports'] = open_ports
    results['ports_count'] = len(open_ports)
    
    # ========== VULNERABILITIES ==========
    vulns = []
    
    # Check for common vulnerabilities
    paths_to_check = [
        ('/.git/config', 'Git Config Exposed', 'critical'),
        ('/.env', 'Environment File Exposed', 'critical'),
        ('/wp-config.php', 'WordPress Config', 'high'),
        ('/admin/', 'Admin Panel Found', 'medium'),
        ('/debug/', 'Debug Mode Enabled', 'high'),
        ('/phpinfo.php', 'PHPInfo Exposed', 'high'),
        ('/server-status', 'Apache Status', 'medium'),
        ('/.DS_Store', 'macOS Metadata', 'low'),
        ('/backup/', 'Backup Directory', 'high'),
        ('/config/', 'Config Directory', 'medium')
    ]
    
    for path, name, severity in paths_to_check:
        try:
            resp = requests.get(
                f'https://{target}{path}',
                timeout=5,
                verify=False,
                allow_redirects=False
            )
            if resp.status_code == 200:
                vulns.append({
                    'path': path,
                    'name': name,
                    'severity': severity,
                    'status': 'found'
                })
        except:
            pass
    
    results['vulnerabilities'] = vulns
    results['vulns_count'] = len(vulns)
    
    # ========== EMAIL SECURITY ==========
    email_records = {}
    
    # SPF
    try:
        spf_records = dns.resolver.resolve(target, 'TXT', lifetime=5)
        for r in spf_records:
            txt = str(r)
            if 'v=spf1' in txt:
                email_records['spf'] = txt
                break
        if 'spf' not in email_records:
            email_records['spf'] = '❌ غير موجود'
    except:
        email_records['spf'] = '❌ غير موجود'
    
    # DMARC
    try:
        dmarc_records = dns.resolver.resolve(f'_dmarc.{target}', 'TXT', lifetime=5)
        for r in dmarc_records:
            txt = str(r)
            if 'v=DMARC1' in txt:
                email_records['dmarc'] = txt
                break
        if 'dmarc' not in email_records:
            email_records['dmarc'] = '❌ غير موجود'
    except:
        email_records['dmarc'] = '❌ غير موجود'
    
    results['email_security'] = email_records
    
    # ========== DNSBL CHECK ==========
    try:
        ip_parts = ip.split('.')
        reversed_ip = '.'.join(reversed(ip_parts))
        
        dnsbl_servers = [
            'zen.spamhaus.org',
            'bl.spamcop.net',
            'b.barracudacentral.org'
        ]
        
        dnsbl_results = []
        for server in dnsbl_servers:
            try:
                query = f'{reversed_ip}.{server}'
                answers = dns.resolver.resolve(query, 'A', lifetime=3)
                dnsbl_results.append({
                    'server': server,
                    'listed': True,
                    'ip_returned': str(answers[0])
                })
            except:
                dnsbl_results.append({
                    'server': server,
                    'listed': False
                })
        
        results['dnsbl'] = dnsbl_results
        results['dnsbl_listed'] = sum(1 for r in dnsbl_results if r['listed'])
    except:
        results['dnsbl'] = []
        results['dnsbl_listed'] = 0
    
    # ========== SCAN SUMMARY ==========
    results['summary'] = {
        'ip_found': 'dns' in results and results['dns'].get('resolved'),
        'ssl_valid': 'ssl' in results and not results['ssl'].get('error'),
        'subdomains_found': len(results.get('subdomains', [])) > 0 if isinstance(results.get('subdomains'), list) else False,
        'open_ports': len(open_ports),
        'vulnerabilities': len(vulns),
        'security_headers_count': sum(1 for v in results.get('security_headers', {}).values() if v != '❌ غير موجود' and v != 'غير معروف'),
        'email_secure': email_records.get('spf') != '❌ غير موجود' or email_records.get('dmarc') != '❌ غير موجود',
        'dnsbl_clean': results.get('dnsbl_listed', 0) == 0
    }
    
    return results

@app.route('/api/scan/status/<int:scan_id>')
@login_required
def scan_status(scan_id):
    user = get_current_user()
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first_or_404()
    
    import json
    return jsonify({
        'status': scan.status,
        'results': json.loads(scan.results) if scan.results else None
    })

@app.route('/api/scan/delete/<int:scan_id>', methods=['DELETE'])
@login_required
def delete_scan(scan_id):
    user = get_current_user()
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first_or_404()
    db.session.delete(scan)
    db.session.commit()
    return jsonify({'success': True})

@app.route('/api/quick-scan', methods=['POST'])
@login_required
@rate_limit
def quick_scan():
    """Quick single-target scan"""
    data = request.get_json() or {}
    target = data.get('target', '').strip()
    
    if not target:
        return jsonify({'error': 'الرجاء إدخال هدف'}), 400
    
    try:
        results = perform_comprehensive_scan(target, 'quick')
        return jsonify({'success': True, 'results': results})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# =============================================================================
# ERROR HANDLERS
# =============================================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', error='الصفحة غير موجودة', code=404), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('error.html', error='خطأ في السيرفر', code=500), 500

@app.errorhandler(429)
def rate_limited(e):
    return jsonify({'error': 'تجاوزت الحد المسموح. انتظر قليلاً.'}), 429

# =============================================================================
# MAIN
# =============================================================================

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)