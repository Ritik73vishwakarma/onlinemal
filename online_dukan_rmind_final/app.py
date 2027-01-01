import os
os.environ.setdefault('SQLALCHEMY_NATIVE_HELPERS', '0')
os.environ.setdefault('DISABLE_SQLALCHEMY_CYTHON', '1')
import json
import urllib.request
import re
import hmac
import secrets
import hashlib
import math
import smtplib
import urllib.parse
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from functools import wraps
from dotenv import load_dotenv
from sqlalchemy import text
from flask import (
    Flask, render_template, request, jsonify, session,
    redirect, url_for, Response, flash
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.utils import secure_filename
from PIL import Image
from io import BytesIO
import base64
import qrcode

try:
    import cloudinary
    import cloudinary.uploader
except ImportError:
    cloudinary = None

from models import db, Shop, User, Product, Customer, Sale, SaleItem, Coupon, Payment, PasswordResetOTP, LoginAttempt, PlatformSetting

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY') or secrets.token_hex(32)

raw_db_url = os.getenv('DATABASE_URL', 'sqlite:///online_dukaan.db')
if raw_db_url.startswith('postgres://'):
    raw_db_url = raw_db_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = raw_db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_pre_ping': True,   # Render PostgreSQL SSL EOF fix
    'pool_recycle': 240,     # Har 4 minute mein fresh connection
    'pool_timeout': 30,
}
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 3 MB
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
# Keep users signed in on the same browser/device for 30 days.
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=30)
app.config['SESSION_REFRESH_EACH_REQUEST'] = True
app.config['SESSION_COOKIE_SECURE'] = os.getenv('FLASK_ENV', '').lower() == 'production' or os.getenv('SESSION_COOKIE_SECURE', '').lower() in ('1', 'true', 'yes')

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
csrf = CSRFProtect(app)
db.init_app(app)
BREVO_API_KEY = os.getenv('BREVO_API_KEY', '').strip()

# ===== CLOUDINARY CONFIG =====
CLOUDINARY_CLOUD_NAME = os.getenv('CLOUDINARY_CLOUD_NAME', '').strip()
CLOUDINARY_API_KEY = os.getenv('CLOUDINARY_API_KEY', '').strip()
CLOUDINARY_API_SECRET = os.getenv('CLOUDINARY_API_SECRET', '').strip()
CLOUDINARY_ENABLED = bool(cloudinary and CLOUDINARY_CLOUD_NAME and CLOUDINARY_API_KEY and CLOUDINARY_API_SECRET)
if CLOUDINARY_ENABLED:
    cloudinary.config(
        cloud_name=CLOUDINARY_CLOUD_NAME,
        api_key=CLOUDINARY_API_KEY,
        api_secret=CLOUDINARY_API_SECRET,
        secure=True
    )

# ===== GMAIL SMTP & SUPER ADMIN UPI CONFIG =====
MAIL_USERNAME = os.getenv('MAIL_USERNAME', '').strip()
MAIL_APP_PASSWORD = os.getenv('MAIL_APP_PASSWORD', '').replace(' ', '').strip()

GOOGLE_SITE_VERIFICATION = os.getenv('GOOGLE_SITE_VERIFICATION', '').strip()

PLANS = {
    'monthly_199': {'name': 'Monthly Plan', 'amount_paise': 19900, 'days': 30, 'display': '₹199 / 1 Month'},
    'semi_499': {'name': '6-Month Plan', 'amount_paise': 49900, 'days': 180, 'display': '₹499 / 6 Months'},
}

DEFAULT_AVATARS = {
    'male': '/static/avatars/male.svg',
    'female': '/static/avatars/female.svg',
    'other': '/static/avatars/neutral.svg',
}

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'webp'}
UPI_REGEX = re.compile(r'^[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}$')

def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def upload_image(photo_file, prefix='img'):
    """Validate actual image bytes before sending or saving an uploaded image."""
    if not photo_file or not photo_file.filename or not allowed_file(photo_file.filename):
        return None
    try:
        raw = photo_file.read()
        if not raw or len(raw) > 5 * 1024 * 1024:
            return None
        image = Image.open(BytesIO(raw))
        if image.format not in ('PNG', 'JPEG', 'WEBP'):
            return None
        image.verify()
        photo_file.stream.seek(0)
    except Exception:
        return None
    if CLOUDINARY_ENABLED:
        res = cloudinary.uploader.upload(
            photo_file,
            folder='online_dukaan_rmind',
            resource_type='image'
        )
        return res.get('secure_url')
    ext = photo_file.filename.rsplit('.', 1)[1].lower()
    safe_prefix = secure_filename(prefix[:40]) or 'img'
    fname = f"{safe_prefix}_{int(datetime.utcnow().timestamp())}.{ext}"
    save_path = os.path.join(app.config['UPLOAD_FOLDER'], fname)
    if not os.path.abspath(save_path).startswith(os.path.abspath(app.config['UPLOAD_FOLDER'])):
        return None
    photo_file.save(save_path)
    return f"/static/uploads/{fname}"

def send_otp_email(to_email: str, otp_code: str, purpose: str = 'Verification') -> bool:
    if BREVO_API_KEY and MAIL_USERNAME:
        url = 'https://api.brevo.com/v3/smtp/email'
        payload = {
            'sender': {'name': 'Online Dukan (Rmind)', 'email': MAIL_USERNAME},
            'to': [{'email': to_email}],
            'subject': f'Online Dukan (Rmind) — {purpose} OTP: {otp_code}',
            'textContent': (
                f"Namaste,\n\n"
                f"Aapka Online Dukan (Rmind) {purpose} OTP hai:\n\n"
                f"    {otp_code}\n\n"
                f"Yeh OTP 10 minute ke liye valid hai. Kisi ke saath share na karein.\n"
            )
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode('utf-8'),
            headers={
                'api-key': BREVO_API_KEY,
                'Content-Type': 'application/json',
                'Accept': 'application/json',
            },
            method='POST'
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300

    # Local fallback (aapke Windows PC par SMTP chal jayega)
    if not MAIL_USERNAME or not MAIL_APP_PASSWORD:
        return False
    msg = MIMEMultipart('alternative')
    msg['Subject'] = f'Online Dukan (Rmind) — {purpose} OTP: {otp_code}'
    msg['From'] = MAIL_USERNAME
    msg['To'] = to_email
    body = (
        f"Namaste,\n\n"
        f"Aapka Online Dukan (Rmind) {purpose} OTP hai:\n\n"
        f"    {otp_code}\n\n"
        f"Yeh OTP 10 minute ke liye valid hai. Kisi ke saath share na karein.\n"
    )
    msg.attach(MIMEText(body, 'plain'))
    with smtplib.SMTP_SSL('smtp.gmail.com', 465, timeout=15) as server:
        server.login(MAIL_USERNAME, MAIL_APP_PASSWORD)
        server.sendmail(MAIL_USERNAME, to_email, msg.as_string())
    return True

def get_current_user():
    uid = session.get('user_id')
    if not uid:
        return None
    return db.session.get(User, uid)

def login_required(roles=None):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            user = get_current_user()
            if not user or not user.is_active:
                session.clear()
                if request.path.startswith('/api/'):
                    return jsonify({'error': 'Authentication required'}), 401
                flash('Account disable ya unavailable hai. Owner se sampark karein.', 'error')
                return redirect(url_for('login'))
            if roles and user.role not in roles:
                if request.path.startswith('/api/'):
                    return jsonify({'error': 'Access denied'}), 403
                flash('Aapko is page ka access nahi hai.', 'error')
                return redirect(url_for('dashboard'))
            if user.role != 'SUPER_ADMIN' and user.shop_id:
                allowed_when_expired = (
                    request.path in ('/settings', '/profile', '/logout')
                    or request.path.startswith('/api/coupon/')
                    or request.path.startswith('/api/subscription/')
                )
                if not allowed_when_expired:
                    shop = db.session.get(Shop, user.shop_id)
                    if shop and not shop.has_active_access():
                        if request.path.startswith('/api/'):
                            return jsonify({'error': 'Trial/subscription expired. Please renew your plan.'}), 402
                        flash('Aapka trial/subscription khatam ho gaya hai. Kripya plan renew karein.', 'error')
                        return redirect(url_for('settings_page'))
            return f(user, *args, **kwargs)
        return wrapped
    return decorator

@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '0'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    response.headers['Content-Security-Policy'] = "default-src 'self' https: data:; img-src 'self' https: data:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self' https:"
    if app.config.get('SESSION_COOKIE_SECURE'):
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    if request.path.startswith('/static/'):
        response.headers['Cache-Control'] = 'public, max-age=604800'
    return response

@app.context_processor
def inject_globals():
    u = get_current_user()
    shop = db.session.get(Shop, u.shop_id) if (u and u.shop_id) else None
    return {
        'current_user': u,
        'current_shop': shop,
        'google_site_verification': GOOGLE_SITE_VERIFICATION,
        'plans': PLANS,
        'current_time': datetime.utcnow(),
    }

@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash('Session expire ho gaya hai, please page refresh karke dobara try karein.', 'error')
    return redirect(request.referrer or url_for('register'))
@app.errorhandler(413)
def handle_large_file(e):
    flash('Photo bahut badi hai! Kripya 10 MB se chhoti photo upload karein.', 'error')
    return redirect(request.referrer or url_for('register'))

# ===== SEO ROUTES =====
@app.route('/robots.txt')
def robots_txt():
    content = "\n".join([
        "User-agent: *",
        "Allow: /",
        "Disallow: /super-admin/",
        "Disallow: /api/",
        "Disallow: /dashboard",
        "Disallow: /pos",
        "Disallow: /inventory",
        "Disallow: /customers",
        "Disallow: /sales",
        "Disallow: /reports",
        "Disallow: /staff",
        "Disallow: /settings",
        "Disallow: /profile",
        f"Sitemap: {request.url_root.rstrip('/')}/sitemap.xml",
        ""
    ])
    return Response(content, mimetype='text/plain')

@app.route('/sitemap.xml')
def sitemap_xml():
    base = request.url_root.rstrip('/')
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{base}/</loc><priority>1.0</priority><changefreq>weekly</changefreq></url>
  <url><loc>{base}/register</loc><priority>0.9</priority><changefreq>monthly</changefreq></url>
  <url><loc>{base}/login</loc><priority>0.7</priority><changefreq>monthly</changefreq></url>
  <url><loc>{base}/privacy</loc><priority>0.4</priority><changefreq>yearly</changefreq></url>
  <url><loc>{base}/terms</loc><priority>0.4</priority><changefreq>yearly</changefreq></url>
</urlset>"""
    return Response(xml, mimetype='application/xml')

# ===== PUBLIC PAGES =====
@app.route('/health')
def health_check():
    return jsonify({'status': 'ok'}), 200

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/sw.js')
def pwa_service_worker():
    response = app.send_static_file('sw.js')
    response.headers['Service-Worker-Allowed'] = '/'
    response.headers['Cache-Control'] = 'no-cache'
    return response

@app.route('/privacy')
def privacy_policy():
    return render_template('privacy.html')

@app.route('/terms')
def terms_page():
    return render_template('terms.html')

# ===== REGISTRATION GMAIL OTP API =====
@app.route('/api/register/send-otp', methods=['POST'])
def register_send_otp():
    data = request.get_json() or {}
    email = (data.get('email') or '').strip().lower()
    if not email or '@' not in email:
        return jsonify({'error': 'Valid email address daalein.'}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'error': 'Yeh email pehle se registered hai. Login karein.'}), 409
    if not (BREVO_API_KEY and MAIL_USERNAME) and not (MAIL_USERNAME and MAIL_APP_PASSWORD):
        return jsonify({'error': 'Email OTP service configured nahi hai (BREVO_API_KEY / MAIL_USERNAME missing).'}), 503

    # Limit OTP sends per email to reduce mail abuse (3 requests per 15 minutes).
    window_start = datetime.utcnow() - timedelta(minutes=15)
    recent_sends = PasswordResetOTP.query.filter(
        PasswordResetOTP.email == email,
        PasswordResetOTP.purpose == 'registration',
        PasswordResetOTP.created_at >= window_start
    ).count()
    if recent_sends >= 3:
        return jsonify({'error': 'Is email par OTP requests ki limit poori ho gayi hai. 15 minute baad dobara try karein.'}), 429

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = datetime.utcnow() + timedelta(minutes=10)
    otp_rec = PasswordResetOTP(email=email, purpose='registration', otp_code=otp_code, expires_at=expires_at)
    db.session.add(otp_rec)
    db.session.commit()

    try:
        if not send_otp_email(email, otp_code, purpose='Email Verification'):
            raise RuntimeError('Email provider rejected the request')
    except Exception:
        db.session.delete(otp_rec)
        db.session.commit()
        app.logger.exception('Registration OTP delivery failed')
        return jsonify({'error': 'OTP bhejne mein dikkat hui. Thodi der baad dobara try karein.'}), 503
    return jsonify({'ok': True, 'message': '6-digit OTP aapke Gmail par bhej diya gaya hai.'})

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        shop_name = request.form.get('shop_name', '').strip()
        shop_address = request.form.get('shop_address', '').strip()[:240]
        shop_city = request.form.get('shop_city', '').strip()[:100]
        shop_district = request.form.get('shop_district', '').strip()[:100]
        shop_state = request.form.get('shop_state', '').strip()[:100]
        shop_pincode = request.form.get('shop_pincode', '').strip()[:10]
        name = request.form.get('name', '').strip()
        phone = request.form.get('phone', '').strip()[:20]
        email = request.form.get('email', '').strip().lower()
        email_otp = request.form.get('email_otp', '').strip()
        password = request.form.get('password', '')
        gender = request.form.get('gender', 'other').lower()
        if gender not in DEFAULT_AVATARS:
            gender = 'other'

        if not all([shop_name, shop_address, shop_city, shop_district, shop_state, shop_pincode, name, phone, email, email_otp, password]):
            flash('Shop aur owner ki saari zaroori details bharein (address, city, district, state aur PIN sahit).', 'error')
            return render_template('register.html'), 400
        if len(password) < 10:
            flash('Password kam se kam 10 characters ka hona chahiye.', 'error')
            return render_template('register.html'), 400
        if User.query.filter_by(email=email).first():
            flash('Yeh email pehle se registered hai. Login karein.', 'error')
            return render_template('register.html'), 409

        # Verify Gmail OTP
        otp_rec = PasswordResetOTP.query.filter_by(
            email=email, purpose='registration', is_used=False
        ).order_by(PasswordResetOTP.id.desc()).first()
        if not otp_rec or otp_rec.expires_at < datetime.utcnow() or otp_rec.attempts >= 5:
            flash('Invalid, expired ya locked Email OTP. Dobara Send OTP karke check karein.', 'error')
            return render_template('register.html'), 400
        if not secrets.compare_digest(otp_rec.otp_code, email_otp):
            otp_rec.attempts += 1
            if otp_rec.attempts >= 5:
                otp_rec.is_used = True
            db.session.commit()
            flash('Invalid ya expired Email OTP. Dobara try karein.', 'error')
            return render_template('register.html'), 400

        avatar_url = DEFAULT_AVATARS[gender]
        photo = request.files.get('photo')
        if photo and photo.filename:
            if not allowed_file(photo.filename):
                flash('Sirf PNG, JPG, JPEG, ya WEBP photo upload karein.', 'error')
                return render_template('register.html'), 400
            uploaded = upload_image(photo, prefix=f"owner_{email.split('@')[0]}")
            if uploaded:
                avatar_url = uploaded

        try:
            otp_rec.is_used = True
            shop = Shop(name=shop_name, address=shop_address, city=shop_city, district=shop_district, state=shop_state, pincode=shop_pincode)
            db.session.add(shop)
            db.session.flush()
            user = User(
                shop_id=shop.id, name=name, phone=phone, email=email,
                role='OWNER', gender=gender, avatar_url=avatar_url
            )
            user.set_password(password)
            db.session.add(user)
            db.session.flush()
            shop.owner_id = user.id
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception('Registration failed')
            flash('Registration complete nahi ho paya. Kripya dobara try karein.', 'error')
            return render_template('register.html'), 500

        session.clear()
        session.permanent = True
        session['user_id'] = user.id
        session['reg_slip_user_id'] = user.id
        flash('Registration successful! Aapka 10-day free trial shuru ho gaya hai.', 'success')
        # Show the password only in this immediate response so the owner can print it.
        # Never persist plaintext passwords in the signed Flask session or database.
        response = app.make_response(render_template(
            'registration_slip.html',
            user=user,
            shop=shop,
            shop_code=f'SHOP-{shop.id:04d}' if shop else None,
            once_pwd=password,
            DEFAULT_AVATARS=DEFAULT_AVATARS,
        ))
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response

    return render_template('register.html')

@app.route('/registration-slip')
def registration_slip():
    uid = session.get('reg_slip_user_id') or session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    user = db.session.get(User, uid)
    if not user:
        return redirect(url_for('login'))
    if session.get('user_id') and int(session.get('user_id')) != int(user.id):
        return redirect(url_for('dashboard'))
    shop = db.session.get(Shop, user.shop_id) if user.shop_id else None
    response = app.make_response(render_template(
        'registration_slip.html',
        user=user,
        shop=shop,
        shop_code=f'SHOP-{shop.id:04d}' if shop else None,
        once_pwd=None,
        DEFAULT_AVATARS=DEFAULT_AVATARS,
    ))
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
    response.headers['Pragma'] = 'no-cache'
    return response

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        shop_code = request.form.get('shop_code', '').strip().upper()
        employee_code = request.form.get('employee_code', '').strip().upper()
        user = User.query.filter_by(email=email).first()
        client_ip = (request.remote_addr or 'unknown')[:64]
        attempt_key = hashlib.sha256(f'{email}|{client_ip}'.encode('utf-8')).hexdigest()
        cutoff = datetime.utcnow() - timedelta(minutes=15)
        attempt = LoginAttempt.query.filter_by(attempt_key=attempt_key).first()
        if attempt and attempt.window_started_at < cutoff:
            attempt.attempt_count = 0
            attempt.window_started_at = datetime.utcnow()
            db.session.commit()
        if attempt and attempt.attempt_count >= 8:
            flash('Bahut zyada login attempts. 15 minute baad dobara try karein.', 'error')
            return render_template('login.html'), 429
        identity_ok = bool(user)
        if user and user.role == 'OWNER':
            identity_ok = bool(user.shop_id and shop_code == f'SHOP-{user.shop_id:04d}')
        elif user and user.role in ('COUNTER', 'INVENTORY'):
            identity_ok = bool(user.employee_code and employee_code == user.employee_code)
        valid_login = bool(user and identity_ok and user.is_active and user.check_password(password))
        if not valid_login:
            if not attempt:
                attempt = LoginAttempt(attempt_key=attempt_key, attempt_count=0, window_started_at=datetime.utcnow())
                db.session.add(attempt)
            attempt.attempt_count += 1
            db.session.commit()
            flash('Galat email, Shop/Employee ID ya password.', 'error')
            return render_template('login.html'), 401
        if attempt:
            db.session.delete(attempt)
            db.session.commit()
        session.clear()
        session.permanent = True
        session['user_id'] = user.id
        if user.role == 'SUPER_ADMIN':
            return redirect(url_for('manage_coupons'))
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        action = request.form.get('action', 'send_otp')
        email = request.form.get('email', '').strip().lower()

        if action == 'send_otp':
            user = User.query.filter_by(email=email).first()
            if not user:
                flash('Yeh email hamare system mein registered nahi hai.', 'error')
                return render_template('forgot_password.html', step='email')
            if not (BREVO_API_KEY and MAIL_USERNAME) and not (MAIL_USERNAME and MAIL_APP_PASSWORD):
                flash('Email OTP service abhi configured nahi hai. Admin se sampark karein.', 'error')
                return render_template('forgot_password.html', step='email')

            otp_code = f"{secrets.randbelow(900000) + 100000}"
            expires_at = datetime.utcnow() + timedelta(minutes=10)
            recent = PasswordResetOTP.query.filter(
                PasswordResetOTP.email == email,
                PasswordResetOTP.purpose == 'reset',
                PasswordResetOTP.created_at >= datetime.utcnow() - timedelta(minutes=15)
            ).count()
            if recent >= 3:
                flash('OTP limit poori ho gayi. 15 minute baad try karein.', 'error')
                return render_template('forgot_password.html', step='email')
            db.session.add(PasswordResetOTP(email=email, purpose='reset', otp_code=otp_code, expires_at=expires_at))
            db.session.commit()
            try:
                if not send_otp_email(email, otp_code, purpose='Password Reset'):
                    raise RuntimeError('Email provider rejected the request')
                flash('6-digit OTP aapke Gmail par bhej diya gaya hai.', 'success')
                return render_template('forgot_password.html', step='verify', email=email)
            except Exception:
                app.logger.exception('Password reset OTP delivery failed')
                PasswordResetOTP.query.filter_by(email=email, purpose='reset', otp_code=otp_code).delete(synchronize_session=False)
                db.session.commit()
                flash('OTP bhejne mein dikkat hui. Thodi der baad try karein.', 'error')
                return render_template('forgot_password.html', step='email')

        if action == 'reset_password':
            otp_code = request.form.get('otp_code', '').strip()
            new_pw = request.form.get('new_password', '')
            if len(new_pw) < 10:
                flash('Password kam se kam 10 characters ka hona chahiye.', 'error')
                return render_template('forgot_password.html', step='verify', email=email)

            otp_rec = PasswordResetOTP.query.filter_by(
                email=email, purpose='reset', is_used=False
            ).order_by(PasswordResetOTP.id.desc()).first()
            if not otp_rec or otp_rec.expires_at < datetime.utcnow() or otp_rec.attempts >= 5:
                flash('Invalid, expired ya locked OTP. Dobara OTP request karein.', 'error')
                return render_template('forgot_password.html', step='verify', email=email)
            if not secrets.compare_digest(otp_rec.otp_code, otp_code):
                otp_rec.attempts += 1
                if otp_rec.attempts >= 5:
                    otp_rec.is_used = True
                db.session.commit()
                flash('Invalid ya expired OTP. Dobara try karein.', 'error')
                return render_template('forgot_password.html', step='verify', email=email)

            user = User.query.filter_by(email=email).first()
            if not user:
                flash('User nahi mila.', 'error')
                return redirect(url_for('forgot_password'))

            otp_rec.is_used = True
            user.set_password(new_pw)
            db.session.commit()
            flash('Password successfully reset ho gaya! Ab naye password se login karein.', 'success')
            return redirect(url_for('login'))

    return render_template('forgot_password.html', step='email')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

# ===== PROTECTED APP PAGES =====
@app.route('/dashboard')
@login_required()
def dashboard(user):
    if user.role == 'SUPER_ADMIN':
        return redirect(url_for('manage_coupons'))
    shop = db.session.get(Shop, user.shop_id)
    products = Product.query.filter_by(shop_id=user.shop_id).all()
    low_stock_count = sum(1 for p in products if p.stock <= p.low_stock_limit)
    sales = Sale.query.filter_by(shop_id=user.shop_id).order_by(Sale.id.desc()).all()
    total_sales_paise = sum(s.total_paise for s in sales)
    total_profit_paise = sum(s.profit_paise for s in sales)
    today = datetime.utcnow().date()
    today_bills = sum(1 for s in sales if s.created_at.date() == today)

    chart_labels = []
    chart_values = []
    for i in range(6, -1, -1):
        d = today - timedelta(days=i)
        day_total = sum(s.total_paise for s in sales if s.created_at.date() == d)
        chart_labels.append(d.strftime('%a'))
        chart_values.append(round(day_total / 100, 2))

    days_left = max(0, (shop.trial_ends_at - datetime.utcnow()).days) if shop and shop.trial_ends_at else 0
    return render_template(
        'dashboard.html',
        user=user, shop=shop,
        total_sales=round(total_sales_paise / 100, 2),
        today_bills=today_bills,
        low_stock_count=low_stock_count,
        total_profit=round(total_profit_paise / 100, 2),
        recent_sales=sales[:8],
        chart_labels=chart_labels,
        chart_values=chart_values,
        days_left=days_left,
        today_str=today.strftime('%d %b %Y'),
    )

@app.route('/pos')
@login_required(roles=['OWNER', 'COUNTER'])
def pos_page(user):
    shop = db.session.get(Shop, user.shop_id)
    products = Product.query.filter_by(shop_id=user.shop_id).order_by(Product.name.asc()).all()
    categories = sorted(list({p.category or 'General' for p in products}))
    customers = Customer.query.filter_by(shop_id=user.shop_id).order_by(Customer.name.asc()).all()
    return render_template(
        'pos.html',
        user=user, shop=shop, products=products,
        categories=categories, customers=customers,
        sidebar_minimized_default=True,
        today_str=datetime.utcnow().strftime('%d %b %Y'),
    )

@app.route('/api/pos/generate-upi-uri', methods=['POST'])
@login_required(roles=['OWNER', 'COUNTER'])
def generate_pos_upi_qr(user):
    shop = db.session.get(Shop, user.shop_id)
    if not shop or not shop.upi_id or not UPI_REGEX.match(shop.upi_id.strip()):
        return jsonify({'error': 'Settings mein pehle apni valid Shop UPI ID save karein.'}), 400
    data = request.get_json() or {}
    try:
        amount = round(float(data.get('amount', 0)), 2)
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid bill amount.'}), 400
    if not math.isfinite(amount) or amount <= 0 or amount > 10000000:
        return jsonify({'error': 'Valid bill amount enter karein.'}), 400
    params = urllib.parse.urlencode({
        'pa': shop.upi_id.strip(),
        'pn': shop.name[:60],
        'am': f'{amount:.2f}',
        'cu': 'INR',
        'tn': 'Online Dukaan POS Payment'
    })
    upi_uri = 'upi://pay?' + params
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=7, border=3)
    qr.add_data(upi_uri)
    qr.make(fit=True)
    image = qr.make_image(fill_color='black', back_color='white')
    output = BytesIO()
    image.save(output, format='PNG')
    qr_data = 'data:image/png;base64,' + base64.b64encode(output.getvalue()).decode('ascii')
    return jsonify({'ok': True, 'qr_data': qr_data, 'upi_id': shop.upi_id.strip(), 'amount': amount})


@app.route('/api/pos/stock', methods=['GET'])
@login_required(roles=['OWNER', 'COUNTER'])
def pos_stock(user):
    rows = Product.query.filter_by(shop_id=user.shop_id).with_entities(
        Product.id, Product.stock, Product.low_stock_limit, Product.price_paise
    ).all()
    return jsonify({
        'ok': True,
        'stocks': {str(r.id): {'stock': r.stock, 'low': r.low_stock_limit, 'price_paise': r.price_paise} for r in rows}
    })

@app.route('/api/pos/checkout', methods=['POST'])
@login_required(roles=['OWNER', 'COUNTER'])
def pos_checkout(user):
    data = request.get_json() or {}
    items = data.get('items') or []
    payment_mode = (data.get('payment_mode') or 'CASH').upper()
    if payment_mode not in ('CASH', 'UPI', 'UDHAAR'):
        return jsonify({'error': 'Invalid payment mode.'}), 400
    utr_ref = (data.get('utr_ref') or '').strip()[:64]
    customer_name = ((data.get('customer_name') or '').strip() or 'Walk-in Customer')[:100]
    customer_phone = ((data.get('customer_phone') or '').strip() or None)
    if customer_phone:
        customer_phone = customer_phone[:20]
    try:
        cash_received_rupees = max(0.0, float(data.get('cash_received') or 0))
        discount_rupees = max(0.0, float(data.get('discount_rupees') or 0))
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid amount values.'}), 400
    if not math.isfinite(cash_received_rupees) or not math.isfinite(discount_rupees):
        return jsonify({'error': 'Amount must be a finite number.'}), 400

    if not items:
        return jsonify({'error': 'Cart khali hai.'}), 400

    qty_map = {}
    for it in items:
        try:
            pid = int(it.get('id', 0))
            qty = int(it.get('qty', 0))
        except (TypeError, ValueError):
            continue
        if pid <= 0 or qty <= 0:
            continue
        qty_map[pid] = qty_map.get(pid, 0) + qty
    if not qty_map:
        return jsonify({'error': 'Valid items select karein.'}), 400

    shop = db.session.get(Shop, user.shop_id)
    if not shop:
        return jsonify({'error': 'Shop not found.'}), 404

    try:
        locked_ids = sorted(qty_map.keys())
        locked_products = (
            Product.query
            .filter(Product.shop_id == user.shop_id, Product.id.in_(locked_ids))
            .order_by(Product.id.asc())
            .with_for_update()
            .all()
        )
        by_id = {p.id: p for p in locked_products}

        subtotal_paise = 0
        profit_paise = 0
        verified_items = []

        for pid in locked_ids:
            p = by_id.get(pid)
            qty = qty_map[pid]
            if not p:
                db.session.rollback()
                return jsonify({'error': 'Product not found.'}), 404
            if p.stock < qty:
                db.session.rollback()
                return jsonify({
                    'error': f'{p.name} ka stock kam hai (Available: {p.stock}). Dusra counter pehle bech chuka ho sakta hai.',
                    'stock_updates': {str(x.id): x.stock for x in locked_products}
                }), 409
            line_total = p.price_paise * qty
            line_profit = (p.price_paise - p.cost_paise) * qty
            subtotal_paise += line_total
            profit_paise += line_profit
            verified_items.append((p, qty, line_total))

        gst_paise = int(round(subtotal_paise * ((shop.gst_percent or 0) / 100.0)))
        disc_paise = int(round(discount_rupees * 100))
        gross_paise = subtotal_paise + gst_paise
        if disc_paise > gross_paise:
            db.session.rollback()
            return jsonify({'error': 'Discount bill amount se zyada nahi ho sakta.'}), 400
        total_paise = gross_paise - disc_paise

        cash_rec_paise = int(round(cash_received_rupees * 100)) if payment_mode == 'CASH' else total_paise
        if payment_mode == 'CASH' and cash_rec_paise < total_paise:
            db.session.rollback()
            return jsonify({'error': 'Cash received bill total se kam hai.'}), 400
        change_paise = max(0, cash_rec_paise - total_paise) if payment_mode == 'CASH' else 0

        cust_obj = None
        if customer_phone:
            cust_obj = Customer.query.filter_by(shop_id=user.shop_id, phone=customer_phone).first()
        if payment_mode == 'UDHAAR':
            if not customer_name or customer_name == 'Walk-in Customer':
                db.session.rollback()
                return jsonify({'error': 'Udhaar ke liye Customer Name zaroori hai.'}), 400
            if not cust_obj:
                cust_obj = Customer(shop_id=user.shop_id, name=customer_name, phone=customer_phone or '')
                db.session.add(cust_obj)
                db.session.flush()
            else:
                customer_name = cust_obj.name or customer_name

        sale = Sale(
            shop_id=user.shop_id,
            created_by=user.id,
            customer_id=cust_obj.id if cust_obj else None,
            customer_name=customer_name,
            customer_phone=customer_phone,
            payment_mode=payment_mode,
            utr_ref=utr_ref or None,
            subtotal_paise=subtotal_paise,
            discount_paise=disc_paise,
            total_paise=total_paise,
            profit_paise=profit_paise,
            cash_received_paise=cash_rec_paise,
            change_returned_paise=change_paise,
            status='Pending' if payment_mode in ('UDHAAR', 'UPI') else 'Paid'
        )
        db.session.add(sale)
        db.session.flush()

        stock_updates = {}
        for p, qty, line_total in verified_items:
            p.stock -= qty
            stock_updates[str(p.id)] = p.stock
            db.session.add(SaleItem(
                sale_id=sale.id, product_id=p.id, product_name=p.name,
                qty=qty, price_paise=p.price_paise, line_total_paise=line_total
            ))

        if cust_obj:
            if payment_mode == 'UDHAAR':
                cust_obj.udhaar_paise += total_paise
            cust_obj.reward_points += int(total_paise // 10000)

        db.session.commit()
    except Exception:
        db.session.rollback()
        return jsonify({'error': 'Checkout failed. Please try again.'}), 500

    return jsonify({
        'ok': True,
        'sale_id': sale.id,
        'shop_name': shop.name,
        'customer_name': customer_name,
        'customer_phone': customer_phone or '',
        'payment_mode': payment_mode,
        'total_rupees': round(total_paise / 100, 2),
        'cash_received_rupees': round(cash_rec_paise / 100, 2),
        'change_rupees': round(change_paise / 100, 2),
        'utr_ref': utr_ref,
        'items': [{'name': p.name, 'qty': q, 'total': round(lt / 100, 2)} for p, q, lt in verified_items],
        'created_at': sale.created_at.strftime('%d %b %Y, %I:%M %p'),
        'stock_updates': stock_updates,
    })

@app.route('/api/pos/sales/<int:sale_id>/confirm-payment', methods=['POST'])
@login_required(roles=['OWNER', 'COUNTER'])
def confirm_pos_payment(user, sale_id):
    sale = Sale.query.filter_by(id=sale_id, shop_id=user.shop_id).with_for_update().first()
    if not sale:
        return jsonify({'error': 'Bill nahi mila.'}), 404
    if sale.payment_mode != 'UPI':
        return jsonify({'error': 'Sirf soundbox mode ke pending bill confirm kiye ja sakte hain.'}), 400
    if sale.status == 'Paid':
        return jsonify({'ok': True, 'status': 'Paid', 'already_confirmed': True})
    if sale.status != 'Pending':
        return jsonify({'error': 'Bill ab confirm nahi kiya ja sakta.'}), 409
    sale.status = 'Paid'
    db.session.commit()
    return jsonify({'ok': True, 'status': 'Paid', 'sale_id': sale.id})

@app.route('/sales/<int:sale_id>/confirm-payment', methods=['POST'])
@login_required(roles=['OWNER', 'COUNTER'])
def confirm_pos_payment_page(user, sale_id):
    sale = Sale.query.filter_by(id=sale_id, shop_id=user.shop_id).with_for_update().first()
    if not sale or sale.payment_mode != 'UPI':
        flash('Pending soundbox bill nahi mila.', 'error')
        return redirect(url_for('sales_page'))
    if sale.status == 'Pending':
        sale.status = 'Paid'
        db.session.commit()
        flash(f'Bill #{sale.id} payment received confirm ho gaya.', 'success')
    else:
        flash('Yeh bill pehle hi confirm ho chuka hai.', 'info')
    return redirect(url_for('sales_page'))

@app.route('/inventory', methods=['GET', 'POST'])
@login_required(roles=['OWNER', 'INVENTORY'])
def inventory_page(user):
    if request.method == 'POST':
        action = request.form.get('action', 'add')
        if action == 'delete':
            try:
                pid = int(request.form.get('product_id', 0))
            except (TypeError, ValueError):
                pid = 0
            p = Product.query.filter_by(id=pid, shop_id=user.shop_id).first()
            if p:
                db.session.delete(p)
                db.session.commit()
                flash('Product delete ho gaya.', 'success')
            return redirect(url_for('inventory_page'))

        name = request.form.get('name', '').strip()[:140]
        category = (request.form.get('category', 'General').strip() or 'General')[:60]
        barcode = request.form.get('barcode', '').strip()[:64]
        try:
            cost = max(0.0, float(request.form.get('cost', 0) or 0))
            price = max(0.0, float(request.form.get('price', 0) or 0))
            stock = max(0, int(request.form.get('stock', 0) or 0))
            low_limit = max(0, int(request.form.get('low_stock_limit', 5) or 5))
        except (TypeError, ValueError):
            flash('Invalid price/stock values.', 'error')
            return redirect(url_for('inventory_page'))

        image_url = None
        photo = request.files.get('image')
        if photo and photo.filename:
            if not allowed_file(photo.filename):
                flash('Sirf PNG, JPG, JPEG, ya WEBP photo upload karein.', 'error')
                return redirect(url_for('inventory_page'))
            image_url = upload_image(photo, prefix=f"prod_{name[:30]}")

        if action == 'edit':
            try:
                pid = int(request.form.get('product_id', 0))
            except (TypeError, ValueError):
                pid = 0
            p = Product.query.filter_by(id=pid, shop_id=user.shop_id).first()
            if not p:
                flash('Product nahi mila.', 'error')
                return redirect(url_for('inventory_page'))
            if name and price >= 0:
                p.name = name
                p.category = category
                p.barcode = barcode or None
                p.cost_paise = int(round(cost * 100))
                p.price_paise = int(round(price * 100))
                p.stock = stock
                p.low_stock_limit = low_limit
                if image_url:
                    p.image_url = image_url
                db.session.commit()
                flash('Product update ho gaya!', 'success')
            return redirect(url_for('inventory_page'))

        if name and price >= 0:
            db.session.add(Product(
                shop_id=user.shop_id, name=name, category=category, barcode=barcode or None,
                cost_paise=int(round(cost * 100)), price_paise=int(round(price * 100)),
                stock=stock, low_stock_limit=low_limit, image_url=image_url
            ))
            db.session.commit()
            flash('Product successfully add ho gaya!', 'success')
        return redirect(url_for('inventory_page'))

    products = Product.query.filter_by(shop_id=user.shop_id).order_by(Product.id.desc()).all()
    total_products = len(products)
    low_stock = sum(1 for p in products if 0 < p.stock <= p.low_stock_limit)
    out_of_stock = sum(1 for p in products if p.stock <= 0)
    return render_template(
        'inventory.html', user=user, products=products,
        total_products=total_products, low_stock=low_stock, out_of_stock=out_of_stock
    )

@app.route('/customers', methods=['GET', 'POST'])
@login_required(roles=['OWNER'])
def customers_page(user):
    if request.method == 'POST':
        action = request.form.get('action', 'add')
        if action == 'settle':
            cid = int(request.form.get('customer_id', 0))
            amt = float(request.form.get('amount', 0) or 0)
            c = Customer.query.filter_by(id=cid, shop_id=user.shop_id).first()
            if c and amt > 0:
                c.udhaar_paise = max(0, c.udhaar_paise - int(round(amt * 100)))
                db.session.commit()
                flash(f'₹{amt:.2f} udhaar jama ho gaya ({c.name}).', 'success')
            return redirect(url_for('customers_page'))

        name = request.form.get('name', '').strip()
        phone = request.form.get('phone', '').strip()
        if name:
            db.session.add(Customer(shop_id=user.shop_id, name=name, phone=phone))
            db.session.commit()
            flash('Customer add ho gaya.', 'success')
        return redirect(url_for('customers_page'))

    customers = Customer.query.filter_by(shop_id=user.shop_id).order_by(Customer.id.desc()).all()
    total_udhaar = sum(c.udhaar_paise for c in customers) / 100
    return render_template('customers.html', user=user, customers=customers, total_udhaar=round(total_udhaar, 2))

@app.route('/sales')
@login_required(roles=['OWNER', 'COUNTER'])
def sales_page(user):
    sales = Sale.query.filter_by(shop_id=user.shop_id).order_by(Sale.id.desc()).all()
    return render_template('sales.html', user=user, sales=sales)

@app.route('/reports')
@login_required(roles=['OWNER'])
def reports_page(user):
    sales = Sale.query.filter_by(shop_id=user.shop_id).all()
    cash_total = sum(s.total_paise for s in sales if s.payment_mode == 'CASH') / 100
    upi_total = sum(s.total_paise for s in sales if s.payment_mode == 'UPI') / 100
    udhaar_total = sum(s.total_paise for s in sales if s.payment_mode == 'UDHAAR') / 100
    profit_total = sum(s.profit_paise for s in sales) / 100
    return render_template(
        'reports.html', user=user,
        cash_total=round(cash_total, 2), upi_total=round(upi_total, 2),
        udhaar_total=round(udhaar_total, 2), profit_total=round(profit_total, 2),
        bill_count=len(sales)
    )

@app.route('/staff', methods=['GET', 'POST'])
@login_required(roles=['OWNER'])
def staff_page(user):
    if request.method == 'POST':
        action = request.form.get('action', 'create')
        if action == 'delete':
            try:
                sid = int(request.form.get('staff_id', 0))
            except (TypeError, ValueError):
                sid = 0
            employee = User.query.filter_by(id=sid, shop_id=user.shop_id).first()
            if employee and employee.role in ('COUNTER', 'INVENTORY'):
                employee.is_active = False
                PasswordResetOTP.query.filter_by(email=employee.email).delete(synchronize_session=False)
                db.session.commit()
                flash('Employee account disable kar diya gaya. Uska purana sales record safe rahega.', 'success')
            else:
                flash('Employee account nahi mila.', 'error')
            return redirect(url_for('staff_page'))

        if action == 'reset_pw':
            sid = int(request.form.get('staff_id', 0))
            new_pw = request.form.get('new_password', '')
            st = User.query.filter_by(id=sid, shop_id=user.shop_id).first()
            if st and st.role in ('COUNTER', 'INVENTORY') and st.is_active and len(new_pw) >= 10:
                st.set_password(new_pw)
                db.session.commit()
                flash(f'{st.name} ka password reset ho gaya.', 'success')
            else:
                flash('Password kam se kam 10 characters ka hona chahiye.', 'error')
            return redirect(url_for('staff_page'))

        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        role = request.form.get('role', 'COUNTER')
        gender = request.form.get('gender', 'other').lower()
        if role not in ('COUNTER', 'INVENTORY'):
            role = 'COUNTER'
        if gender not in DEFAULT_AVATARS:
            gender = 'other'
        if User.query.filter_by(email=email).first():
            flash('Staff email pehle se hai.', 'error')
        elif not name or not email or len(password) < 10:
            flash('Name, valid email aur kam se kam 10 character password zaroori hai.', 'error')
        elif name and email and len(password) >= 10:
            prefix = 'BILL' if role == 'COUNTER' else 'INV'
            st = User(
                shop_id=user.shop_id, name=name, email=email, role=role,
                gender=gender, avatar_url=DEFAULT_AVATARS[gender]
            )
            st.set_password(password)
            db.session.add(st)
            db.session.flush()
            # Use the immutable database user ID so removed employee IDs are never reused.
            st.employee_code = prefix + '-' + str(st.id)
            db.session.commit()
            flash('Staff account ban gaya.', 'success')
        return redirect(url_for('staff_page'))
    staff_list = User.query.filter(User.shop_id == user.shop_id, User.role.in_(('COUNTER', 'INVENTORY'))).order_by(User.id.desc()).all()
    return render_template('staff.html', user=user, staff_list=staff_list)

@app.route('/profile', methods=['GET', 'POST'])
@login_required()
def profile_page(user):
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        gender = request.form.get('gender', user.gender).lower()
        if name:
            user.name = name
        if gender in DEFAULT_AVATARS:
            user.gender = gender
            if user.avatar_url.startswith('/static/avatars/'):
                user.avatar_url = DEFAULT_AVATARS[gender]
        photo = request.files.get('photo')
        if photo and photo.filename and allowed_file(photo.filename):
            uploaded = upload_image(photo, prefix=f"user_{user.id}")
            if uploaded:
                user.avatar_url = uploaded
        db.session.commit()
        flash('Profile update ho gaya.', 'success')
        return redirect(url_for('profile_page'))
    return render_template('profile.html', user=user)

@app.route('/settings', methods=['GET', 'POST'])
@login_required()
def settings_page(user):
    shop = db.session.get(Shop, user.shop_id) if user.shop_id else None
    if request.method == 'POST':
        action = request.form.get('action', 'password')

        if user.role == 'SUPER_ADMIN':
            if action == 'save_subscription_upi':
                upi_id = request.form.get('subscription_upi_id', '').strip()
                if upi_id and not UPI_REGEX.match(upi_id):
                    flash('Valid platform UPI ID daalein.', 'error')
                    return redirect(url_for('settings_page'))
                setting = PlatformSetting.query.filter_by(key='subscription_upi_id').first()
                if not setting:
                    setting = PlatformSetting(key='subscription_upi_id', value=upi_id)
                    db.session.add(setting)
                else:
                    setting.value = upi_id
                db.session.commit()
                flash('Subscription UPI ID save ho gayi.', 'success')
                return redirect(url_for('settings_page'))

            if action == 'create_coupon':
                code = request.form.get('code', '').strip().upper()
                try:
                    discount_percent = int(request.form.get('discount_percent', 20))
                    max_uses = int(request.form.get('max_uses', 100))
                except (TypeError, ValueError):
                    discount_percent, max_uses = 0, 0
                if not code or len(code) > 40 or not (1 <= discount_percent <= 90) or max_uses < 1:
                    flash('Valid coupon code, 1-90% discount aur kam se kam 1 max use daalein.', 'error')
                elif Coupon.query.filter_by(code=code).first():
                    flash('Yeh coupon code pehle se maujood hai.', 'error')
                else:
                    db.session.add(Coupon(code=code, discount_percent=discount_percent, max_uses=max_uses))
                    db.session.commit()
                    flash(f'Coupon {code} ({discount_percent}% off) ban gaya!', 'success')
                return redirect(url_for('settings_page'))

            flash('Invalid settings action.', 'error')
            return redirect(url_for('settings_page'))

        if action == 'shop_settings' and user.role == 'OWNER' and shop:
            shop_name = request.form.get('shop_name', '').strip()
            upi_id = request.form.get('upi_id', '').strip()
            gst_percent = float(request.form.get('gst_percent', 0) or 0)
            if upi_id and not UPI_REGEX.match(upi_id):
                flash('Invalid UPI ID format! Example: shopname@okaxis ya 9876543210@ybl', 'error')
                return redirect(url_for('settings_page'))
            if shop_name:
                shop.name = shop_name
            shop.upi_id = upi_id
            shop.gst_percent = max(0.0, min(28.0, gst_percent))
            db.session.commit()
            flash('Shop settings aur UPI ID securely save ho gaye!', 'success')
            return redirect(url_for('settings_page'))

        new_pw = request.form.get('new_password', '')
        if len(new_pw) >= 6:
            user.set_password(new_pw)
            db.session.commit()
            flash('Password change ho gaya.', 'success')
        else:
            flash('Password kam se kam 6 characters ka hona chahiye.', 'error')
        return redirect(url_for('settings_page'))

    days_left = max(0, (shop.trial_ends_at - datetime.utcnow()).days) if shop and shop.trial_ends_at else 0
    my_payments = Payment.query.filter_by(shop_id=user.shop_id).order_by(Payment.id.desc()).limit(5).all() if user.shop_id else []
    return render_template(
        'settings.html',
        user=user,
        shop=shop,
        days_left=days_left,
        my_payments=my_payments,
        subscription_upi_id=get_platform_upi_id() if user.role == 'SUPER_ADMIN' else '',
    )

# ===== COUPON & MANUAL UPI SUBSCRIPTION API =====
def get_platform_upi_id():
    setting = PlatformSetting.query.filter_by(key='subscription_upi_id').first()
    return (setting.value or '').strip() if setting else ''

@app.route('/api/subscription/upi-qr', methods=['POST'])
@login_required(roles=['OWNER'])
def subscription_upi_qr(user):
    data = request.get_json() or {}
    plan_id = data.get('plan_id')
    if plan_id not in PLANS:
        return jsonify({'error': 'Invalid plan'}), 400
    upi_id = get_platform_upi_id()
    if not upi_id or not UPI_REGEX.match(upi_id):
        return jsonify({'error': 'Subscription UPI ID abhi Super Admin ne set nahi ki hai.'}), 400
    amount_paise = PLANS[plan_id]['amount_paise']
    coupon_code = (data.get('coupon_code') or '').strip().upper()
    if coupon_code:
        coupon = Coupon.query.filter_by(code=coupon_code, is_active=True).first()
        if not coupon or coupon.used_count >= coupon.max_uses or (coupon.expires_at and coupon.expires_at <= datetime.utcnow()):
            return jsonify({'error': 'Invalid ya expired coupon code'}), 400
        amount_paise = max(100, amount_paise - int(amount_paise * coupon.discount_percent / 100))
    amount = amount_paise / 100
    params = urllib.parse.urlencode({'pa': upi_id, 'pn': 'Online Dukaan', 'am': f'{amount:.2f}', 'cu': 'INR', 'tn': f'Online Dukaan Subscription {plan_id}'})
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=7, border=3)
    qr.add_data('upi://pay?' + params)
    qr.make(fit=True)
    img = qr.make_image(fill_color='black', back_color='white')
    out = BytesIO()
    img.save(out, format='PNG')
    return jsonify({'ok': True, 'qr_data': 'data:image/png;base64,' + base64.b64encode(out.getvalue()).decode('ascii'), 'upi_id': upi_id, 'amount': f'{amount:.2f}', 'plan_id': plan_id})


@app.route('/api/coupon/preview', methods=['POST'])
@login_required(roles=['OWNER'])
def preview_coupon(user):
    data = request.get_json() or {}
    plan_id = data.get('plan_id')
    code = (data.get('coupon_code') or '').strip().upper()
    if plan_id not in PLANS:
        return jsonify({'error': 'Invalid plan'}), 400
    base_paise = PLANS[plan_id]['amount_paise']
    if not code:
        return jsonify({'valid': False, 'final_amount_paise': base_paise, 'final_rupees': base_paise / 100})
    coupon = Coupon.query.filter_by(code=code, is_active=True).first()
    if not coupon or coupon.used_count >= coupon.max_uses or (coupon.expires_at and coupon.expires_at <= datetime.utcnow()):
        return jsonify({'valid': False, 'error': 'Invalid ya expired coupon code'}), 400
    discount = int(base_paise * (coupon.discount_percent / 100))
    final_paise = max(100, base_paise - discount)
    return jsonify({
        'valid': True,
        'discount_percent': coupon.discount_percent,
        'final_amount_paise': final_paise,
        'final_rupees': round(final_paise / 100, 2)
    })

# ===== MANUAL SUBSCRIPTION PAYMENT REQUEST (NO UPI GATEWAY) =====
@app.route('/api/subscription/manual-submit', methods=['POST'])
@login_required(roles=['OWNER'])
def manual_subscription_submit(user):
    data = request.get_json() or {}
    plan_id = data.get('plan_id')
    coupon_code = (data.get('coupon_code') or '').strip().upper()

    if plan_id not in PLANS:
        return jsonify({'error': 'Invalid plan'}), 400

    payer_name = (data.get('payer_name') or '').strip()[:120]
    utr_ref = (data.get('utr_ref') or '').strip()[:64]
    if len(payer_name) < 2 or len(utr_ref) < 6:
        return jsonify({'error': 'Payment karne wale ka naam aur valid UTR/reference number daalein.'}), 400
    if Payment.query.filter_by(utr_ref=utr_ref).first():
        return jsonify({'error': 'Yeh UTR/reference number pehle submit ho chuka hai.'}), 409
    if not get_platform_upi_id():
        return jsonify({'error': 'Subscription UPI ID configured nahi hai.'}), 400
    existing = Payment.query.filter_by(shop_id=user.shop_id, plan_id=plan_id, payment_method='manual', status='pending').first()
    if existing:
        return jsonify({'error': 'Is plan ki ek request pehle se pending hai.'}), 409

    amount_paise = PLANS[plan_id]['amount_paise']
    applied_coupon = None
    if coupon_code:
        coupon = Coupon.query.filter_by(code=coupon_code, is_active=True).first()
        if not coupon or coupon.used_count >= coupon.max_uses or (coupon.expires_at and coupon.expires_at <= datetime.utcnow()):
            return jsonify({'error': 'Invalid ya expired coupon code'}), 400
        discount = int(amount_paise * (coupon.discount_percent / 100))
        amount_paise = max(100, amount_paise - discount)
        applied_coupon = coupon.code

    db.session.add(Payment(
        shop_id=user.shop_id,
        payment_method='manual',
        payer_name=payer_name,
        utr_ref=utr_ref,
        plan_id=plan_id,
        amount_paise=amount_paise,
        coupon_code=applied_coupon,
        status='pending'
    ))
    db.session.commit()
    return jsonify({
        'ok': True,
        'message': 'Payment details submit ho gayi hain. Super Admin UTR verify karke approve karega.'
    })

# ===== PRIVATE SUPER ADMIN PAGE =====
@app.route('/super-admin/coupons', methods=['GET', 'POST'])
@login_required(roles=['SUPER_ADMIN'])
def manage_coupons(user):
    if request.method == 'POST':
        action = request.form.get('action', 'create')

        if action == 'save_subscription_upi':
            upi_id = request.form.get('subscription_upi_id', '').strip()
            if upi_id and not UPI_REGEX.match(upi_id):
                flash('Valid platform UPI ID daalein.', 'error')
                return redirect(url_for('manage_coupons'))
            setting = PlatformSetting.query.filter_by(key='subscription_upi_id').first()
            if not setting:
                setting = PlatformSetting(key='subscription_upi_id', value=upi_id)
                db.session.add(setting)
            else:
                setting.value = upi_id
            db.session.commit()
            flash('Subscription UPI ID save ho gayi.', 'success')
            return redirect(url_for('manage_coupons'))

        if action == 'approve_payment':
            try:
                pay_id = int(request.form.get('payment_id', 0))
            except (TypeError, ValueError):
                pay_id = 0
            pay = db.session.query(Payment).filter_by(id=pay_id).with_for_update().first()
            if pay and pay.payment_method == 'manual' and pay.status == 'pending' and pay.plan_id in PLANS and pay.payer_name and pay.utr_ref:
                shop = db.session.get(Shop, pay.shop_id)
                if not shop:
                    flash('Shop record nahi mila; payment approve nahi hui.', 'error')
                    return redirect(url_for('manage_coupons'))
                now = datetime.utcnow()
                # Purane subscription ke bache hue din mein naye plan ke din add (stack) karo
                base_date = shop.subscription_active_until if (shop.subscription_active_until and shop.subscription_active_until > now) else now
                added_days = PLANS[pay.plan_id]['days']
                shop.subscription_active_until = base_date + timedelta(days=added_days)
                shop.plan_type = pay.plan_id
                pay.status = 'approved'
                pay.verified_at = now
                if pay.coupon_code:
                    c = Coupon.query.filter_by(code=pay.coupon_code).first()
                    if c:
                        c.used_count += 1
                db.session.commit()
                flash(f"Payment verified! {shop.name} mein +{added_days} din add ho gaye (Valid until {shop.subscription_active_until.strftime('%d %b %Y')}).", 'success')
            return redirect(url_for('manage_coupons'))

        if action == 'reject_payment':
            try:
                pay_id = int(request.form.get('payment_id', 0))
            except (TypeError, ValueError):
                pay_id = 0
            pay = db.session.query(Payment).filter_by(id=pay_id).with_for_update().first()
            if pay and pay.payment_method == 'manual' and pay.status == 'pending':
                pay.status = 'rejected'
                pay.verified_at = datetime.utcnow()
                db.session.commit()
                flash('Payment request reject kar diya gaya.', 'error')
            return redirect(url_for('manage_coupons'))

        if action == 'toggle':
            cid = int(request.form.get('coupon_id', 0))
            c = db.session.get(Coupon, cid)
            if c:
                c.is_active = not c.is_active
                db.session.commit()
            return redirect(url_for('manage_coupons'))

        if action == 'reset_owner_pw':
            uid = int(request.form.get('user_id', 0))
            npw = request.form.get('new_password', '')
            u = db.session.get(User, uid)
            if u and len(npw) >= 6:
                u.set_password(npw)
                db.session.commit()
                flash(f'{u.email} ka password reset ho gaya.', 'success')
            return redirect(url_for('manage_coupons'))

        if action == 'delete_owner':
            uid = int(request.form.get('user_id', 0))
            u = db.session.get(User, uid)
            if not u or u.role == 'SUPER_ADMIN':
                flash('Invalid user ya Super Admin delete nahi ho sakta.', 'error')
                return redirect(url_for('manage_coupons'))
            try:
                shop_id = u.shop_id
                user_email = u.email
                if shop_id:
                    # 1. Sale items & Sales delete
                    sale_ids = [s.id for s in Sale.query.filter_by(shop_id=shop_id).all()]
                    if sale_ids:
                        SaleItem.query.filter(SaleItem.sale_id.in_(sale_ids)).delete(synchronize_session=False)
                        Sale.query.filter_by(shop_id=shop_id).delete(synchronize_session=False)
                    # 2. Payments, Customers, Products delete
                    Payment.query.filter_by(shop_id=shop_id).delete(synchronize_session=False)
                    Customer.query.filter_by(shop_id=shop_id).delete(synchronize_session=False)
                    Product.query.filter_by(shop_id=shop_id).delete(synchronize_session=False)
                    # 3. Us shop ke saare users (Owner + Staff) & OTPs delete
                    shop_users = User.query.filter_by(shop_id=shop_id).all()
                    for su in shop_users:
                        PasswordResetOTP.query.filter_by(email=su.email).delete(synchronize_session=False)
                        db.session.delete(su)
                    # 4. Shop delete
                    shop_obj = db.session.get(Shop, shop_id)
                    if shop_obj:
                        db.session.delete(shop_obj)
                else:
                    PasswordResetOTP.query.filter_by(email=u.email).delete(synchronize_session=False)
                    db.session.delete(u)
                db.session.commit()
                flash(f'{user_email} aur unki poori shop ka data permanently delete ho gaya.', 'success')
            except Exception as e:
                db.session.rollback()
                flash(f'Delete error: {str(e)}', 'error')
            return redirect(url_for('manage_coupons'))

        code = request.form.get('code', '').strip().upper()
        discount_percent = int(request.form.get('discount_percent', 10))
        max_uses = int(request.form.get('max_uses', 100))
        if not code or not (1 <= discount_percent <= 90):
            flash('Valid coupon code aur 1-90% discount daalein.', 'error')
        elif Coupon.query.filter_by(code=code).first():
            flash('Yeh coupon code pehle se maujood hai.', 'error')
        else:
            db.session.add(Coupon(code=code, discount_percent=discount_percent, max_uses=max_uses))
            db.session.commit()
            flash(f'Coupon {code} ({discount_percent}% off) ban gaya!', 'success')
        return redirect(url_for('manage_coupons'))

    coupons = Coupon.query.order_by(Coupon.id.desc()).all()
    owners = User.query.filter_by(role='OWNER').order_by(User.id.desc()).all()
    pending_payments = Payment.query.filter_by(status='pending').order_by(Payment.id.desc()).all()
    shops = Shop.query.all()
    shop_map = {s.id: s for s in shops}
    owner_stats = {}
    for owner in owners:
        sid = owner.shop_id
        owner_stats[owner.id] = {
            'products': Product.query.filter_by(shop_id=sid).count() if sid else 0,
            'customers': Customer.query.filter_by(shop_id=sid).count() if sid else 0,
            'sales': Sale.query.filter_by(shop_id=sid).count() if sid else 0,
            'payments': Payment.query.filter_by(shop_id=sid).count() if sid else 0,
        }
    owner_by_shop = {o.shop_id: o for o in owners if o.shop_id}

    return render_template(
        'super_admin_coupons.html',
        user=user,
        coupons=coupons,
        owners=owners,
        pending_payments=pending_payments,
        subscription_upi_id=get_platform_upi_id(),
        shop_map=shop_map,
        owner_by_shop=owner_by_shop,
        owner_stats=owner_stats,
    )

def ensure_columns():
    """Safely adds new columns on existing PostgreSQL/SQLite tables without dropping data."""
    alter_statements = [
        "ALTER TABLE users ADD COLUMN phone VARCHAR(20)",
        "ALTER TABLE users ADD COLUMN employee_code VARCHAR(24)",
        "ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT TRUE",
        "ALTER TABLE password_reset_otps ADD COLUMN purpose VARCHAR(20) NOT NULL DEFAULT 'registration'",
        "ALTER TABLE password_reset_otps ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE shops ADD COLUMN address VARCHAR(240)",
        "ALTER TABLE shops ADD COLUMN city VARCHAR(100)",
        "ALTER TABLE shops ADD COLUMN district VARCHAR(100)",
        "ALTER TABLE shops ADD COLUMN state VARCHAR(100)",
        "ALTER TABLE shops ADD COLUMN pincode VARCHAR(10)",
        "ALTER TABLE payments ADD COLUMN payment_method VARCHAR(20) DEFAULT 'manual_upi'",
        "ALTER TABLE payments ADD COLUMN payer_name VARCHAR(100)",
        "ALTER TABLE payments ADD COLUMN utr_ref VARCHAR(64)",
        "ALTER TABLE payments ADD COLUMN verified_at TIMESTAMP",
        "ALTER TABLE payments ALTER COLUMN razorpay_order_id DROP NOT NULL",
    ]
    for stmt in alter_statements:
        try:
            db.session.execute(text(stmt))
            db.session.commit()
        except Exception:
            db.session.rollback()

    # Backfill IDs for staff accounts created before employee_code was introduced.
    # Codes use immutable user primary keys, so removed IDs are never reassigned.
    try:
        legacy_staff = User.query.filter(
            User.role.in_(('COUNTER', 'INVENTORY')),
            User.employee_code.is_(None)
        ).all()
        for employee in legacy_staff:
            prefix = 'BILL' if employee.role == 'COUNTER' else 'INV'
            employee.employee_code = f'{prefix}-{employee.id}'
        if legacy_staff:
            db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception('Employee ID backfill failed')

def init_db():
    with app.app_context():
        db.create_all()
        ensure_columns()
        sa_email = os.getenv('SUPER_ADMIN_EMAIL', 'admin@rmind.in').strip().lower()
        sa_password = os.getenv('SUPER_ADMIN_PASSWORD', '').strip()
        if sa_password and not User.query.filter_by(email=sa_email).first():
            sa = User(
                name='Super Admin', email=sa_email, role='SUPER_ADMIN',
                gender='male', avatar_url=DEFAULT_AVATARS['male']
            )
            sa.set_password(sa_password)
            db.session.add(sa)
            db.session.commit()

init_db()

if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.getenv('PORT', 5000)))
