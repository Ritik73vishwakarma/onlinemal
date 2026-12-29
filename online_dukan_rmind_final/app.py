import os
os.environ.setdefault('SQLALCHEMY_NATIVE_HELPERS', '0')
os.environ.setdefault('DISABLE_SQLALCHEMY_CYTHON', '1')

import re
import hmac
import secrets
import hashlib
import math
import urllib.parse
from datetime import datetime, timedelta
from functools import wraps
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, jsonify, session,
    redirect, url_for, Response, flash
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from werkzeug.utils import secure_filename

try:
    import razorpay
except ImportError:
    razorpay = None

from models import db, Shop, User, Product, Customer, Sale, SaleItem, Coupon, Payment

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY') or secrets.token_hex(32)

raw_db_url = os.getenv('DATABASE_URL', 'sqlite:///online_dukaan.db')
if raw_db_url.startswith('postgres://'):
    raw_db_url = raw_db_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = raw_db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_pre_ping': True,   # Query se pehle check karega ki Render DB connection zinda hai ya nahi
    'pool_recycle': 240,     # Har 4 minute mein naya fresh connection banayega
    'pool_timeout': 30,
}
app.config['UPLOAD_FOLDER'] = os.path.join(app.root_path, 'static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 3 * 1024 * 1024  # 3 MB
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.getenv('FLASK_ENV', '').lower() == 'production' or os.getenv('SESSION_COOKIE_SECURE', '').lower() in ('1', 'true', 'yes')

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
csrf = CSRFProtect(app)
db.init_app(app)

# ===== RAZORPAY CONFIGURATION =====
RAZORPAY_KEY_ID = os.getenv('RAZORPAY_KEY_ID', '').strip()
RAZORPAY_KEY_SECRET = os.getenv('RAZORPAY_KEY_SECRET', '').strip()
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

def get_razorpay_client():
    if razorpay and RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET and not RAZORPAY_KEY_ID.startswith('rzp_test_XXXX'):
        return razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))
    return None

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
            if not user:
                if request.path.startswith('/api/'):
                    return jsonify({'error': 'Authentication required'}), 401
                return redirect(url_for('login'))
            if roles and user.role not in roles:
                if request.path.startswith('/api/'):
                    return jsonify({'error': 'Access denied'}), 403
                flash('Aapko is page ka access nahi hai.', 'error')
                return redirect(url_for('dashboard'))
            # Enforce 10-day trial / active subscription lock (allow billing, profile, logout & super admin)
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
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=(self)'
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
    }

@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash('Session expire ho gaya hai, please page refresh karke dobara try karein.', 'error')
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

@app.route('/privacy')
def privacy_policy():
    return render_template('privacy.html')

@app.route('/terms')
def terms_page():
    return render_template('terms.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        shop_name = request.form.get('shop_name', '').strip()
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        gender = request.form.get('gender', 'other').lower()
        if gender not in DEFAULT_AVATARS:
            gender = 'other'

        if not all([shop_name, name, email, password]):
            flash('Saari fields bharna zaroori hai.', 'error')
            return render_template('register.html'), 400
        if len(password) < 10:
            flash('Password kam se kam 10 characters ka hona chahiye.', 'error')
            return render_template('register.html'), 400
        if User.query.filter_by(email=email).first():
            flash('Yeh email pehle se registered hai. Login karein.', 'error')
            return render_template('register.html'), 409

        avatar_url = DEFAULT_AVATARS[gender]
        photo = request.files.get('photo')
        if photo and photo.filename:
            if not allowed_file(photo.filename):
                flash('Sirf PNG, JPG, JPEG, ya WEBP photo upload karein.', 'error')
                return render_template('register.html'), 400
            ext = photo.filename.rsplit('.', 1)[1].lower()
            safe_prefix = secure_filename(email.split('@')[0]) or 'owner'
            fname = f"owner_{int(datetime.utcnow().timestamp())}_{safe_prefix}.{ext}"
            photo.save(os.path.join(app.config['UPLOAD_FOLDER'], fname))
            avatar_url = f"/static/uploads/{fname}"

        try:
            shop = Shop(name=shop_name)
            db.session.add(shop)
            db.session.flush()
            user = User(
                shop_id=shop.id, name=name, email=email,
                role='OWNER', gender=gender, avatar_url=avatar_url
            )
            user.set_password(password)
            db.session.add(user)
            db.session.flush()
            shop.owner_id = user.id
            db.session.commit()
        except Exception as e:
            db.session.rollback()
            flash(f'Registration error: {str(e)}', 'error')
            return render_template('register.html'), 500

        session['user_id'] = user.id
        session['reg_slip_user_id'] = user.id
        flash('Registration successful! Aapka 10-day free trial shuru ho gaya hai.', 'success')
        return redirect(url_for('registration_slip'))

    return render_template('register.html')

@app.route('/registration-slip')
def registration_slip():
    uid = session.get('reg_slip_user_id') or session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    user = db.session.get(User, uid)
    if not user:
        return redirect(url_for('login'))
    # Only the logged-in user (or just-registered) can view their own slip
    if session.get('user_id') and int(session.get('user_id')) != int(user.id):
        return redirect(url_for('dashboard'))
    once_pwd = None
    shop = db.session.get(Shop, user.shop_id) if user.shop_id else None
    return render_template(
        'registration_slip.html',
        user=user,
        shop=shop,
        once_pwd=once_pwd,
        DEFAULT_AVATARS=DEFAULT_AVATARS,
    )

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            flash('Galat email ya password.', 'error')
            return render_template('login.html'), 401
        session['user_id'] = user.id
        if user.role == 'SUPER_ADMIN':
            return redirect(url_for('manage_coupons'))
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        flash('Self-service password reset abhi configured nahi hai. Staff apne Shop Owner se aur Owner Super Admin se sampark karein.', 'error')
        return redirect(url_for('login'))
    return render_template('forgot_password.html')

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

    # Weekly chart data (last 7 days)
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
def generate_upi_uri(user):
    # Server-side amount locking from real DB prices
    data = request.get_json() or {}
    items = data.get('items') or []
    try:
        discount_rupees = float(data.get('discount_rupees') or 0)
        if not math.isfinite(discount_rupees) or discount_rupees < 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid discount amount.'}), 400
    if not items:
        return jsonify({'error': 'Cart khali hai.'}), 400
    shop = db.session.get(Shop, user.shop_id)
    if not shop or not shop.upi_id:
        return jsonify({'error': 'Owner ne Settings me UPI ID set nahi kiya hai.'}), 400

    subtotal_paise = 0
    for it in items:
        pid = int(it.get('id', 0))
        qty = int(it.get('qty', 0))
        if qty <= 0:
            continue
        p = Product.query.filter_by(id=pid, shop_id=user.shop_id).first()
        if p:
            subtotal_paise += p.price_paise * qty

    gst_paise = int(round(subtotal_paise * ((shop.gst_percent or 0) / 100.0)))
    disc_paise = int(round(discount_rupees * 100))
    if disc_paise > subtotal_paise + gst_paise:
        return jsonify({'error': 'Discount bill amount se zyada nahi ho sakta.'}), 400
    total_paise = subtotal_paise + gst_paise - disc_paise
    if total_paise <= 0:
        return jsonify({'error': 'UPI QR ke liye bill amount zero nahi ho sakta.'}), 400
    amount_str = f"{total_paise / 100:.2f}"

    params = {
        'pa': shop.upi_id,
        'pn': shop.name,
        'am': amount_str,
        'cu': 'INR',
        'tn': f'Online Dukan Bill'
    }
    upi_uri = 'upi://pay?' + urllib.parse.urlencode(params)
    return jsonify({
        'upi_id': shop.upi_id,
        'amount_str': amount_str,
        'total_paise': total_paise,
        'upi_uri': upi_uri,
        'qr_url': f'https://api.qrserver.com/v1/create-qr-code/?size=200x200&data={urllib.parse.quote(upi_uri)}'
    })

@app.route('/api/pos/stock', methods=['GET'])
@login_required(roles=['OWNER', 'COUNTER'])
def pos_stock(user):
    """Lightweight stock snapshot for multi-counter live sync (no full product reload)."""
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
    # A static UPI QR and a user-entered UTR do not prove that money was received.
    # Do not create a Paid sale until a verified payment provider flow is integrated.
    #if payment_mode == 'UPI':
        #return jsonify({'error': 'UPI checkout abhi disabled hai: QR/UTR se payment verify nahi hota. Verified payment integration ke baad enable hoga. Filhaal CASH ya UDHAAR use karein.'}), 409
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

    # Normalize requested quantities (merge same product lines)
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
        # Row-level lock (sorted ids) so two counters cannot oversell the same unit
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
        if discount_rupees < 0 or cash_received_rupees < 0:
            db.session.rollback()
            return jsonify({'error': 'Amount negative nahi ho sakta.'}), 400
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
            status='Pending' if payment_mode == 'UDHAAR' else 'Paid'
        )
        db.session.add(sale)
        db.session.flush()

        stock_updates = {}
        for p, qty, line_total in verified_items:
            p.stock -= qty  # atomic under with_for_update lock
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
            ext = photo.filename.rsplit('.', 1)[1].lower()
            safe_prefix = secure_filename(name[:40]) or 'product'
            fname = f"prod_{int(datetime.utcnow().timestamp())}_{safe_prefix}.{ext}"
            save_path = os.path.join(app.config['UPLOAD_FOLDER'], fname)
            if not os.path.abspath(save_path).startswith(os.path.abspath(app.config['UPLOAD_FOLDER'])):
                flash('Invalid file path.', 'error')
                return redirect(url_for('inventory_page'))
            photo.save(save_path)
            image_url = f"/static/uploads/{fname}"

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
@login_required(roles=['OWNER'])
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
        if action == 'reset_pw':
            sid = int(request.form.get('staff_id', 0))
            new_pw = request.form.get('new_password', '')
            st = User.query.filter_by(id=sid, shop_id=user.shop_id).first()
            if st and st.role != 'OWNER' and len(new_pw) >= 6:
                st.set_password(new_pw)
                db.session.commit()
                flash(f'{st.name} ka password reset ho gaya.', 'success')
            else:
                flash('Password kam se kam 6 characters ka hona chahiye.', 'error')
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
        elif name and email and len(password) >= 6:
            st = User(
                shop_id=user.shop_id, name=name, email=email,
                role=role, gender=gender, avatar_url=DEFAULT_AVATARS[gender]
            )
            st.set_password(password)
            db.session.add(st)
            db.session.commit()
            flash('Staff account ban gaya.', 'success')
        return redirect(url_for('staff_page'))
    staff_list = User.query.filter(User.shop_id == user.shop_id, User.role != 'OWNER').all()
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
            ext = photo.filename.rsplit('.', 1)[1].lower()
            fname = secure_filename(f"user_{user.id}_{int(datetime.utcnow().timestamp())}.{ext}")
            photo.save(os.path.join(app.config['UPLOAD_FOLDER'], fname))
            user.avatar_url = f"/static/uploads/{fname}"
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
    return render_template('settings.html', user=user, shop=shop, days_left=days_left, razorpay_key=RAZORPAY_KEY_ID)

# ===== RAZORPAY SUBSCRIPTION & COUPON API =====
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

@app.route('/api/subscription/create-order', methods=['POST'])
@login_required(roles=['OWNER'])
def create_subscription_order(user):
    data = request.get_json() or {}
    plan_id = data.get('plan_id')
    coupon_code = (data.get('coupon_code') or '').strip().upper()
    if plan_id not in PLANS:
        return jsonify({'error': 'Invalid plan'}), 400
    amount_paise = PLANS[plan_id]['amount_paise']
    applied_coupon = None
    if coupon_code:
        coupon = Coupon.query.filter_by(code=coupon_code, is_active=True).first()
        if not coupon or coupon.used_count >= coupon.max_uses or (coupon.expires_at and coupon.expires_at <= datetime.utcnow()):
            return jsonify({'error': 'Invalid ya expired coupon code'}), 400
        discount = int(amount_paise * (coupon.discount_percent / 100))
        amount_paise = max(100, amount_paise - discount)
        applied_coupon = coupon.code

    client = get_razorpay_client()
    if not client:
        return jsonify({'error': 'Razorpay API keys abhi set nahi hain. .env ya Render Environment me RAZORPAY_KEY_ID aur RAZORPAY_KEY_SECRET lagayein.'}), 503

    order = client.order.create({'amount': amount_paise, 'currency': 'INR', 'payment_capture': 1})
    db.session.add(Payment(
        shop_id=user.shop_id, razorpay_order_id=order['id'],
        plan_id=plan_id, amount_paise=amount_paise,
        coupon_code=applied_coupon, status='created'
    ))
    db.session.commit()
    return jsonify({'order_id': order['id'], 'amount': amount_paise, 'currency': 'INR', 'key_id': RAZORPAY_KEY_ID, 'applied_coupon': applied_coupon})

@app.route('/api/subscription/verify', methods=['POST'])
@login_required(roles=['OWNER'])
def verify_subscription(user):
    data = request.get_json() or {}
    order_id = data.get('razorpay_order_id', '')
    payment_id = data.get('razorpay_payment_id', '')
    signature = data.get('razorpay_signature', '')
    body = f"{order_id}|{payment_id}".encode()
    expected = hmac.new(RAZORPAY_KEY_SECRET.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return jsonify({'error': 'Payment signature verification failed'}), 400

    payment = Payment.query.filter_by(razorpay_order_id=order_id, shop_id=user.shop_id).first()
    if not payment:
        return jsonify({'error': 'Order not found'}), 404
    if payment.status == 'paid':
        shop_existing = db.session.get(Shop, user.shop_id)
        return jsonify({
            'ok': True,
            'already_processed': True,
            'active_until': shop_existing.subscription_active_until.isoformat() if (shop_existing and shop_existing.subscription_active_until) else None
        })
    payment.razorpay_payment_id = payment_id
    payment.status = 'paid'

    shop = db.session.get(Shop, user.shop_id)
    now = datetime.utcnow()
    base_date = shop.subscription_active_until if (shop.subscription_active_until and shop.subscription_active_until > now) else now
    shop.subscription_active_until = base_date + timedelta(days=PLANS[payment.plan_id]['days'])
    shop.plan_type = payment.plan_id
    if payment.coupon_code:
        c = Coupon.query.filter_by(code=payment.coupon_code).first()
        if c:
            c.used_count += 1
    db.session.commit()
    return jsonify({'ok': True, 'active_until': shop.subscription_active_until.isoformat()})

# ===== PRIVATE SUPER ADMIN PAGE =====
@app.route('/super-admin/coupons', methods=['GET', 'POST'])
@login_required(roles=['SUPER_ADMIN'])
def manage_coupons(user):
    if request.method == 'POST':
        action = request.form.get('action', 'create')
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
    return render_template('super_admin_coupons.html', user=user, coupons=coupons, owners=owners)

def init_db():
    with app.app_context():
        db.create_all()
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
