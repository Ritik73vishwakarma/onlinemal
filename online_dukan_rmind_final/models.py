from datetime import datetime, timedelta
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class Shop(db.Model):
    __tablename__ = 'shops'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    address = db.Column(db.String(240), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    district = db.Column(db.String(100), nullable=True)
    state = db.Column(db.String(100), nullable=True)
    pincode = db.Column(db.String(10), nullable=True)
    owner_id = db.Column(db.Integer, nullable=True)
    upi_id = db.Column(db.String(120), default='')  # Only OWNER can edit
    gst_percent = db.Column(db.Float, default=0.0)
    trial_ends_at = db.Column(db.DateTime, default=lambda: datetime.utcnow() + timedelta(days=10))
    plan_type = db.Column(db.String(20), default='trial')  # trial, monthly_199, semi_499
    subscription_active_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def has_active_access(self):
        now = datetime.utcnow()
        if self.subscription_active_until and self.subscription_active_until > now:
            return True
        if self.trial_ends_at and self.trial_ends_at > now:
            return True
        return False

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey('shops.id'), nullable=True, index=True)
    employee_code = db.Column(db.String(24), nullable=True, index=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    name = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(20), nullable=True)  # Registration mobile number
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default='OWNER')  # SUPER_ADMIN, OWNER, COUNTER, INVENTORY
    gender = db.Column(db.String(15), default='other')  # male, female, other
    avatar_url = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

class Product(db.Model):
    __tablename__ = 'products'
    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey('shops.id'), nullable=False, index=True)
    name = db.Column(db.String(140), nullable=False)
    category = db.Column(db.String(60), default='General')
    barcode = db.Column(db.String(64), nullable=True)
    price_paise = db.Column(db.Integer, nullable=False, default=0)
    cost_paise = db.Column(db.Integer, nullable=False, default=0)
    stock = db.Column(db.Integer, nullable=False, default=0)
    low_stock_limit = db.Column(db.Integer, nullable=False, default=5)
    image_url = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Customer(db.Model):
    __tablename__ = 'customers'
    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey('shops.id'), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(20), nullable=True)
    udhaar_paise = db.Column(db.Integer, default=0)
    reward_points = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Sale(db.Model):
    __tablename__ = 'sales'
    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey('shops.id'), nullable=False, index=True)
    created_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    customer_id = db.Column(db.Integer, db.ForeignKey('customers.id'), nullable=True)
    customer_name = db.Column(db.String(100), default='Walk-in Customer')
    customer_phone = db.Column(db.String(20), nullable=True)
    payment_mode = db.Column(db.String(20), default='CASH')  # CASH, UPI, UDHAAR
    utr_ref = db.Column(db.String(64), nullable=True)
    subtotal_paise = db.Column(db.Integer, default=0)
    discount_paise = db.Column(db.Integer, default=0)
    total_paise = db.Column(db.Integer, nullable=False, default=0)
    profit_paise = db.Column(db.Integer, default=0)
    cash_received_paise = db.Column(db.Integer, default=0)
    change_returned_paise = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default='Paid')  # Paid, Pending
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class SaleItem(db.Model):
    __tablename__ = 'sale_items'
    id = db.Column(db.Integer, primary_key=True)
    sale_id = db.Column(db.Integer, db.ForeignKey('sales.id'), nullable=False, index=True)
    product_id = db.Column(db.Integer, db.ForeignKey('products.id'), nullable=False)
    product_name = db.Column(db.String(140), nullable=False)
    qty = db.Column(db.Integer, nullable=False)
    price_paise = db.Column(db.Integer, nullable=False)
    line_total_paise = db.Column(db.Integer, nullable=False)

class Coupon(db.Model):
    __tablename__ = 'coupons'
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(32), unique=True, nullable=False, index=True)
    discount_percent = db.Column(db.Integer, nullable=False, default=10)
    is_active = db.Column(db.Boolean, default=True)
    max_uses = db.Column(db.Integer, default=100)
    used_count = db.Column(db.Integer, default=0)
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Payment(db.Model):
    __tablename__ = 'payments'
    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey('shops.id'), nullable=False, index=True)
    payment_method = db.Column(db.String(20), default='manual')  # manual platform subscription approval
    utr_ref = db.Column(db.String(64), nullable=True, index=True)
    payer_name = db.Column(db.String(120), nullable=True)
    plan_id = db.Column(db.String(20), nullable=False)  # monthly_199 / semi_499
    amount_paise = db.Column(db.Integer, nullable=False)
    coupon_code = db.Column(db.String(32), nullable=True)
    status = db.Column(db.String(20), default='pending')  # pending, approved, rejected, created, paid, failed
    verified_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class PasswordResetOTP(db.Model):
    __tablename__ = 'password_reset_otps'
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), nullable=False, index=True)
    otp_code = db.Column(db.String(6), nullable=False)
    purpose = db.Column(db.String(20), nullable=False, default='registration', index=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_used = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class LoginAttempt(db.Model):
    __tablename__ = 'login_attempts'
    id = db.Column(db.Integer, primary_key=True)
    attempt_key = db.Column(db.String(64), unique=True, nullable=False, index=True)
    attempt_count = db.Column(db.Integer, nullable=False, default=0)
    window_started_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class PlatformSetting(db.Model):
    __tablename__ = 'platform_settings'
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(64), unique=True, nullable=False)
    value = db.Column(db.String(255), nullable=False, default='')
