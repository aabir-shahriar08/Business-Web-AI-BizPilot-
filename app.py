import os, re, sqlite3, secrets, hmac, tempfile, io
from datetime import date, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, send_file, after_this_request
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from uuid import uuid4
from PIL import Image, UnidentifiedImageError
from dotenv import load_dotenv
import requests
import qrcode

load_dotenv()
app = Flask(__name__)

# Never use a known, hard-coded production secret. Generate a temporary one for
# local development if the owner has not configured FLASK_SECRET_KEY.
_configured_secret = os.getenv("FLASK_SECRET_KEY", "").strip()
if _configured_secret and "replace" not in _configured_secret.lower() and "placeholder" not in _configured_secret.lower():
    app.secret_key = _configured_secret
else:
    app.secret_key = secrets.token_hex(32)
    print("WARNING: FLASK_SECRET_KEY is not configured. Sessions will reset when the app restarts.")

app.config.update(
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0").strip() == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
)

@app.before_request
def protect_post_requests():
    # CSRF protection for every state-changing POST form.
    if request.method == "POST":
        supplied = request.form.get("csrf_token", "")
        expected = session.get("_csrf_token", "")
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            abort(400, description="CSRF validation failed. Refresh the page and try again.")

@app.context_processor
def inject_csrf_token():
    def csrf_token():
        token = session.get("_csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["_csrf_token"] = token
        return token
    return {"csrf_token": csrf_token}

@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response

@app.context_processor
def inject_navigation_user():
    user = None
    if session.get("uid"):
        try:
            with conn() as c:
                user = c.execute("SELECT business_name, logo_url FROM users WHERE id=?", (session["uid"],)).fetchone()
        except Exception:
            user = None
    return {"nav_user": user}
ALLOWED_LOGO_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}
UPLOAD_DIR = os.path.join(app.root_path, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
DB = os.path.join(os.path.dirname(__file__), "bizpilot.db")
STATUSES = ["Pending", "Confirmed", "Processing", "Shipped", "Delivered", "Cancelled"]

def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def slugify(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "my-store"

def init_db():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,business_name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,store_slug TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,name TEXT NOT NULL,price REAL NOT NULL,stock INTEGER NOT NULL,description TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,product_id INTEGER,product_name TEXT NOT NULL,quantity INTEGER NOT NULL,total REAL NOT NULL,status TEXT DEFAULT 'Pending',customer_name TEXT DEFAULT '',customer_phone TEXT DEFAULT '',customer_address TEXT DEFAULT '',source TEXT DEFAULT 'Dashboard',created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,title TEXT NOT NULL,amount REAL NOT NULL,expense_date TEXT NOT NULL,notes TEXT DEFAULT '',created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
        """)
        migrations = [
            ("users","store_slug","TEXT"), ("users","owner_name","TEXT DEFAULT ''"),
            ("users","owner_phone","TEXT DEFAULT ''"), ("users","business_address","TEXT DEFAULT ''"),
            ("users","store_description","TEXT DEFAULT ''"), ("users","logo_url","TEXT DEFAULT ''"),
            ("users","notify_new_order","INTEGER DEFAULT 1"),
            ("products","description","TEXT DEFAULT ''"), ("products","category","TEXT DEFAULT 'General'"),
            ("orders","order_ref","TEXT DEFAULT ''"),
            ("orders","customer_name","TEXT DEFAULT ''"), ("orders","customer_phone","TEXT DEFAULT ''"),
            ("orders","customer_address","TEXT DEFAULT ''"), ("orders","source","TEXT DEFAULT 'Dashboard'"),
            ("products","cost_price","REAL"), ("orders","unit_cost","REAL")
        ]
        for table, col, definition in migrations:
            cols = {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}
            if col not in cols:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {definition}")
        for u in c.execute("SELECT id,business_name FROM users WHERE store_slug IS NULL OR store_slug=''").fetchall():
            base = slugify(u["business_name"]); s = base; n = 2
            while c.execute("SELECT 1 FROM users WHERE store_slug=? AND id<>?", (s,u["id"])).fetchone():
                s = f"{base}-{n}"; n += 1
            c.execute("UPDATE users SET store_slug=? WHERE id=?", (s,u["id"]))

def auth(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("uid"): return redirect(url_for("login"))
        return f(*a, **k)
    return w

@app.route("/")
def home():
    return redirect(url_for("dashboard") if session.get("uid") else url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        b=request.form.get("business_name","").strip(); e=request.form.get("email","").strip().lower(); p=request.form.get("password","")
        if not b or not e or len(p)<6: flash("সব তথ্য দিন; Password কমপক্ষে ৬ অক্ষর।","error")
        else:
            try:
                with conn() as c:
                    base=slugify(b); s=base; n=2
                    while c.execute("SELECT 1 FROM users WHERE store_slug=?", (s,)).fetchone(): s=f"{base}-{n}"; n+=1
                    c.execute("INSERT INTO users(business_name,email,password_hash,store_slug) VALUES(?,?,?,?)",(b,e,generate_password_hash(p),s))
                flash("Account তৈরি হয়েছে। Login করুন।","success"); return redirect(url_for("login"))
            except sqlite3.IntegrityError: flash("এই Email আগে ব্যবহৃত হয়েছে।","error")
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        with conn() as c: u=c.execute("SELECT * FROM users WHERE email=?", (request.form.get("email","").strip().lower(),)).fetchone()
        if u and check_password_hash(u["password_hash"], request.form.get("password","")):
            session.clear(); session.permanent = True; session["uid"]=u["id"]; session["business"]=u["business_name"]
            return redirect(url_for("dashboard"))
        flash("Email অথবা Password ভুল।","error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@auth
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/dashboard")
@auth
def dashboard():
    uid=session["uid"]
    with conn() as c:
        u=c.execute("SELECT store_slug FROM users WHERE id=?", (uid,)).fetchone()
        products=c.execute("SELECT * FROM products WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
        orders=c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
        stats=c.execute("""SELECT COUNT(*) total_orders,
            COALESCE(SUM(CASE WHEN status='Delivered' THEN total ELSE 0 END),0) delivered_sales,
            SUM(CASE WHEN status='Pending' THEN 1 ELSE 0 END) pending_orders
            FROM orders WHERE user_id=?""", (uid,)).fetchone()
        low_stock=c.execute("SELECT * FROM products WHERE user_id=? AND stock<=5 ORDER BY stock ASC", (uid,)).fetchall()
        recent=c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC LIMIT 5", (uid,)).fetchall()
    public_base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if public_base:
        store_url = f"{public_base}/store/{u['store_slug']}"
    else:
        store_url = url_for("store", slug=u["store_slug"], _external=True)
    return render_template("dashboard.html", slug=u["store_slug"], store_url=store_url,
                           products=products, orders=orders, stats=stats,
                           low_stock=low_stock, recent=recent)

@app.route("/settings", methods=["GET", "POST"])
@auth
def settings():
    uid = session["uid"]
    if request.method == "POST":
        business_name = request.form.get("business_name", "").strip()
        owner_name = request.form.get("owner_name", "").strip()
        owner_phone = request.form.get("owner_phone", "").strip()
        business_address = request.form.get("business_address", "").strip()
        store_description = request.form.get("store_description", "").strip()
        logo_url = request.form.get("logo_url", "").strip()
        notify_new_order = 1 if request.form.get("notify_new_order") == "on" else 0
        upload = request.files.get("logo_file")
        clear_logo = request.form.get("clear_logo") == "on"
        with conn() as c:
            current = c.execute("SELECT logo_url FROM users WHERE id=?", (uid,)).fetchone()
        old_logo = current["logo_url"] if current else ""
        valid = True

        if not business_name:
            flash("Business Name ফাঁকা রাখা যাবে না।", "error"); valid = False
        elif len(business_name) > 100 or len(owner_name) > 100 or len(owner_phone) > 30 or len(business_address) > 300 or len(store_description) > 500 or len(logo_url) > 500:
            flash("কোনো একটি তথ্য নির্ধারিত সীমার চেয়ে বড় হয়েছে।", "error"); valid = False

        has_upload = bool(upload and upload.filename)
        if valid and has_upload:
            ext = upload.filename.rsplit(".", 1)[-1].lower() if "." in upload.filename else ""
            if ext not in ALLOWED_LOGO_EXTENSIONS:
                flash("Logo হিসেবে PNG, JPG, JPEG, WEBP অথবা GIF ফাইল দিন।", "error"); valid = False
            else:
                try:
                    upload.stream.seek(0)
                    with Image.open(upload.stream) as img:
                        img.verify()
                    upload.stream.seek(0)
                    with Image.open(upload.stream) as img:
                        if img.width > 3000 or img.height > 3000 or img.width * img.height > 4_000_000:
                            raise ValueError("Image dimensions are too large")
                        # Re-encode to a safe, normalized WebP image.
                        normalized = img.convert("RGBA" if "A" in img.getbands() else "RGB")
                        upload.stream.seek(0)
                        safe_logo = normalized.copy()
                except (UnidentifiedImageError, OSError, ValueError):
                    flash("ফাইলটি বৈধ Image নয় অথবা Image-এর আকার বেশি।", "error"); valid = False
        elif valid and clear_logo:
            logo_url = ""
        elif valid and not logo_url:
            # Keep the current logo when the optional URL field is left blank.
            logo_url = old_logo
        elif valid and logo_url and not logo_url.startswith(("https://", "/static/uploads/")):
            flash("Logo URL অবশ্যই https:// দিয়ে শুরু হতে হবে।", "error"); valid = False

        if valid:
            if has_upload:
                filename = f"{uuid4().hex}.webp"
                os.makedirs(UPLOAD_DIR, exist_ok=True)
                safe_logo.save(os.path.join(UPLOAD_DIR, filename), format="WEBP", quality=88, method=6)
                logo_url = url_for("static", filename=f"uploads/{filename}")
            with conn() as c:
                c.execute("""UPDATE users SET business_name=?, owner_name=?, owner_phone=?, business_address=?,
                    store_description=?, logo_url=?, notify_new_order=? WHERE id=?""",
                    (business_name, owner_name, owner_phone, business_address, store_description, logo_url, notify_new_order, uid))
            session["business"] = business_name
            if old_logo.startswith("/static/uploads/") and old_logo != logo_url:
                old_path = os.path.abspath(os.path.join(app.root_path, old_logo.lstrip("/")))
                upload_root = os.path.abspath(UPLOAD_DIR)
                if old_path.startswith(upload_root + os.sep) and os.path.isfile(old_path):
                    try: os.remove(old_path)
                    except OSError: pass
            flash("Business Settings সফলভাবে Save হয়েছে।", "success")
            return redirect(url_for("settings"))

    with conn() as c:
        user = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return render_template("settings.html", user=user)


@app.route("/products", methods=["GET","POST"])
@auth
def products():
    if request.method == "POST":
        try:
            name=request.form["name"].strip(); price=float(request.form["price"]); cost_price=float(request.form.get("cost_price", "0")); stock=int(request.form["stock"]); desc=request.form.get("description","").strip(); category=request.form.get("category", "General").strip() or "General"
            if not name or price<0 or cost_price<0 or stock<0 or len(category)>60: raise ValueError()
            with conn() as c: c.execute("INSERT INTO products(user_id,name,price,stock,description,cost_price,category) VALUES(?,?,?,?,?,?,?)",(session["uid"],name,price,stock,desc,cost_price,category))
            flash("Product যোগ হয়েছে।","success")
        except (ValueError,KeyError): flash("সঠিক Product তথ্য দিন।","error")
        return redirect(url_for("products"))
    with conn() as c: rows=c.execute("SELECT * FROM products WHERE user_id=? ORDER BY id DESC",(session["uid"],)).fetchall()
    return render_template("products.html", products=rows)

@app.route("/orders", methods=["GET","POST"])
@auth
def orders():
    uid=session["uid"]
    if request.method == "POST":
        try:
            pid=int(request.form["product_id"]); qty=int(request.form["quantity"])
            with conn() as c:
                p=c.execute("SELECT * FROM products WHERE id=? AND user_id=?", (pid,uid)).fetchone()
                if not p or qty<1 or p["stock"]<qty: raise ValueError()
                c.execute("UPDATE products SET stock=stock-? WHERE id=?", (qty,pid))
                c.execute("INSERT INTO orders(user_id,product_id,product_name,quantity,total,unit_cost,source) VALUES(?,?,?,?,?,?,'Dashboard')",(uid,pid,p["name"],qty,p["price"]*qty,p["cost_price"]))
            flash("Order তৈরি হয়েছে।","success")
        except (ValueError,KeyError): flash("Product/Stock/Quantity পরীক্ষা করুন।","error")
        return redirect(url_for("orders"))
    with conn() as c:
        ps=c.execute("SELECT * FROM products WHERE user_id=? AND stock>0",(uid,)).fetchall()
        os_=c.execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC",(uid,)).fetchall()
    return render_template("orders.html", products=ps, orders=os_, statuses=STATUSES)

@app.route("/orders/<int:oid>/status", methods=["POST"])
@auth
def status(oid):
    s=request.form.get("status","")
    if s not in STATUSES:
        flash("Invalid order status.","error")
    else:
        with conn() as c:
            cur=c.execute("UPDATE orders SET status=? WHERE id=? AND user_id=?", (s,oid,session["uid"]))
            if cur.rowcount: flash("Order status সফলভাবে Save হয়েছে।","success")
            else: flash("Order পাওয়া যায়নি।","error")
    return redirect(url_for("orders"))


@app.route("/customers")
@auth
def customers():
    q=request.args.get("q", "").strip()
    with conn() as c:
        rows=c.execute("""SELECT customer_name, customer_phone, customer_address,
            COUNT(*) AS order_count, COALESCE(SUM(total),0) AS total_value,
            MAX(created_at) AS last_order
            FROM orders WHERE user_id=? AND customer_phone<>''
            AND (customer_name LIKE ? OR customer_phone LIKE ?)
            GROUP BY customer_phone, customer_name, customer_address
            ORDER BY last_order DESC""", (session["uid"], f"%{q}%", f"%{q}%")).fetchall()
    return render_template("customers.html", customers=rows, q=q)

@app.route("/customers/<path:phone>")
@auth
def customer_detail(phone):
    with conn() as c:
        rows=c.execute("SELECT * FROM orders WHERE user_id=? AND customer_phone=? ORDER BY id DESC", (session["uid"], phone)).fetchall()
    if not rows: abort(404)
    first=rows[0]
    total=sum(float(r["total"] or 0) for r in rows)
    return render_template("customer_detail.html", customer=first, orders=rows, total=total)


@app.route("/products/<int:pid>/cost", methods=["POST"])
@auth
def update_product_cost(pid):
    try:
        cost = float(request.form.get("cost_price", ""))
        if cost < 0: raise ValueError()
        with conn() as c:
            cur = c.execute("UPDATE products SET cost_price=? WHERE id=? AND user_id=?", (cost, pid, session["uid"]))
        flash("Product cost price আপডেট হয়েছে।" if cur.rowcount else "Product পাওয়া যায়নি।", "success" if cur.rowcount else "error")
    except ValueError:
        flash("সঠিক Cost Price দিন।", "error")
    return redirect(url_for("products"))


@app.route("/reports")
@auth
def reports():
    period = request.args.get("period", "month")
    today = date.today()
    if period == "today":
        start, label = today, "আজকের"
    elif period == "week":
        start, label = today - timedelta(days=6), "গত ৭ দিনের"
    else:
        period, start, label = "month", today.replace(day=1), "এই মাসের"
    start_s, end_s = start.isoformat(), (today + timedelta(days=1)).isoformat()
    uid = session["uid"]
    with conn() as c:
        sales = c.execute("""SELECT COALESCE(SUM(total),0) revenue,
            COALESCE(SUM(CASE WHEN unit_cost IS NOT NULL THEN unit_cost*quantity ELSE 0 END),0) known_cogs,
            COALESCE(SUM(CASE WHEN unit_cost IS NULL THEN 1 ELSE 0 END),0) unknown_cost_orders,
            COUNT(*) order_count FROM orders WHERE user_id=? AND status='Delivered'
            AND date(created_at)>=date(?) AND date(created_at)<date(?)""",
            (uid, start_s, end_s)).fetchone()
        exp = c.execute("SELECT COALESCE(SUM(amount),0) total FROM expenses WHERE user_id=? AND date(expense_date)>=date(?) AND date(expense_date)<date(?)",
                        (uid, start_s, end_s)).fetchone()
        best = c.execute("""SELECT product_name, SUM(quantity) qty, SUM(total) revenue
            FROM orders WHERE user_id=? AND status='Delivered'
            AND date(created_at)>=date(?) AND date(created_at)<date(?)
            GROUP BY product_name ORDER BY qty DESC LIMIT 5""", (uid, start_s, end_s)).fetchall()
        recent_expenses = c.execute("SELECT * FROM expenses WHERE user_id=? ORDER BY expense_date DESC,id DESC LIMIT 10", (uid,)).fetchall()
        recent_days = c.execute("""SELECT date(created_at) day, SUM(total) revenue FROM orders
            WHERE user_id=? AND status='Delivered' AND date(created_at)>=date(?) AND date(created_at)<date(?)
            GROUP BY date(created_at) ORDER BY day""", (uid, start_s, end_s)).fetchall()
    revenue, cogs, expenses = float(sales["revenue"] or 0), float(sales["known_cogs"] or 0), float(exp["total"] or 0)
    profit = revenue - cogs - expenses
    max_rev = max([float(r["revenue"] or 0) for r in recent_days] + [1])
    chart = [{"day": r["day"], "revenue": float(r["revenue"] or 0),
              "width": round(float(r["revenue"] or 0) / max_rev * 100)} for r in recent_days]
    return render_template("reports.html", period=period, label=label, start=start_s, today_s=today.isoformat(),
        revenue=revenue, cogs=cogs, expenses=expenses, profit=profit, sales=sales,
        best=best, recent_expenses=recent_expenses, chart=chart)


@app.route("/expenses", methods=["POST"])
@auth
def add_expense():
    title, notes = request.form.get("title", "").strip(), request.form.get("notes", "").strip()
    expense_date = request.form.get("expense_date", "").strip()
    try:
        amount = float(request.form.get("amount", ""))
        date.fromisoformat(expense_date)
        if not title or amount <= 0: raise ValueError()
        with conn() as c:
            c.execute("INSERT INTO expenses(user_id,title,amount,expense_date,notes) VALUES(?,?,?,?,?)",
                      (session["uid"], title, amount, expense_date, notes))
        flash("Expense যোগ হয়েছে।", "success")
    except (ValueError, TypeError):
        flash("Expense-এর নাম, সঠিক তারিখ ও ০-এর বেশি Amount দিন।", "error")
    return redirect(url_for("reports"))


@app.route("/backup")
@auth
def download_backup():
    # SQLite's backup API produces a consistent snapshot while the app is running.
    fd, backup_path = tempfile.mkstemp(prefix="bizpilot_backup_", suffix=".db")
    os.close(fd)
    try:
        with conn() as source:
            target = sqlite3.connect(backup_path)
            try:
                source.backup(target)
            finally:
                target.close()
        @after_this_request
        def remove_backup(response):
            try:
                os.remove(backup_path)
            except OSError:
                pass
            return response
        return send_file(backup_path, as_attachment=True,
                         download_name="bizpilot_backup.db",
                         mimetype="application/x-sqlite3")
    except Exception:
        try:
            os.remove(backup_path)
        except OSError:
            pass
        raise

@app.route("/assistant", methods=["GET","POST"])
@auth
def assistant():
    answer=None
    if request.method=="POST":
        question=request.form.get("question","").strip()
        api_key=os.getenv("GEMINI_API_KEY","").strip()
        model=os.getenv("GEMINI_MODEL","gemini-2.5-flash").strip()
        if not question:
            flash("প্রথমে প্রশ্ন লিখুন।","error")
        elif not api_key or api_key=="your-existing-key-here":
            flash("GEMINI_API_KEY .env ফাইলে যোগ করে Server Restart করুন।","error")
        else:
            try:
                with conn() as c:
                    uid=session["uid"]
                    p=c.execute("SELECT COUNT(*) n, COALESCE(SUM(stock),0) stock FROM products WHERE user_id=?",(uid,)).fetchone()
                    o=c.execute("SELECT COUNT(*) n, COALESCE(SUM(CASE WHEN status='Delivered' THEN total ELSE 0 END),0) sales FROM orders WHERE user_id=?",(uid,)).fetchone()
                prompt=f"""You are BizPilot, a helpful business assistant for a small business in Bangladesh. Reply in simple Bangla unless user asks otherwise. Business context: {session.get('business','')}. Products: {p['n']}, stock units: {p['stock']}, total orders: {o['n']}, delivered sales: BDT {o['sales']:.2f}. Answer the owner's question with practical, honest advice. Do not invent unavailable business data.\n\nOwner's question: {question}"""
                url=f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                r=requests.post(url, headers={"x-goog-api-key": api_key, "Content-Type": "application/json"}, json={"contents":[{"parts":[{"text":prompt}]}]}, timeout=45)
                if not r.ok:
                    try:
                        err=r.json().get("error", {})
                        msg=err.get("message", "Unknown API error")
                    except ValueError:
                        msg=(r.text or "Empty response")[:250]
                    flash(f"Gemini API Error (HTTP {r.status_code}): {msg}", "error")
                else:
                    data=r.json()
                    answer=data["candidates"][0]["content"]["parts"][0]["text"]
            except requests.Timeout:
                flash("Gemini API timeout: Internet/VPN/Firewall পরীক্ষা করে আবার চেষ্টা করো।", "error")
            except requests.RequestException as e:
                flash(f"Network error: {str(e)[:220]}", "error")
            except (KeyError,IndexError,ValueError):
                flash("AI উত্তর পাওয়া যায়নি। Gemini API response-এ candidate নেই; prompt safety বা model response পরীক্ষা করো।", "error")
    return render_template("assistant.html", answer=answer)

def _store_owner(slug):
    with conn() as c:
        owner = c.execute("SELECT id,business_name,store_slug,store_description,logo_url,business_address,owner_phone FROM users WHERE store_slug=?", (slug,)).fetchone()
    if not owner:
        abort(404)
    return owner

def _cart_for(slug):
    carts = session.get("store_carts", {})
    return carts.get(slug, {}) if isinstance(carts, dict) else {}

def _save_cart(slug, cart):
    carts = session.get("store_carts", {})
    if not isinstance(carts, dict):
        carts = {}
    if cart:
        carts[slug] = cart
    else:
        carts.pop(slug, None)
    session["store_carts"] = carts
    session.modified = True

@app.route("/store/<slug>/qr.png")
@auth
def store_qr(slug):
    # Only the logged-in owner of this store can retrieve its dashboard QR image.
    with conn() as c:
        owner = c.execute("SELECT store_slug FROM users WHERE id=? AND store_slug=?",
                          (session["uid"], slug)).fetchone()
    if not owner:
        abort(404)
    public_base = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    target_url = (f"{public_base}/store/{slug}" if public_base
                  else url_for("store", slug=slug, _external=True))
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M,
                       box_size=8, border=3)
    qr.add_data(target_url)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white")
    output = io.BytesIO()
    image.save(output, format="PNG")
    output.seek(0)
    return send_file(output, mimetype="image/png", download_name=f"{slug}-store-qr.png")


@app.route("/store/<slug>")
def store(slug):
    owner = _store_owner(slug)
    q = request.args.get("q", "").strip()[:80]
    category = request.args.get("category", "").strip()[:60]
    with conn() as c:
        categories = c.execute("SELECT DISTINCT COALESCE(NULLIF(category,''),'General') category FROM products WHERE user_id=? AND stock>0 ORDER BY category", (owner["id"],)).fetchall()
        sql = "SELECT * FROM products WHERE user_id=? AND stock>0"
        args = [owner["id"]]
        if q:
            sql += " AND (name LIKE ? OR description LIKE ?)"
            args.extend([f"%{q}%", f"%{q}%"])
        if category:
            sql += " AND category=?"
            args.append(category)
        sql += " ORDER BY id DESC"
        products = c.execute(sql, args).fetchall()
    cart_count = sum(int(v) for v in _cart_for(slug).values())
    return render_template("customer_store.html", owner=owner, products=products, categories=categories,
                           q=q, selected_category=category, cart_count=cart_count)

@app.route("/store/<slug>/product/<int:pid>")
def store_product(slug, pid):
    owner = _store_owner(slug)
    with conn() as c:
        product = c.execute("SELECT * FROM products WHERE id=? AND user_id=? AND stock>0", (pid, owner["id"])).fetchone()
    if not product:
        abort(404)
    return render_template("customer_product.html", owner=owner, product=product,
                           cart_count=sum(int(v) for v in _cart_for(slug).values()))

@app.route("/store/<slug>/cart/add", methods=["POST"])
def cart_add(slug):
    owner = _store_owner(slug)
    try:
        pid = int(request.form.get("product_id", ""))
        qty = int(request.form.get("quantity", "1"))
        if qty < 1 or qty > 99:
            raise ValueError()
    except ValueError:
        flash("সঠিক Quantity নির্বাচন করুন।", "error")
        return redirect(url_for("store", slug=slug))
    with conn() as c:
        product = c.execute("SELECT id,stock FROM products WHERE id=? AND user_id=?", (pid, owner["id"])).fetchone()
    if not product or product["stock"] < qty:
        flash("এই Product-এর পর্যাপ্ত Stock নেই।", "error")
        return redirect(url_for("store", slug=slug))
    cart = _cart_for(slug)
    cart[str(pid)] = min(int(cart.get(str(pid), 0)) + qty, int(product["stock"]))
    _save_cart(slug, cart)
    flash("Product Cart-এ যোগ হয়েছে।", "success")
    return redirect(url_for("store_cart", slug=slug))

@app.route("/store/<slug>/cart", methods=["GET", "POST"])
def store_cart(slug):
    owner = _store_owner(slug)
    cart = _cart_for(slug)
    if request.method == "POST":
        action = request.form.get("action", "update")
        if action == "clear":
            _save_cart(slug, {})
            flash("Cart খালি করা হয়েছে।", "success")
        else:
            updated = {}
            with conn() as c:
                for key, value in cart.items():
                    try:
                        pid = int(key); qty = int(request.form.get(f"qty_{pid}", value))
                    except ValueError:
                        continue
                    product = c.execute("SELECT stock FROM products WHERE id=? AND user_id=?", (pid, owner["id"])).fetchone()
                    if product and qty > 0 and product["stock"] > 0:
                        updated[key] = min(qty, int(product["stock"]))
            _save_cart(slug, updated)
            flash("Cart আপডেট হয়েছে।", "success")
        return redirect(url_for("store_cart", slug=slug))
    items = []
    total = 0.0
    with conn() as c:
        for key, qty in cart.items():
            try: pid = int(key); qty = int(qty)
            except (ValueError, TypeError): continue
            product = c.execute("SELECT * FROM products WHERE id=? AND user_id=? AND stock>0", (pid, owner["id"])).fetchone()
            if product and qty > 0:
                line_total = float(product["price"]) * min(qty, int(product["stock"]))
                items.append({"product": product, "quantity": min(qty, int(product["stock"])), "line_total": line_total})
                total += line_total
    return render_template("customer_cart.html", owner=owner, items=items, total=total)

@app.route("/store/<slug>/checkout", methods=["GET", "POST"])
def checkout(slug):
    owner = _store_owner(slug)
    cart = _cart_for(slug)
    if not cart:
        flash("Checkout-এর আগে Cart-এ Product যোগ করুন।", "error")
        return redirect(url_for("store", slug=slug))
    items = []
    total = 0.0
    with conn() as c:
        for key, value in cart.items():
            try: pid = int(key); qty = int(value)
            except (ValueError, TypeError): continue
            product = c.execute("SELECT * FROM products WHERE id=? AND user_id=?", (pid, owner["id"])).fetchone()
            if not product or qty < 1 or product["stock"] < qty:
                flash("Cart-এর কোনো Product-এর Stock পরিবর্তন হয়েছে। Cart আবার Update করুন।", "error")
                return redirect(url_for("store_cart", slug=slug))
            items.append({"product": product, "quantity": qty, "line_total": float(product["price"]) * qty})
            total += float(product["price"]) * qty
    if request.method == "POST":
        name = request.form.get("customer_name", "").strip()[:100]
        phone = request.form.get("customer_phone", "").strip()[:30]
        address = request.form.get("customer_address", "").strip()[:500]
        if not name or not phone or not address:
            flash("নাম, মোবাইল নম্বর ও Delivery Address দিন।", "error")
            return render_template("customer_checkout.html", owner=owner, items=items, total=total, form=request.form)
        order_ref = "BP-" + secrets.token_hex(4).upper()
        try:
            with conn() as c:
                # Re-check every item inside the write transaction before changing stock.
                fresh = []
                for item in items:
                    p = c.execute("SELECT * FROM products WHERE id=? AND user_id=?", (item["product"]["id"], owner["id"])).fetchone()
                    if not p or p["stock"] < item["quantity"]:
                        raise ValueError("Stock changed")
                    fresh.append((p, item["quantity"]))
                for product, qty in fresh:
                    c.execute("UPDATE products SET stock=stock-? WHERE id=? AND user_id=?", (qty, product["id"], owner["id"]))
                    c.execute("INSERT INTO orders(user_id,product_id,product_name,quantity,total,unit_cost,customer_name,customer_phone,customer_address,source,order_ref) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                              (owner["id"], product["id"], product["name"], qty, float(product["price"])*qty,
                               product["cost_price"], name, phone, address, "Online Store", order_ref))
        except ValueError:
            flash("Stock পরিবর্তন হয়েছে। Cart আবার পরীক্ষা করুন।", "error")
            return redirect(url_for("store_cart", slug=slug))
        _save_cart(slug, {})
        return render_template("customer_success.html", owner=owner, total=total, order_ref=order_ref)
    return render_template("customer_checkout.html", owner=owner, items=items, total=total, form={})

@app.route("/store/<slug>/track", methods=["GET", "POST"])
def track_order(slug):
    owner = _store_owner(slug)
    rows = []
    ref = request.values.get("order_ref", "").strip().upper()[:30]
    phone = request.values.get("customer_phone", "").strip()[:30]
    if request.method == "POST":
        if not ref or not phone:
            flash("Order Number ও মোবাইল নম্বর দিন।", "error")
        else:
            with conn() as c:
                rows = c.execute("SELECT product_name,quantity,total,status,created_at,order_ref FROM orders WHERE user_id=? AND order_ref=? AND customer_phone=? ORDER BY id", (owner["id"], ref, phone)).fetchall()
            if not rows:
                flash("এই Order Number ও Phone Number দিয়ে কোনো Order পাওয়া যায়নি।", "error")
    return render_template("customer_track.html", owner=owner, rows=rows, order_ref=ref, customer_phone=phone)

if __name__=="__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
