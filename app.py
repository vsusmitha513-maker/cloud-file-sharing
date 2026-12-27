import os
from datetime import datetime
from functools import wraps
from uuid import uuid4
from sqlalchemy import func
from flask import (Flask, render_template, request, redirect, url_for,
                   flash, abort, send_file)
from werkzeug.utils import secure_filename
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user,
                         logout_user, login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-me-in-production")
# SQLite locally; later set DATABASE_URL to your MySQL/RDS string
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", "sqlite:///cloudvault.db")

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB per file
QUOTA = 100 * 1024 * 1024  # 100 MB storage per user

db = SQLAlchemy(app)

# ---------- Storage layer ----------
# Local folder by default. If S3_BUCKET is set, files go to AWS S3 instead.
S3_BUCKET = os.environ.get("S3_BUCKET")
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
if S3_BUCKET:
    import boto3
    s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION", "ap-south-1"))
else:
    os.makedirs(UPLOAD_DIR, exist_ok=True)


def storage_save(fileobj, key):
    if S3_BUCKET:
        s3.upload_fileobj(fileobj, S3_BUCKET, key)
    else:
        path = os.path.join(UPLOAD_DIR, key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fileobj.save(path) if hasattr(fileobj, "save") else open(path, "wb").write(fileobj.read())


def storage_delete(key):
    if S3_BUCKET:
        s3.delete_object(Bucket=S3_BUCKET, Key=key)
    else:
        path = os.path.join(UPLOAD_DIR, key)
        if os.path.exists(path):
            os.remove(path)


def storage_send(f, inline=False):
    if S3_BUCKET:  # temporary 5-minute private link
        disp = ("inline" if inline else "attachment") + f'; filename="{f.filename}"'
        url = s3.generate_presigned_url(
            "get_object", ExpiresIn=300,
            Params={"Bucket": S3_BUCKET, "Key": f.s3_key,
                    "ResponseContentDisposition": disp})
        return redirect(url)
    return send_file(os.path.join(UPLOAD_DIR, f.s3_key),
                     as_attachment=not inline, download_name=f.filename)
login_manager = LoginManager(app)
login_manager.login_view = "login"


# ---------- Database tables ----------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(10), default="user")  # "user" or "admin"
    files = db.relationship("File", backref="owner", lazy=True)


class File(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    s3_key = db.Column(db.String(400), nullable=False)  # path inside storage
    size = db.Column(db.Integer, default=0)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)


class Share(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("file.id"), nullable=False)
    shared_with_user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ---------- Routes ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if current_user.is_authenticated else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        if len(password) < 6:
            flash("Password must be at least 6 characters.")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.")
        else:
            # first registered user becomes admin (handy for the admin dashboard later)
            role = "admin" if User.query.count() == 0 else "user"
            user = User(name=name, email=email, role=role,
                        password_hash=generate_password_hash(password))
            db.session.add(user)
            db.session.commit()
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, request.form["password"]):
            login_user(user)
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


def user_storage(user_id):
    return db.session.query(func.coalesce(func.sum(File.size), 0)) \
        .filter(File.user_id == user_id).scalar()


@app.template_filter("filesize")
def filesize(n):
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


@app.route("/dashboard")
@login_required
def dashboard():
    q = request.args.get("q", "").strip()
    query = File.query.filter_by(user_id=current_user.id)  # only MY files
    if q:
        query = query.filter(File.filename.ilike(f"%{q}%"))  # file search
    files = query.order_by(File.uploaded_at.desc()).all()
    shared = File.query.join(Share, Share.file_id == File.id) \
        .filter(Share.shared_with_user_id == current_user.id).all()
    used = user_storage(current_user.id)
    return render_template("dashboard.html", files=files, shared=shared, q=q,
                           used=used, quota=QUOTA, percent=min(100, used * 100 // QUOTA))


@app.route("/share/<int:file_id>", methods=["POST"])
@login_required
def share(file_id):
    f = db.session.get(File, file_id) or abort(404)
    if f.user_id != current_user.id:
        abort(403)
    target = User.query.filter_by(email=request.form["email"].strip().lower()).first()
    if not target:
        flash("No user found with that email.")
    elif target.id == current_user.id:
        flash("You already own this file.")
    elif Share.query.filter_by(file_id=f.id, shared_with_user_id=target.id).first():
        flash("Already shared with that user.")
    else:
        db.session.add(Share(file_id=f.id, shared_with_user_id=target.id))
        db.session.commit()
        flash(f"Shared '{f.filename}' with {target.name}.")
    return redirect(url_for("dashboard"))


# ---------- Admin ----------
def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if current_user.role != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


@app.route("/admin")
@admin_required
def admin():
    users = []
    for u in User.query.order_by(User.id).all():
        users.append({"u": u, "count": len(u.files), "used": user_storage(u.id)})
    files = File.query.order_by(File.uploaded_at.desc()).all()
    total = db.session.query(func.coalesce(func.sum(File.size), 0)).scalar()
    return render_template("admin.html", users=users, files=files, total=total)


@app.route("/admin/delete_file/<int:file_id>", methods=["POST"])
@admin_required
def admin_delete_file(file_id):
    f = db.session.get(File, file_id) or abort(404)
    storage_delete(f.s3_key)
    Share.query.filter_by(file_id=f.id).delete()
    db.session.delete(f)
    db.session.commit()
    flash("File removed.")
    return redirect(url_for("admin"))


@app.route("/admin/delete_user/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    u = db.session.get(User, user_id) or abort(404)
    if u.id == current_user.id:
        flash("You cannot delete your own admin account.")
        return redirect(url_for("admin"))
    for f in list(u.files):
        storage_delete(f.s3_key)
        Share.query.filter_by(file_id=f.id).delete()
        db.session.delete(f)
    Share.query.filter_by(shared_with_user_id=u.id).delete()
    db.session.delete(u)
    db.session.commit()
    flash("User and their files deleted.")
    return redirect(url_for("admin"))


def can_access(f):
    if f.user_id == current_user.id:
        return True
    return Share.query.filter_by(file_id=f.id,
                                 shared_with_user_id=current_user.id).first() is not None


def get_file_or_403(file_id):
    f = db.session.get(File, file_id) or abort(404)
    if not can_access(f):
        abort(403)
    return f


@app.route("/upload", methods=["POST"])
@login_required
def upload():
    up = request.files.get("file")
    if not up or up.filename == "":
        flash("Please choose a file.")
        return redirect(url_for("dashboard"))
    up.seek(0, os.SEEK_END)
    size = up.tell()
    up.seek(0)
    if user_storage(current_user.id) + size > QUOTA:
        flash("Storage limit (100 MB) reached. Delete some files first.")
        return redirect(url_for("dashboard"))
    key = f"{current_user.id}/{uuid4().hex}_{secure_filename(up.filename)}"
    storage_save(up, key)
    db.session.add(File(user_id=current_user.id, filename=up.filename,
                        s3_key=key, size=size))
    db.session.commit()
    flash("File uploaded.")
    return redirect(url_for("dashboard"))


@app.route("/view/<int:file_id>")
@login_required
def view_file(file_id):
    return storage_send(get_file_or_403(file_id), inline=True)


@app.route("/download/<int:file_id>")
@login_required
def download(file_id):
    return storage_send(get_file_or_403(file_id))


@app.route("/delete/<int:file_id>", methods=["POST"])
@login_required
def delete(file_id):
    f = db.session.get(File, file_id) or abort(404)
    if f.user_id != current_user.id:  # only the owner can delete
        abort(403)
    storage_delete(f.s3_key)
    Share.query.filter_by(file_id=f.id).delete()
    db.session.delete(f)
    db.session.commit()
    flash("File deleted.")
    return redirect(url_for("dashboard"))


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(debug=True)
