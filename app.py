import csv, hashlib, io, os, secrets, sqlite3
from functools import wraps
from flask import Flask, Response, abort, g, redirect, render_template, request, session, url_for, flash
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB
DB = os.path.join(app.root_path, "documents.db")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()


def init_db():
    con = sqlite3.connect(DB)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT);
    CREATE TABLE IF NOT EXISTS documents(id INTEGER PRIMARY KEY, holder TEXT, doc_type TEXT,
        sha256 TEXT UNIQUE, code TEXT UNIQUE, status TEXT DEFAULT 'active',
        issued_at TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, result TEXT, code TEXT,
        checked_at TEXT DEFAULT CURRENT_TIMESTAMP);
    """)
    if not con.execute("SELECT 1 FROM users").fetchone():
        password = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(8)
        con.execute("INSERT INTO users(username, password_hash) VALUES(?, ?)",
                    ("admin", generate_password_hash(password)))
        print(f"\nAdmin login -> username: admin  password: {password}\n")
    con.commit()
    con.close()


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def file_hash():
    f = request.files.get("file")
    data = f.read() if f else b""
    return hashlib.sha256(data).hexdigest() if data else None


@app.route("/", methods=["GET", "POST"])
def verify():
    result = doc = None
    if request.method == "POST":
        code = request.form.get("code", "").strip().upper()
        digest = file_hash()
        if not digest and not code:
            flash("Choose a file or enter a verification ID.")
        else:
            if digest:
                doc = db().execute("SELECT * FROM documents WHERE sha256=?", (digest,)).fetchone()
                # if an ID is also given, the file must belong to that ID
                if doc and code and doc["code"] != code:
                    doc = None
            else:
                doc = db().execute("SELECT * FROM documents WHERE code=?", (code,)).fetchone()
            if not doc:
                result = "Not verified"
            elif doc["status"] == "revoked":
                result = "Revoked"
            else:
                result = "Genuine" if digest else "ID is registered"
            db().execute("INSERT INTO logs(result, code) VALUES(?, ?)",
                         (result, doc["code"] if doc else code))
            db().commit()
    return render_template("verify.html", result=result, doc=doc)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = db().execute("SELECT * FROM users WHERE username=?",
                            (request.form.get("username"),)).fetchone()
        if user and check_password_hash(user["password_hash"], request.form.get("password", "")):
            session["admin"] = True
            return redirect(url_for("admin"))
        flash("Wrong username or password.")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("verify"))


@app.route("/admin", methods=["GET", "POST"])
@login_required
def admin():
    if request.method == "POST":
        holder = request.form.get("holder", "").strip()
        doc_type = request.form.get("doc_type", "").strip()
        digest = file_hash()
        if not (holder and doc_type and digest):
            flash("Fill all fields and choose a file.")
        else:
            code = "DOC-" + secrets.token_hex(4).upper()
            try:
                db().execute("INSERT INTO documents(holder, doc_type, sha256, code) VALUES(?,?,?,?)",
                             (holder, doc_type, digest, code))
                db().commit()
                flash(f"Document registered. Verification ID: {code}")
            except sqlite3.IntegrityError:
                flash("This file is already registered.")
        return redirect(url_for("admin"))
    docs = db().execute("SELECT * FROM documents ORDER BY id DESC").fetchall()
    logs = db().execute("SELECT * FROM logs ORDER BY id DESC LIMIT 10").fetchall()
    counts = dict(db().execute("SELECT result, COUNT(*) FROM logs GROUP BY result").fetchall())
    chart = [(name, counts.get(name, 0)) for name in ("Genuine", "Not verified", "Revoked", "ID is registered")]
    return render_template("admin.html", docs=docs, logs=logs, chart=chart,
                           top=max([n for _, n in chart] + [1]), checks=sum(counts.values()),
                           revoked=sum(d["status"] == "revoked" for d in docs))


@app.route("/export")
@login_required
def export():
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["ID", "Holder", "Type", "Status", "Issued (UTC)"])
    for d in db().execute("SELECT * FROM documents ORDER BY id DESC"):
        row = [d["code"], d["holder"], d["doc_type"], d["status"], d["issued_at"]]
        # stop spreadsheet apps from running typed text as a formula
        w.writerow(["'" + v if v.startswith(("=", "+", "-", "@")) else v for v in row])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=documents.csv"})


@app.post("/revoke/<int:doc_id>")
@login_required
def revoke(doc_id):
    db().execute("UPDATE documents SET status='revoked' WHERE id=?", (doc_id,))
    db().commit()
    return redirect(url_for("admin"))


init_db()

if __name__ == "__main__":
    app.run()
