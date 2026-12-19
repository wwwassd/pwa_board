import os
import base64
import hashlib
import hmac
import json
import mimetypes
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "api_server.db"
INDEX_PATH = BASE_DIR / "index.html"
HOST = "127.0.0.1"
PORT = int(os.environ.get("PORT", 8000))
TOKEN_BYTES = 32
PBKDF2_ITERATIONS = 210_000


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def dict_from_row(row):
    return dict(row) if row else None


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                nickname TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_posts_title ON posts(title);
            CREATE INDEX IF NOT EXISTS idx_posts_content ON posts(content);
            CREATE INDEX IF NOT EXISTS idx_comments_post_id ON comments(post_id);
            """
        )
        columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "nickname" not in columns:
            conn.execute("ALTER TABLE users ADD COLUMN nickname TEXT")
            conn.execute("UPDATE users SET nickname = username WHERE nickname IS NULL")


def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return (
        f"pbkdf2_sha256${PBKDF2_ITERATIONS}$"
        f"{base64.b64encode(salt).decode()}$"
        f"{base64.b64encode(digest).decode()}"
    )


def verify_password(password, stored_hash):
    try:
        algorithm, iterations, salt_b64, digest_b64 = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(iterations)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def public_user(row):
    user = dict_from_row(row)
    if user:
        user.pop("password_hash", None)
    return user


def public_post(row):
    post = dict_from_row(row)
    return post


def public_comment(row):
    comment = dict_from_row(row)
    return comment


def parse_int(value, default, minimum=1, maximum=100):
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "SimpleBoardAPI/1.0"

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        parts = [part for part in path.split("/") if part]
        query = parse_qs(parsed.query)

        try:
            if self.command == "GET" and path in {"/", "/index.html"}:
                return self.send_file(INDEX_PATH)

            if self.command == "GET" and path == "/health":
                return self.send_json({"status": "ok"})

            if self.command == "POST" and path == "/auth/register":
                return self.register()

            if self.command == "POST" and path == "/auth/login":
                return self.login()

            if self.command == "POST" and path == "/auth/logout":
                return self.logout()

            if self.command == "PUT" and path == "/users/me/password":
                return self.change_password()

            if self.command == "PUT" and path == "/users/me/nickname":
                return self.change_nickname()

            if parts == ["posts"] and self.command == "GET":
                return self.list_posts(query)

            if parts == ["posts"] and self.command == "POST":
                return self.create_post()

            if len(parts) == 2 and parts[0] == "posts":
                post_id = int(parts[1])
                if self.command == "GET":
                    return self.get_post(post_id)
                if self.command == "PUT":
                    return self.update_post(post_id)
                if self.command == "DELETE":
                    return self.delete_post(post_id)

            if len(parts) == 3 and parts[0] == "posts" and parts[2] == "comments":
                post_id = int(parts[1])
                if self.command == "GET":
                    return self.list_comments(post_id)
                if self.command == "POST":
                    return self.create_comment(post_id)

            if len(parts) == 2 and parts[0] == "comments":
                comment_id = int(parts[1])
                if self.command == "GET":
                    return self.get_comment(comment_id)
                if self.command == "PUT":
                    return self.update_comment(comment_id)
                if self.command == "DELETE":
                    return self.delete_comment(comment_id)

            return self.send_error_json(404, "요청한 API를 찾을 수 없습니다.")
        except ValueError:
            return self.send_error_json(400, "잘못된 ID 형식입니다.")
        except sqlite3.IntegrityError as exc:
            return self.send_error_json(409, f"데이터 충돌이 발생했습니다: {exc}")
        except Exception as exc:
            return self.send_error_json(500, f"서버 오류가 발생했습니다: {exc}")

    def read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            raise ValueError("JSON 형식이 올바르지 않습니다.")
        if not isinstance(data, dict):
            raise ValueError("JSON 객체를 보내주세요.")
        return data

    def send_json(self, data, status=200):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def send_file(self, path):
        if not path.exists() or not path.is_file():
            return self.send_error_json(404, "파일을 찾을 수 없습니다.")
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        payload = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def send_error_json(self, status, message):
        self.send_json({"error": message}, status)

    def current_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token = auth.removeprefix("Bearer ").strip()
        with get_db() as conn:
            row = conn.execute(
                """
                SELECT users.*
                FROM sessions
                JOIN users ON users.id = sessions.user_id
                WHERE sessions.token = ?
                """,
                (token,),
            ).fetchone()
        return row

    def require_user(self):
        user = self.current_user()
        if not user:
            self.send_error_json(401, "로그인이 필요합니다.")
            return None
        return user

    def register(self):
        data = self.read_json()
        username = str(data.get("username", "")).strip()
        nickname = str(data.get("nickname", "")).strip() or username
        password = str(data.get("password", ""))
        if len(username) < 3:
            return self.send_error_json(400, "username은 3자 이상이어야 합니다.")
        if len(nickname) < 2:
            return self.send_error_json(400, "nickname은 2자 이상이어야 합니다.")
        if len(nickname) > 30:
            return self.send_error_json(400, "nickname은 30자 이하여야 합니다.")
        if len(password) < 8:
            return self.send_error_json(400, "password는 8자 이상이어야 합니다.")

        timestamp = now_iso()
        with get_db() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (username, nickname, password_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, nickname, hash_password(password), timestamp, timestamp),
            )
            user = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self.send_json({"user": public_user(user)}, 201)

    def login(self):
        data = self.read_json()
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        with get_db() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if not user or not verify_password(password, user["password_hash"]):
                return self.send_error_json(401, "아이디 또는 비밀번호가 올바르지 않습니다.")
            token = secrets.token_urlsafe(TOKEN_BYTES)
            conn.execute(
                "INSERT INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)",
                (token, user["id"], now_iso()),
            )
        return self.send_json({"token": token, "user": public_user(user)})

    def logout(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth.removeprefix("Bearer ").strip()
            with get_db() as conn:
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        return self.send_json({"message": "로그아웃되었습니다."})

    def change_password(self):
        user = self.require_user()
        if not user:
            return
        data = self.read_json()
        current_password = str(data.get("current_password", ""))
        new_password = str(data.get("new_password", ""))
        if not verify_password(current_password, user["password_hash"]):
            return self.send_error_json(401, "현재 비밀번호가 올바르지 않습니다.")
        if len(new_password) < 8:
            return self.send_error_json(400, "새 비밀번호는 8자 이상이어야 합니다.")

        with get_db() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (hash_password(new_password), now_iso(), user["id"]),
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        return self.send_json({"message": "비밀번호가 변경되었습니다. 다시 로그인해주세요."})

    def change_nickname(self):
        user = self.require_user()
        if not user:
            return
        data = self.read_json()
        nickname = str(data.get("nickname", "")).strip()
        if len(nickname) < 2:
            return self.send_error_json(400, "nickname은 2자 이상이어야 합니다.")
        if len(nickname) > 30:
            return self.send_error_json(400, "nickname은 30자 이하여야 합니다.")

        with get_db() as conn:
            conn.execute(
                "UPDATE users SET nickname = ?, updated_at = ? WHERE id = ?",
                (nickname, now_iso(), user["id"]),
            )
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
        return self.send_json({"user": public_user(updated)})

    def list_posts(self, query):
        search = query.get("q", [""])[0].strip()
        limit = parse_int(query.get("limit", [20])[0], 20, 1, 100)
        offset = parse_int(query.get("offset", [0])[0], 0, 0, 10_000)

        where = ""
        params = []
        if search:
            where = "WHERE posts.title LIKE ? OR posts.content LIKE ? OR users.username LIKE ? OR users.nickname LIKE ?"
            like = f"%{search}%"
            params.extend([like, like, like, like])

        params.extend([limit, offset])
        with get_db() as conn:
            rows = conn.execute(
                f"""
                SELECT posts.*, users.nickname AS author, users.username AS author_username,
                       COUNT(comments.id) AS comment_count
                FROM posts
                JOIN users ON users.id = posts.user_id
                LEFT JOIN comments ON comments.post_id = posts.id
                {where}
                GROUP BY posts.id
                ORDER BY posts.id DESC
                LIMIT ? OFFSET ?
                """,
                params,
            ).fetchall()
        return self.send_json({"posts": [public_post(row) for row in rows]})

    def create_post(self):
        user = self.require_user()
        if not user:
            return
        data = self.read_json()
        title = str(data.get("title", "")).strip()
        content = str(data.get("content", "")).strip()
        if not title:
            return self.send_error_json(400, "title은 필수입니다.")
        if not content:
            return self.send_error_json(400, "content는 필수입니다.")

        timestamp = now_iso()
        with get_db() as conn:
            cur = conn.execute(
                """
                INSERT INTO posts (user_id, title, content, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user["id"], title, content, timestamp, timestamp),
            )
            post = conn.execute("SELECT * FROM posts WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self.send_json({"post": public_post(post)}, 201)

    def get_post(self, post_id):
        with get_db() as conn:
            post = conn.execute(
                """
                SELECT posts.*, users.nickname AS author, users.username AS author_username
                FROM posts
                JOIN users ON users.id = posts.user_id
                WHERE posts.id = ?
                """,
                (post_id,),
            ).fetchone()
        if not post:
            return self.send_error_json(404, "게시글을 찾을 수 없습니다.")
        return self.send_json({"post": public_post(post)})

    def update_post(self, post_id):
        user = self.require_user()
        if not user:
            return
        data = self.read_json()
        title = str(data.get("title", "")).strip()
        content = str(data.get("content", "")).strip()
        if not title or not content:
            return self.send_error_json(400, "title과 content는 필수입니다.")

        with get_db() as conn:
            post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not post:
                return self.send_error_json(404, "게시글을 찾을 수 없습니다.")
            if post["user_id"] != user["id"]:
                return self.send_error_json(403, "본인이 작성한 게시글만 수정할 수 있습니다.")
            conn.execute(
                "UPDATE posts SET title = ?, content = ?, updated_at = ? WHERE id = ?",
                (title, content, now_iso(), post_id),
            )
            updated = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
        return self.send_json({"post": public_post(updated)})

    def delete_post(self, post_id):
        user = self.require_user()
        if not user:
            return
        with get_db() as conn:
            post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not post:
                return self.send_error_json(404, "게시글을 찾을 수 없습니다.")
            if post["user_id"] != user["id"]:
                return self.send_error_json(403, "본인이 작성한 게시글만 삭제할 수 있습니다.")
            conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
        return self.send_json({"message": "게시글이 삭제되었습니다."})

    def list_comments(self, post_id):
        with get_db() as conn:
            post = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not post:
                return self.send_error_json(404, "게시글을 찾을 수 없습니다.")
            rows = conn.execute(
                """
                SELECT comments.*, users.nickname AS author, users.username AS author_username
                FROM comments
                JOIN users ON users.id = comments.user_id
                WHERE comments.post_id = ?
                ORDER BY comments.id ASC
                """,
                (post_id,),
            ).fetchall()
        return self.send_json({"comments": [public_comment(row) for row in rows]})

    def create_comment(self, post_id):
        user = self.require_user()
        if not user:
            return
        data = self.read_json()
        content = str(data.get("content", "")).strip()
        if not content:
            return self.send_error_json(400, "content는 필수입니다.")

        timestamp = now_iso()
        with get_db() as conn:
            post = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not post:
                return self.send_error_json(404, "게시글을 찾을 수 없습니다.")
            cur = conn.execute(
                """
                INSERT INTO comments (post_id, user_id, content, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (post_id, user["id"], content, timestamp, timestamp),
            )
            comment = conn.execute(
                "SELECT * FROM comments WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        return self.send_json({"comment": public_comment(comment)}, 201)

    def get_comment(self, comment_id):
        with get_db() as conn:
            comment = conn.execute(
                """
                SELECT comments.*, users.nickname AS author, users.username AS author_username
                FROM comments
                JOIN users ON users.id = comments.user_id
                WHERE comments.id = ?
                """,
                (comment_id,),
            ).fetchone()
        if not comment:
            return self.send_error_json(404, "댓글을 찾을 수 없습니다.")
        return self.send_json({"comment": public_comment(comment)})

    def update_comment(self, comment_id):
        user = self.require_user()
        if not user:
            return
        data = self.read_json()
        content = str(data.get("content", "")).strip()
        if not content:
            return self.send_error_json(400, "content는 필수입니다.")

        with get_db() as conn:
            comment = conn.execute("SELECT * FROM comments WHERE id = ?", (comment_id,)).fetchone()
            if not comment:
                return self.send_error_json(404, "댓글을 찾을 수 없습니다.")
            if comment["user_id"] != user["id"]:
                return self.send_error_json(403, "본인이 작성한 댓글만 수정할 수 있습니다.")
            conn.execute(
                "UPDATE comments SET content = ?, updated_at = ? WHERE id = ?",
                (content, now_iso(), comment_id),
            )
            updated = conn.execute("SELECT * FROM comments WHERE id = ?", (comment_id,)).fetchone()
        return self.send_json({"comment": public_comment(updated)})

    def delete_comment(self, comment_id):
        user = self.require_user()
        if not user:
            return
        with get_db() as conn:
            comment = conn.execute("SELECT * FROM comments WHERE id = ?", (comment_id,)).fetchone()
            if not comment:
                return self.send_error_json(404, "댓글을 찾을 수 없습니다.")
            if comment["user_id"] != user["id"]:
                return self.send_error_json(403, "본인이 작성한 댓글만 삭제할 수 있습니다.")
            conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
        return self.send_json({"message": "댓글이 삭제되었습니다."})

    def log_message(self, format, *args):
        print(f"[{now_iso()}] {self.address_string()} {format % args}")


def run():
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), ApiHandler)
    print(f"API server running at http://{HOST}:{PORT}")
    print(f"Database: {DB_PATH}")
    server.serve_forever()


if __name__ == "__main__":
    run()
