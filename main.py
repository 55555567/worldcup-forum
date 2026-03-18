from fastapi import FastAPI, HTTPException, Depends
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timedelta
from jose import jwt
import hashlib
import sqlite3
import os

app = FastAPI()
app.mount("/static", StaticFiles(directory="static"), name="static")

SECRET_KEY = "worldcup2026"

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(plain: str, hashed: str) -> bool:
    return hash_password(plain) == hashed
DB_FILE = "forum.db"

# ========== 数据库初始化 ==========
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        category TEXT NOT NULL,
        author_id INTEGER NOT NULL,
        created_at TEXT NOT NULL
    )""")
    # 创建测试账号
    if not c.execute("SELECT * FROM users WHERE username='admin'").fetchone():
        c.execute("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
                  ("admin", hash_password("admin123"), 1))
        c.execute("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)",
                  ("user", hash_password("123456"), 0))
        # 示例帖子
        now = datetime.now().isoformat()
        c.execute("INSERT INTO posts (title, content, category, author_id, created_at) VALUES (?, ?, ?, ?, ?)",
                  ("阿根廷能否卫冕2026世界杯？", "梅西虽然年龄大了，但新生代球员很强，大家怎么看？", "赛事讨论", 2, now))
        c.execute("INSERT INTO posts (title, content, category, author_id, created_at) VALUES (?, ?, ?, ?, ?)",
                  ("姆巴佩会是本届世界杯最佳射手吗？", "转会皇马后状态火热，法国队夺冠希望很大", "球星分析", 2, now))
    conn.commit()
    conn.close()

init_db()

# ========== 工具函数 ==========
def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def create_token(user_id: int):
    return jwt.encode({"user_id": user_id, "exp": datetime.utcnow() + timedelta(days=7)}, SECRET_KEY, algorithm="HS256")

def verify_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload.get("user_id")
    except:
        return None

# ========== Pydantic 模型 ==========
class UserAuth(BaseModel):
    username: str
    password: str

class PostCreate(BaseModel):
    title: str
    content: str
    category: str

# ========== API 路由 ==========
@app.post("/api/register")
def register(data: UserAuth):
    conn = get_db()
    if conn.execute("SELECT * FROM users WHERE username=?", (data.username,)).fetchone():
        raise HTTPException(400, "用户名已存在")
    conn.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                 (data.username, hash_password(data.password)))
    conn.commit()
    user = conn.execute("SELECT * FROM users WHERE username=?", (data.username,)).fetchone()
    conn.close()
    return {"token": create_token(user["id"]), "user": dict(user)}

@app.post("/api/login")
def login(data: UserAuth):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username=?", (data.username,)).fetchone()
    conn.close()
    if not user or not verify_password(data.password, user["password"]):
        raise HTTPException(401, "用户名或密码错误")
    return {"token": create_token(user["id"]), "user": dict(user)}

@app.get("/api/me")
def get_me(token: str):
    user_id = verify_token(token)
    if not user_id:
        raise HTTPException(401, "未登录")
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    return dict(user)

@app.get("/api/posts")
def list_posts(category: Optional[str] = None):
    conn = get_db()
    if category:
        posts = conn.execute("SELECT p.*, u.username FROM posts p JOIN users u ON p.author_id=u.id WHERE p.category=? ORDER BY p.created_at DESC", (category,)).fetchall()
    else:
        posts = conn.execute("SELECT p.*, u.username FROM posts p JOIN users u ON p.author_id=u.id ORDER BY p.created_at DESC").fetchall()
    conn.close()
    return [dict(p) for p in posts]

@app.post("/api/posts")
def create_post(data: PostCreate, token: str):
    user_id = verify_token(token)
    if not user_id:
        raise HTTPException(401, "未登录")
    conn = get_db()
    conn.execute("INSERT INTO posts (title, content, category, author_id, created_at) VALUES (?, ?, ?, ?, ?)",
                 (data.title, data.content, data.category, user_id, datetime.now().isoformat()))
    conn.commit()
    conn.close()
    return {"ok": True}

@app.delete("/api/posts/{post_id}")
def delete_post(post_id: int, token: str):
    user_id = verify_token(token)
    if not user_id:
        raise HTTPException(401, "未登录")
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    post = conn.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
    if not post:
        raise HTTPException(404, "帖子不存在")
    if post["author_id"] != user_id and not user["is_admin"]:
        raise HTTPException(403, "无权删除")
    conn.execute("DELETE FROM posts WHERE id=?", (post_id,))
    conn.commit()
    conn.close()
    return {"ok": True}

@app.get("/api/users")
def list_users(token: str):
    user_id = verify_token(token)
    if not user_id:
        raise HTTPException(401, "未登录")
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not user["is_admin"]:
        raise HTTPException(403, "需要管理员权限")
    users = conn.execute("SELECT id, username, is_admin FROM users").fetchall()
    conn.close()
    return [dict(u) for u in users]

@app.get("/", response_class=HTMLResponse)
def index():
    return open("static/index.html", encoding="utf-8").read()
