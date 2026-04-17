"""vulndb 索引构建器 — 扫描 Markdown 文件生成 SQLite FTS5 索引"""

import os
import re
import sqlite3
from pathlib import Path


VULNDB_DIR = Path(__file__).parent / "vulndb"
DB_PATH = Path(__file__).parent / "vulndb.sqlite"


def _parse_frontmatter(filepath: Path) -> dict:
    """从 Markdown 文件解析 YAML frontmatter"""
    text = filepath.read_text(encoding="utf-8", errors="replace")
    if not text.startswith("---"):
        return {}

    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}

    meta = {}
    current_key = None
    current_list = None

    for line in parts[1].strip().split("\n"):
        line = line.rstrip()
        # 列表项
        if line.startswith("  - ") or line.startswith("- "):
            val = line.lstrip(" -").strip()
            if current_key and current_list is not None:
                current_list.append(val)
                meta[current_key] = current_list
            continue

        if ":" in line:
            key, val = line.split(":", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")

            if val.startswith("[") and val.endswith("]"):
                # 内联列表 [a, b, c]
                items = [v.strip().strip('"').strip("'") for v in val[1:-1].split(",")]
                meta[key] = items
                current_key = key
                current_list = None
            elif val == "" or val == "[]":
                current_key = key
                current_list = []
                meta[key] = []
            else:
                meta[key] = val
                current_key = key
                current_list = None

    # 提取正文（去掉 frontmatter）
    body = parts[2].strip() if len(parts) > 2 else ""
    meta["_body"] = body
    meta["_filepath"] = str(filepath.relative_to(VULNDB_DIR))

    return meta


def build_index(vulndb_dir: Path = None, db_path: Path = None):
    """扫描 vulndb/ 目录，构建 SQLite FTS5 索引"""
    vulndb_dir = vulndb_dir or VULNDB_DIR
    db_path = db_path or DB_PATH

    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(str(db_path))
    c = conn.cursor()

    # 主表：存储完整元数据（body 列供 FTS5 content sync 使用）
    c.execute("""
        CREATE TABLE vulns (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            product TEXT,
            vendor TEXT,
            version_affected TEXT,
            severity TEXT,
            tags TEXT,
            fingerprint TEXT,
            filepath TEXT NOT NULL,
            category TEXT,
            body TEXT DEFAULT ''
        )
    """)

    # FTS5 虚拟表：全文搜索（columns must match content table for content sync）
    c.execute("""
        CREATE VIRTUAL TABLE vulns_fts USING fts5(
            id, title, product, vendor, tags, fingerprint,
            body, severity,
            content='vulns',
            content_rowid='rowid',
            tokenize='unicode61'
        )
    """)

    count = 0
    for md_file in sorted(vulndb_dir.rglob("*.md")):
        meta = _parse_frontmatter(md_file)
        if not meta.get("id") or not meta.get("title"):
            continue

        vuln_id = meta["id"]
        title = meta["title"]
        product = meta.get("product", "")
        vendor = meta.get("vendor", "")
        version = meta.get("version_affected", "")
        severity = meta.get("severity", "MEDIUM")
        tags = ", ".join(meta.get("tags", [])) if isinstance(meta.get("tags"), list) else meta.get("tags", "")
        fingerprint = ", ".join(meta.get("fingerprint", [])) if isinstance(meta.get("fingerprint"), list) else meta.get("fingerprint", "")
        filepath = meta.get("_filepath", "")
        body = meta.get("_body", "")

        # 从路径推断 category
        parts = filepath.split("/")
        category = parts[0] if parts else ""

        c.execute(
            "INSERT OR REPLACE INTO vulns VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (vuln_id, title, product, vendor, version, severity, tags, fingerprint, filepath, category, body),
        )

        # FTS 索引（body 已在主表中，content sync 自动工作；但显式插入更可靠）
        c.execute(
            "INSERT INTO vulns_fts (rowid, id, title, product, vendor, tags, fingerprint, body, severity) "
            "VALUES (last_insert_rowid(), ?,?,?,?,?,?,?,?)",
            (vuln_id, title, product, vendor, tags, fingerprint, body, severity),
        )
        count += 1

    conn.commit()
    conn.close()
    return count


if __name__ == "__main__":
    count = build_index()
    print(f"✅ 索引构建完成: {count} 条漏洞 → {DB_PATH}")
