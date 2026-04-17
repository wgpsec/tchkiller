#!/usr/bin/env python3
"""
vulhub → tchkiller vulndb 迁移计划表生成器

用法:
  python3 import_vulhub.py /path/to/vulhub          # 生成迁移计划 migration_plan.json
  python3 import_vulhub.py /path/to/vulhub --stats   # 仅输出统计信息

生成的 migration_plan.json 供 LLM 逐条读取 vulhub README，
通过 LLM 的理解能力转换为 tchkiller vulndb 格式的 .md 文件。
"""

import argparse
import json
import re
import sys
from pathlib import Path

# tchkiller vulndb 根目录
VULNDB_DIR = Path(__file__).parent / "vulndb"

# 产品 → vulndb 分类映射
CATEGORY_MAP = {
    # middleware
    "tomcat": "middleware", "nginx": "middleware", "apache": "middleware",
    "httpd": "middleware", "weblogic": "middleware", "jboss": "middleware",
    "wildfly": "middleware", "jetty": "middleware", "iis": "middleware",
    "shiro": "middleware", "fastjson": "middleware", "log4j": "middleware",
    "spring": "middleware", "struts2": "middleware", "activemq": "middleware",
    "rabbitmq": "middleware", "kafka": "middleware", "zookeeper": "middleware",
    "redis": "middleware", "mysql": "middleware", "postgres": "middleware",
    "mongodb": "middleware", "elasticsearch": "middleware", "kibana": "middleware",
    "solr": "middleware", "jenkins": "middleware", "gitlab": "middleware",
    "nexus": "middleware", "sonarqube": "middleware", "grafana": "middleware",
    "prometheus": "middleware", "influxdb": "middleware", "couchdb": "middleware",
    "memcached": "middleware", "supervisor": "middleware", "saltstack": "middleware",
    "ansible": "middleware", "puppet": "middleware", "docker": "middleware",
    "kubernetes": "middleware", "openssl": "middleware", "openssh": "middleware",
    "flink": "middleware", "spark": "middleware", "hadoop": "middleware",
    "dubbo": "middleware", "nacos": "middleware", "apisix": "middleware",
    "kong": "middleware", "traefik": "middleware", "envoy": "middleware",
    "consul": "middleware", "etcd": "middleware", "vault": "middleware",
    "minio": "middleware", "harbor": "middleware", "airflow": "middleware",
    "celery": "middleware", "confluence": "middleware", "jira": "middleware",
    "node": "middleware", "nodejs": "middleware", "rails": "middleware",
    "django": "middleware", "flask": "middleware", "laravel": "middleware",
    "php": "middleware", "perl": "middleware", "python": "middleware",
    "ruby": "middleware", "java": "middleware", "jackson": "middleware",
    "samba": "middleware", "rsync": "middleware", "git": "middleware",
    "svn": "middleware", "imagemagick": "middleware", "ffmpeg": "middleware",
    "ghostscript": "middleware", "bash": "middleware", "sudo": "middleware",
    "cgi": "middleware", "libxml2": "middleware", "geoserver": "middleware",
    "gitea": "middleware", "gitlist": "middleware", "aria2": "middleware",
    "h2database": "middleware", "h2": "middleware", "mariadb": "middleware",
    "appweb": "middleware", "coldfusion": "middleware", "electron": "middleware",
    "erlang": "middleware", "glassfish": "middleware", "gocd": "middleware",
    "gogs": "middleware", "gradle": "middleware", "hbase": "middleware",
    "httpbin": "middleware", "jupyter": "middleware", "keycloak": "middleware",
    "liferay": "middleware", "opensns": "middleware", "phpmyadmin": "middleware",
    "postgres": "middleware", "postgresql": "middleware", "proftpd": "middleware",
    "rocket.chat": "middleware", "thinkcmf": "middleware", "webmin": "middleware",
    "zabbix": "middleware",
    # network
    "dns": "network", "ntp": "network", "snmp": "network",
    "vpn": "network", "openvpn": "network", "wireguard": "network",
    "ntopng": "network",
    # web (OA / CMS / 业务系统)
    "wordpress": "web", "joomla": "web", "drupal": "web",
    "typecho": "web", "dedecms": "web", "phpcms": "web",
    "discuz": "web", "ecshop": "web", "shopxo": "web",
    "thinkphp": "web", "yii": "web", "codeigniter": "web",
    "tongda-oa": "web", "zhiyuan-oa": "web", "yongyou": "web",
    "ruoyi": "web", "jeecg": "web", "xxl-job": "web",
    "cmsms": "web", "maccms": "web", "seacms": "web",
    "metabase": "web", "nocodb": "web", "adminer": "web",
    "cacti": "web", "nagios": "web", "pma": "web",
    "apereo-cas": "web", "cas": "web",
    "budibase": "web", "chartbrew": "web", "comfyui": "web",
    "craftcms": "web", "elfinder": "web",
    "1panel": "web", "aj-report": "web", "apache-cxf": "web",
    "apache-druid": "web", "cups-browsed": "web",
}


def _extract_title(readme_path: Path) -> str:
    """从 README 第一行提取标题"""
    try:
        first_line = readme_path.read_text(encoding="utf-8", errors="replace").split("\n")[0]
        return re.sub(r"^#+\s*", "", first_line).strip()
    except Exception:
        return ""


def _guess_vuln_id(dirname: str, product: str) -> str:
    """从目录名推断漏洞 ID"""
    # CVE-xxxx-xxxx
    m = re.match(r"(CVE-\d{4}-\d+)", dirname, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    # CNVD-xxxx-xxxx
    m = re.match(r"(CNVD-\d{4}-\d+)", dirname, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    # s2-001 → S2-001
    m = re.match(r"(s2-\d+)", dirname, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    # 其他: product-dirname
    safe = dirname.replace(" ", "-")
    return f"{product}-{safe}".upper() if product else safe.upper()


def _detect_existing(vuln_id: str, existing_ids: set) -> bool:
    """检查 vulndb 中是否已有此漏洞"""
    return vuln_id in existing_ids or vuln_id.lower() in {x.lower() for x in existing_ids}


def scan_vulhub(vulhub_dir: Path) -> list[dict]:
    """扫描 vulhub 仓库，生成迁移计划条目列表"""

    # 收集已有 vulndb 条目 ID
    existing_ids = set()
    for md in VULNDB_DIR.rglob("*.md"):
        try:
            text = md.read_text(encoding="utf-8", errors="replace")
            m = re.search(r"^id:\s*(.+)$", text, re.MULTILINE)
            if m:
                existing_ids.add(m.group(1).strip())
        except Exception:
            pass

    skip_dirs = {".git", "base", "tests", ".claude", ".github"}
    entries = []

    for product_dir in sorted(vulhub_dir.iterdir()):
        if not product_dir.is_dir() or product_dir.name in skip_dirs:
            continue

        product = product_dir.name  # e.g. "tomcat", "struts2"

        for vuln_dir in sorted(product_dir.iterdir()):
            if not vuln_dir.is_dir():
                continue

            # 选择 README
            readme_zh = vuln_dir / "README.zh-cn.md"
            readme_en = vuln_dir / "README.md"
            if readme_zh.exists():
                readme = readme_zh
                lang = "zh"
            elif readme_en.exists():
                readme = readme_en
                lang = "en"
            else:
                continue  # 无 README，跳过

            vuln_id = _guess_vuln_id(vuln_dir.name, product)
            title = _extract_title(readme)
            category = CATEGORY_MAP.get(product, "middleware")
            already_exists = _detect_existing(vuln_id, existing_ids)

            entries.append({
                "index": len(entries) + 1,
                "product": product,
                "vuln_id": vuln_id,
                "title": title,
                "category": category,
                "vulhub_dir": str(vuln_dir.relative_to(vulhub_dir)),
                "readme_path": str(readme),
                "lang": lang,
                "already_in_vulndb": already_exists,
                "status": "skip" if already_exists else "pending",
            })

    return entries


def main():
    parser = argparse.ArgumentParser(description="生成 vulhub → tchkiller vulndb 迁移计划表")
    parser.add_argument("vulhub_dir", type=Path, help="vulhub 仓库路径")
    parser.add_argument("--stats", action="store_true", help="仅输出统计信息")
    parser.add_argument("-o", "--output", type=Path,
                        default=Path(__file__).parent / "migration_plan.json",
                        help="输出文件路径 (default: migration_plan.json)")
    args = parser.parse_args()

    if not args.vulhub_dir.is_dir():
        print(f"❌ vulhub 目录不存在: {args.vulhub_dir}", file=sys.stderr)
        sys.exit(1)

    entries = scan_vulhub(args.vulhub_dir)

    pending = [e for e in entries if e["status"] == "pending"]
    skipped = [e for e in entries if e["status"] == "skip"]

    # 按 category 统计
    cat_counts = {}
    for e in pending:
        cat_counts[e["category"]] = cat_counts.get(e["category"], 0) + 1

    print(f"📊 vulhub 扫描完成:")
    print(f"   总条目: {len(entries)}")
    print(f"   待导入: {len(pending)}")
    print(f"   已存在: {len(skipped)} (跳过)")
    print(f"   分类统计: {json.dumps(cat_counts, ensure_ascii=False)}")

    if args.stats:
        return

    # 写入迁移计划
    # 读取参考模板
    ref_file = VULNDB_DIR / "middleware" / "tomcat" / "CVE-2017-12615.md"
    ref_content = ref_file.read_text(encoding="utf-8") if ref_file.exists() else ""

    plan = {
        "total": len(entries),
        "pending": len(pending),
        "skipped": len(skipped),
        "vulhub_source": str(args.vulhub_dir),
        "vulndb_target": str(VULNDB_DIR),

        "claude_code_instructions": {
            "workflow": [
                "1. 读取本文件 migration_plan.json",
                "2. 找到 entries 中 status=pending 的条目，按顺序处理",
                "3. 对每一条: 用 Read 工具读取 readme_path 的完整内容",
                "4. 【关键】用你自己的理解能力分析漏洞原理、提取利用细节、构造完整 payload",
                "5. 按照 target_format 和 reference_example 的格式，生成 tchkiller vulndb 的 .md 文件",
                "6. 用 Write 工具写入: vulndb/{category}/{product}/{vuln_id}.md",
                "7. 如果产品目录不存在则先创建",
                "8. 处理完一条后，将该条 status 改为 done",
                "9. 每处理完 20 条，运行 python3 vulndb_index.py 重建索引",
            ],
            "CRITICAL_RULES": [
                "⛔ 禁止写 Python 脚本批量处理！你必须逐条阅读 README、思考、生成内容",
                "⛔ 禁止直接复制 README 原文！你要理解内容后重新组织为攻击手册格式",
                "⛔ 禁止保留 docker-compose、环境搭建、截图引用（![xxx]）等内容",
                "✅ 每条漏洞你必须包含: 漏洞描述、影响版本、前置条件、利用步骤、Payload、验证方法、修复建议 这 7 个章节",
                "✅ Payload 必须是完整可直接复制使用的 curl 命令或 HTTP 原始请求",
                "✅ 如果 README 中 payload 不完整，你要根据漏洞原理补全",
                "✅ fingerprint 填写 agent 扫描时能从 HTTP 响应中匹配到的关键词",
                "✅ severity 严格按照: RCE/任意文件写入=CRITICAL, SQLi/SSRF/认证绕过/反序列化=HIGH, XSS/信息泄露=MEDIUM, 低危=LOW",
                "✅ tags 必须有意义，不能写 unknown。常用: rce, sqli, xss, ssrf, lfi, rfi, deserialization, file_upload, file_read, auth_bypass, 无需认证, 需要认证",
                "✅ version_affected 必须填写具体版本范围，从 README 中提取，不能写 '<=未知'",
            ],
            "conversion_rules": [
                "这是【攻击手册】不是环境搭建指南 — 站在攻击者视角，假设目标已存在",
                "Payload 完整可用 — curl 命令优先，保留所有绕过技巧和编码细节",
                "多步骤利用流程保留每一步（如 JNDI 注入: 编译恶意类→启动LDAP服务→发送触发请求）",
                "如果 vulhub README 是英文的，标题和描述翻译为中文，payload 保留原文",
            ],
            "batch_hint": "每次处理 20 条。每条都要单独 Read README → 思考 → Write .md，不要写脚本批处理",
        },

        "target_format": {
            "frontmatter_fields": {
                "id": "漏洞 ID (CVE-xxxx-xxxx 或自定义如 Shiro-550)",
                "title": "漏洞标题（中文）",
                "product": "受影响产品名（小写，如 tomcat, struts2）",
                "vendor": "厂商名（如 Apache, Alibaba）",
                "version_affected": "受影响版本范围（如 '<=1.2.24' 或 '7.0.0-7.0.81'）",
                "severity": "CRITICAL / HIGH / MEDIUM / LOW",
                "tags": "标签列表 [rce, sqli, 无需认证, ...]",
                "fingerprint": "产品指纹关键词列表 ['Apache Tomcat', 'Coyote']",
            },
            "body_sections": [
                "## 漏洞描述",
                "## 影响版本",
                "## 前置条件",
                "## 利用步骤（分步骤，含完整命令）",
                "## Payload（curl 命令或 HTTP 原始请求）",
                "## 验证方法",
                "## 修复建议",
            ],
            "reference_example": ref_content,
        },

        "entries": entries,
    }

    args.output.write_text(json.dumps(plan, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n✅ 迁移计划已保存: {args.output}")
    print(f"   下一步: 用 LLM 逐条读取 README 并转换为 vulndb 格式")


if __name__ == "__main__":
    main()
