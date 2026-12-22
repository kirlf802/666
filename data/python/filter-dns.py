#!/usr/bin/env python3
# -*- coding:utf-8 -*-
import datetime
import os
import re
from collections import OrderedDict

# ==== 配置区 ====
INPUT_FILE = '.././rules.txt'
EXCLUDE_FILE = '../data/rules/exclude.txt'  # 排除文件路径
ALLOW_FILE = '../allow.txt'                # 白名单文件在根目录
DNS_OUTPUT_FILE = '.././dns.txt'           # Adblock Plus 2.0（按来源分区）
HOSTS_OUTPUT_FILE = '.././hosts.txt'       # Hosts 格式

# 北京时间（UTC+8）：显式指定时区，避免 CI 运行在 UTC 时区时显示成 UTC 时间却标注北京时间
BEIJING_TZ = datetime.timezone(datetime.timedelta(hours=8))
TIME_STR = datetime.datetime.now(BEIJING_TZ).strftime('%Y-%m-%d %H:%M:%S') + '（北京时间）'
HOMEPAGE = "https://github.com/qq5460168/AD886"
AUTHOR = "酷安@那个谁520"

# 来源分区头标记（merge.py 按来源分区块写入 rules.txt）
RE_SRC = re.compile(r"^!\s*📋\s*规则来源：\s*(.+?)\s*$")
RE_URL = re.compile(r"^!\s*🔗\s*原始地址：\s*(.+?)\s*$")
DEFAULT_SECTION = "未标注来源"


def log(msg):
    print(f"[{datetime.datetime.now(BEIJING_TZ):%Y-%m-%d %H:%M:%S}] {msg}")


def is_valid_ad_line(line):
    # 确保规则没有路径部分和额外分隔符
    return (
        line.startswith("||") and
        line.endswith("^") and
        '^' not in line[2:-1] and
        '/' not in line[2:-1]
    )


def extract_domain(line):
    domain = line[2:-1].lower().strip()
    if '/' in domain:
        domain = domain.split('/')[0]
    return domain


def contains_wildcard(domain):
    return '*' in domain or '?' in domain


def has_port(domain):
    return ':' in domain


def is_ipv6(domain):
    return ':' in domain or ('[' in domain and ']' in domain)


def is_ip_address(domain):
    ipv4_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^::([0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}$|^[0-9a-fA-F]{1,4}::([0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}$'
    if re.match(ipv4_pattern, domain):
        return True
    if re.match(ipv6_pattern, domain.replace('[', '').replace(']', '')):
        return True
    return False


def has_path(domain):
    return '/' in domain


def read_domains(input_path):
    """读取源规则文件，返回 (domains_set, OrderedDict{domain: 来源信息})"""
    if not os.path.exists(input_path):
        log(f"错误: 源规则文件不存在: {input_path}")
        return set(), OrderedDict()

    domains = set()
    domain_source = OrderedDict()
    cur_src = {"name": DEFAULT_SECTION, "url": ""}
    log(f"开始读取源规则文件: {input_path}")

    with open(input_path, 'r', encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith('!'):
                m = RE_SRC.match(line)
                if m:
                    cur_src = {"name": m.group(1), "url": ""}
                    continue
                m = RE_URL.match(line)
                if m:
                    cur_src["url"] = m.group(1)
                    continue
                continue

            if line.startswith("@@"):
                continue

            if "m^$important" in line:
                log(f"跳过错误规则: {line}")
                continue

            if is_valid_ad_line(line):
                domain = extract_domain(line)

                if contains_wildcard(domain):
                    log(f"跳过通配符域名: {domain}")
                    continue
                if has_port(domain):
                    log(f"跳过带端口的域名: {domain}")
                    continue
                if is_ipv6(domain):
                    log(f"跳过IPv6地址: {domain}")
                    continue
                if is_ip_address(domain):
                    log(f"跳过纯IP地址: {domain}")
                    continue
                if has_path(domain):
                    log(f"跳过带路径的域名: {domain}")
                    continue

                if domain not in domains:
                    domains.add(domain)
                    domain_source[domain] = {"name": cur_src["name"], "url": cur_src["url"]}
            else:
                log(f"无效规则: {line}")

    log(f"从源文件读取到 {len(domains)} 个有效域名，来源分区 {len({v['name'] for v in domain_source.values()})} 个")
    return domains, domain_source


def read_exclude_domains(path):
    exclude = set()
    if not os.path.exists(path):
        log(f"警告: 排除文件不存在: {path}")
        return exclude

    log(f"开始读取排除文件: {path}")
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                exclude.add(line.lower())

    log(f"从排除文件读取 {len(exclude)} 个域名")
    return exclude


def read_allow_domains(path):
    """读取白名单文件，提取不带通配符的域名"""
    allow = set()
    if not os.path.exists(path):
        log(f"警告: 白名单文件不存在: {path}")
        return allow

    log(f"开始读取白名单文件: {path}")
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(('!', '#')):
                continue

            if line.startswith("@@"):
                domain = line[4:] if line.startswith("@@||") else line[2:]
                if '^' in domain:
                    domain = domain.split('^', 1)[0]
                if '$' in domain:
                    domain = domain.split('$', 1)[0]
                if '/' in domain:
                    domain = domain.split('/')[0]

                if '.' in domain and not contains_wildcard(domain):
                    allow.add(domain.lower())
                else:
                    log(f"跳过无效白名单规则: {line}")
            else:
                domain = line
                if '/' in domain:
                    domain = domain.split('/')[0]

                if '.' in domain and not contains_wildcard(domain):
                    allow.add(domain.lower())
                else:
                    log(f"跳过无效白名单条目: {line}")

    sample_domains = list(allow)[:5]
    sample_text = ", ".join(sample_domains) + ("..." if len(allow) > 5 else "")
    log(f"从白名单文件读取 {len(allow)} 个域名: {sample_text}")
    return allow


def write_dns_with_sections(filepath, domain_source, total):
    """dns.txt 按来源分区块输出，头部带来源汇总"""
    sections = OrderedDict()
    for domain, info in domain_source.items():
        name = info["name"]
        if name not in sections:
            sections[name] = {"url": info["url"], "domains": []}
        sections[name]["domains"].append(domain)

    per_source = {name: len(sec["domains"]) for name, sec in sections.items()}
    n_src = len(sections)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("[Adblock Plus 2.0]\n")
        f.write("! Title: 酷安广告规则\n")
        f.write(f"! Homepage: {HOMEPAGE}\n")
        f.write(f"! by: {AUTHOR}\n")
        f.write(f"! Last Updated: {TIME_STR}\n")
        f.write(f"! Total count: {total}\n")

        f.write("\n! ────────────── 来源汇总 ──────────────\n")
        for name, n in per_source.items():
            f.write(f"!   {n:>7} 条  {name}\n")
        f.write("! ────────────────────────────────────────\n")

        for name, sec in sections.items():
            f.write("\n! ==============================================\n")
            f.write(f"! 📋 规则来源：{name}\n")
            if sec["url"]:
                f.write(f"! 🔗 原始地址：{sec['url']}\n")
            f.write(f"! 📊 本区规则：{len(sec['domains'])} 条\n")
            f.write("! ==============================================\n")
            for d in sec["domains"]:
                f.write(f"||{d}^\n")

    log(f"生成 {filepath}，规则数量: {total}（{n_src} 个来源分区）")


def write_hosts_file(filepath, domains):
    """生成 hosts.txt（0.0.0.0 <域名>）"""
    log(f"开始生成规则文件: {filepath}")
    with open(filepath, "w", encoding="utf-8") as f:
        header_lines = [
            "# Title: Hosts Rules",
            f"# Homepage: {HOMEPAGE}",
            f"# by: {AUTHOR}",
            f"# Last Updated: {TIME_STR}",
            f"# Total count: {len(domains)}",
        ]
        for h in header_lines:
            f.write(h + '\n')

        for domain in domains:
            f.write(f"0.0.0.0 {domain}\n")

    log(f"生成 {filepath}，规则数量: {len(domains)}")


def main():
    log("=" * 50)
    log("开始生成 dns.txt 和 hosts.txt")
    log("=" * 50)

    if not os.path.exists(INPUT_FILE):
        log(f"错误: 源规则文件不存在: {INPUT_FILE}")
        return

    domains, domain_source = read_domains(INPUT_FILE)
    exclude_domains = read_exclude_domains(EXCLUDE_FILE)
    allow_domains = read_allow_domains(ALLOW_FILE)

    all_exclude = exclude_domains | allow_domains
    log(f"总排除域名数量: {len(all_exclude)} (排除列表: {len(exclude_domains)}, 白名单: {len(allow_domains)})")

    initial_count = len(domains)
    kept = [d for d in domains if d not in all_exclude]
    excluded_count = initial_count - len(kept)
    log(f"排除 {excluded_count} 个域名，剩余 {len(kept)} 个域名")

    sorted_domains = sorted(set(kept))
    kept_source = OrderedDict((d, domain_source[d]) for d in sorted_domains if d in domain_source)

    write_dns_with_sections(DNS_OUTPUT_FILE, kept_source, len(sorted_domains))
    write_hosts_file(HOSTS_OUTPUT_FILE, sorted_domains)

    log("=" * 50)
    log(f"规则生成完成! 共生成 {len(sorted_domains)} 个域名")
    log("=" * 50)


if __name__ == "__main__":
    main()