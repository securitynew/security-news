# -*- coding: utf-8 -*-
"""보안 뉴스 수집기: 국내외 출처에서 새 글을 모아 웹페이지·텔레그램·메일로 보낸다.
표준 라이브러리만 사용 (설치할 것 없음).

환경변수 (없으면 해당 기능은 건너뜀)
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID   텔레그램 알림
  SMTP_USER, SMTP_PASS, MAIL_TO          Gmail 메일 (SMTP_PASS = Gmail 앱 비밀번호)
  KR_RELAY_URL, KR_RELAY_KEY             국내 사이트가 막힐 때만 쓰는 집 중계기 (주소·열쇠, 깃허브 비밀값에만)
  KR_PROXY                               (예비) 일반 프록시 방식
  PAGE_URL                               위젯 웹페이지 주소 (알림에 링크로 넣음)
"""
import datetime as dt
import email.utils
import html
import json
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.mime.text import MIMEText

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # 휴대용 파이썬은 옆 파일을 못 찾아서
import summarize

BASE = os.path.dirname(os.path.abspath(__file__))
STATE_FILE = os.path.join(BASE, "state", "seen.json")
DOCS = os.path.join(BASE, "docs")
KST = dt.timezone(dt.timedelta(hours=9))
NOW = dt.datetime.now(dt.timezone.utc)
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"
WINDOW_HOURS = 36          # 이 시간보다 오래된 글은 새 글로 보지 않음
TELEGRAM_TOP = 15          # 텔레그램에 보낼 최대 건수

GNEWS_Q = urllib.parse.quote("해킹 OR 개인정보 유출 OR 랜섬웨어 OR 침해사고 OR 보안 취약점 when:1d")

SOURCES = [
    # 국내
    {"name": "보안뉴스", "region": "국내", "kind": "rss", "url": "https://cdn.boannews.com/rss/gn_rss_allArticle.xml"},
    {"name": "데일리시큐", "region": "국내", "kind": "rss", "url": "https://www.dailysecu.com/rss/allArticle.xml"},
    {"name": "KISA 보도자료", "region": "국내", "kind": "rss", "url": "https://kisa.or.kr/rss/402", "cat": "규제", "boost": 2},
    {"name": "KISA 공지", "region": "국내", "kind": "rss", "url": "https://kisa.or.kr/rss/401", "cat": "규제", "boost": 1},
    {"name": "구글뉴스", "region": "국내", "kind": "rss",
     "url": f"https://news.google.com/rss/search?q={GNEWS_Q}&hl=ko&gl=KR&ceid=KR:ko"},
    {"name": "보호나라 보안공지", "region": "국내", "kind": "board", "cat": "취약점", "boost": 6,
     "url": "https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133",
     "base": "https://www.boho.or.kr", "link_re": r'href="(/kr/bbs/view\.do\?[^"]*nttId=\d+)"'},
    {"name": "과기정통부", "region": "국내", "kind": "board", "cat": "규제", "boost": 1, "lv": "H", "why": "정부 보도자료",
     "url": "https://www.msit.go.kr/bbs/list.do?sCode=user&mPid=208&mId=307",
     "base": "https://www.msit.go.kr", "link_re": r'href="(/bbs/view\.do\?[^"]*nttSeqNo=\d+)"',
     "only_kw": True},
    {"name": "개인정보위", "region": "국내", "kind": "board", "cat": "규제", "boost": 4, "lv": "H", "why": "정부 보도자료",
     "url": "https://www.pipc.go.kr/np/cop/bbs/selectBoardList.do?bbsId=BS074&mCode=C020010000",
     "base": "https://www.pipc.go.kr", "link_re": r'href="(/np/cop/bbs/selectBoardArticle\.do\?[^"]*nttId=\d+)"'},
    # 방송미디어통신위원회 보도자료 게시판 (2026-12-19 확인: kmcc.go.kr, RSS 없음)
    {"name": "방미통위", "region": "국내", "kind": "board", "cat": "규제", "boost": 3, "lv": "H", "why": "정부 보도자료",
     "url": "https://www.kmcc.go.kr/user.do?boardId=1113&page=A05030000&dc=K05030000",
     "base": "https://www.kmcc.go.kr", "link_re": r'href="(/user\.do[^"]*?boardId=1113[^"]*?boardSeq=\d+)"',
     "only_kw": True, "date_span": 2500},
    # LG유플러스 뉴스룸 > 프레스센터 > 보도자료 (RSS 없음, 목록 화면에서 읽음)
    {"name": "LG유플러스 보도자료", "region": "국내", "kind": "board", "boost": 3, "lv": "H", "why": "회사 보도자료",
     "url": "https://news.lguplus.com/category/%ed%94%84%eb%a0%88%ec%8a%a4%ec%84%bc%ed%84%b0/%eb%b3%b4%eb%8f%84%ec%9e%90%eb%a3%8c",
     "base": "https://news.lguplus.com", "link_re": r'href="\s*(https://news\.lguplus\.com/\d+)"\s+class="post-title"'},
    {"name": "구글뉴스(통신)", "region": "국내", "kind": "rss",
     "url": "https://news.google.com/rss/search?q=" + urllib.parse.quote('미디어로그 OR "U+유모바일" OR 알뜰폰 OR MVNO when:1d')
            + "&hl=ko&gl=KR&ceid=KR:ko"},
    # 해외
    {"name": "CISA KEV", "region": "해외", "kind": "kev", "cat": "취약점", "boost": 7, "lv": "H", "why": "실제 악용",
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
    {"name": "NVD 치명적 CVE", "region": "해외", "kind": "nvd", "cat": "취약점", "boost": 0,
     "url": "https://services.nvd.nist.gov/rest/json/cves/2.0"},
    # CISA 권고(all.xml)는 파이썬 접속을 403으로 막아 제외. 대신 전용 Gmail로 구독한 CISA 메일을 읽음.
    {"name": "CISA 권고(메일)", "region": "해외", "kind": "imap", "cat": "취약점", "boost": 3},
    {"name": "BleepingComputer", "region": "해외", "kind": "rss", "url": "https://www.bleepingcomputer.com/feed/"},
    {"name": "The Hacker News", "region": "해외", "kind": "rss", "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"name": "SecurityWeek", "region": "해외", "kind": "rss", "url": "https://www.securityweek.com/feed/"},
]

# 분류·중요도 낱말
CAT_KW = {
    "취약점": ["cve-", "취약점", "패치", "업데이트 권고", "제로데이", "zero-day", "0-day", "vulnerab", "exploit",
             "patch", "rce", "원격 코드", "flaw", "취약", "결함", "악용"],
    "사고": ["해킹", "유출", "랜섬웨어", "침해", "공격", "뚫", "보안 사고", "디도스", "ddos", "피싱", "악성코드", "breach", "ransomware",
            "hacked", "hacker", "해커", "leak", "stolen", "attack", "malware", "phishing", "compromise"],
    "규제": ["개인정보보호위원회", "개인정보위", "과기정통부", "과학기술정보통신부", "kisa", "과징금", "과태료", "고시",
            "개정", "법안", "시행령", "가이드라인", "안내서", "isms", "제재", "regulat", "fine", "sec ", "law"],
}
HOT_KW = ["긴급", "제로데이", "zero-day", "0-day", "actively exploited", "in the wild", "랜섬웨어", "ransomware",
          "유출", "과징금", "critical", "치명", "대규모", "breach"]
KR_KW = ["국내", "한국", "korea", "삼성", "samsung", "sk", "kt", "lg", "쿠팡", "네이버", "카카오", "현대", "은행", "카드"]
# 위험도 H 낱말 (제목·요약에 있으면 H)
BIZ_KW = ["미디어로그", "lg유플러스", "lgu+", "lg u+", "u+유모바일", "유플러스", "알뜰폰", "mvno"]
LINUX_KW = ["linux", "리눅스", "커널", "kernel"]
SEC_KW = sum(CAT_KW.values(), []) + ["보안", "security", "개인정보", "사이버", "통신", "이용자 보호", "스팸", "위치정보"] + BIZ_KW


def log(*a):
    print(*a, flush=True)


def fetch(url, proxy=None, timeout=25):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "ko,en;q=0.8"})
    with opener.open(req, timeout=timeout) as r:
        raw = r.read()
        cs = r.headers.get_content_charset() or "utf-8"
    try:
        return raw.decode(cs, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def fetch_src(src, url=None):
    """국내 출처는 직접 접속이 실패하면 KR_PROXY(집 중계기)로 다시 시도."""
    url = url or src["url"]
    proxy = os.environ.get("KR_PROXY", "").strip()
    if os.environ.get("RELAY_TEST") == "1" and src["name"] == "과기정통부" and relay_ready():
        log(f"  {src['name']}: 중계기 시험 (직접 접속 건너뜀)")
        return fetch_relay(url)
    try:
        return fetch(url)
    except Exception as e:
        # 과기정통부·개인정보위가 해외 서버에서 가끔 시간 초과 → 10초 쉬고 더 길게 한 번 더
        log(f"  {src['name']}: 1차 실패({type(e).__name__}) → 재시도")
        time.sleep(10)
        try:
            return fetch(url, timeout=45)
        except Exception:
            if src["region"] == "국내" and relay_ready():
                log(f"  {src['name']}: 재시도 실패 → 집 중계기로 시도")
                return fetch_relay(url)
            if src["region"] == "국내" and proxy:
                log(f"  {src['name']}: 재시도 실패 → 프록시로 시도")
                return fetch(url, proxy=proxy, timeout=45)
            raise


def relay_ready():
    return bool(os.environ.get("KR_RELAY_URL", "").strip() and os.environ.get("KR_RELAY_KEY", "").strip())


def fetch_relay(url):
    """집 중계기(국내 인터넷)로 페이지를 대신 연다. 국내 출처가 직접 실패했을 때만, 한 번만 부른다.
    주소·열쇠는 깃허브 비밀값에만 있고 코드·기록에는 남기지 않는다."""
    base = os.environ["KR_RELAY_URL"].strip().rstrip("/")
    req = urllib.request.Request(f"{base}/get?url={urllib.parse.quote(url, safe='')}",
                                 headers={"X-Key": os.environ["KR_RELAY_KEY"].strip(), "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=100) as r:
            st = r.headers.get("X-Status", "")
            raw = r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"중계기 응답 {e.code}" + (" (중계기 응답 없음)" if e.code == 504 else ""))
    if st and not st.startswith("2"):
        raise RuntimeError(f"중계기 경유 원래 사이트 상태 {st}")
    return raw.decode("utf-8", errors="replace")


def clean(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
        if d:
            return d if d.tzinfo else d.replace(tzinfo=KST)
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
                "%Y.%m.%d"):
        try:
            d = dt.datetime.strptime(s.replace("Z", "+0000") if "%z" in fmt else s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=KST)
        except Exception:
            continue
    m = re.search(r"(\d{4})[-.](\d{2})[-.](\d{2})", s)
    if m:
        return dt.datetime(int(m[1]), int(m[2]), int(m[3]), tzinfo=KST)
    return None


def get_rss(src):
    text = fetch_src(src)
    text = re.sub(r"^[^<]+", "", text)  # 앞쪽 공백·BOM 제거
    root = ET.fromstring(text.encode("utf-8"))
    out = []
    for it in root.iter():
        tag = it.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        g = {}
        for c in it:
            ct = c.tag.split("}")[-1]
            if ct == "link":
                g["link"] = c.attrib.get("href") or (c.text or "")
            elif ct in ("title", "pubDate", "published", "updated", "date", "description", "summary"):
                g.setdefault(ct, c.text or "")
        title = clean(g.get("title"))
        if not title:
            continue
        d = parse_date(g.get("pubDate") or g.get("published") or g.get("updated") or g.get("date"))
        out.append({"title": title, "link": (g.get("link") or "").strip(), "date": d,
                    "summary": clean(g.get("description") or g.get("summary"))[:200]})
    return out


def get_board(src):
    text = fetch_src(src)
    out = []
    for m in re.finditer(src["link_re"] + r"[^>]*>(.*?)</a>", text, re.S):
        href, inner = html.unescape(m.group(1)), m.group(2)
        href = re.sub(r";jsessionid=[^?#]*", "", href)  # 접속마다 바뀌는 세션값은 빼야 같은 글로 알아봄
        t = re.search(r'<p class="title"[^>]*>(.*?)</p>', inner, re.S)
        inner = t.group(1) if t else re.sub(r'<span class="new">.*?</span>', "", inner, flags=re.S)
        title = clean(inner)
        if not title:
            continue
        after = text[m.end(): m.end() + src.get("date_span", 1500)]
        dm = re.search(r"(20\d{2}[-.]\d{2}[-.]\d{2})", after)
        out.append({"title": title, "link": urllib.parse.urljoin(src["base"], href),
                    "date": parse_date(dm.group(1)) if dm else None, "summary": ""})
    return out


def get_kev(src):
    data = json.loads(fetch_src(src))
    out = []
    for v in data.get("vulnerabilities", []):
        d = parse_date(v.get("dateAdded"))
        if not d or (NOW - d).total_seconds() > 48 * 3600:
            continue
        cve = v.get("cveID", "")
        out.append({"title": f"[실제 악용] {cve} {v.get('vendorProject', '')} {v.get('product', '')} - "
                             f"{v.get('vulnerabilityName', '')}",
                    "link": f"https://nvd.nist.gov/vuln/detail/{cve}", "date": d,
                    "summary": (v.get("shortDescription") or "")[:200]})
    return out


def get_nvd(src):
    start = (NOW - dt.timedelta(hours=WINDOW_HOURS)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    end = NOW.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    # 치명적(9.0 이상) 6건 + 위험 높음(7.0~8.9) 4건. 2026-12-19 기준 36시간에 치명적 23건·높음 86건이라
    # 다 받으면 H가 넘쳐서 점수 높은 순으로 자름 (무명 제품이 많음)
    out = []
    for sev, label, keep in (("CRITICAL", "치명적", 6), ("HIGH", "위험 높음", 4)):
        if out:
            time.sleep(7)  # NVD는 열쇠 없이 30초에 5번까지
        url = f"{src['url']}?pubStartDate={start}&pubEndDate={end}&cvssV3Severity={sev}&resultsPerPage=200"
        data = json.loads(fetch_src(src, url))
        part = []
        for w in data.get("vulnerabilities", []):
            c = w.get("cve", {})
            desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            score, vec = "", ""
            for m in c.get("metrics", {}).get("cvssMetricV31", []) + c.get("metrics", {}).get("cvssMetricV30", []):
                score, vec = m.get("cvssData", {}).get("baseScore", ""), m.get("cvssData", {}).get("vectorString", "")
                break
            part.append({"title": f"[{label} {score}] {c.get('id')} {desc[:90]}",
                         "link": f"https://nvd.nist.gov/vuln/detail/{c.get('id')}",
                         "date": parse_date(c.get("published", "")[:19].replace("T", " ")) or NOW,
                         "summary": desc[:200], "_s": float(score or 0),
                         "_vec": [vec, float(score)] if vec else None})
        part.sort(key=lambda x: -x["_s"])
        out += part[:keep]
    return out


def parse_cisa_mail(raw):
    """메일 원문(bytes) → 제목·링크·날짜. 시험하기 쉽게 따로 뺌."""
    import email as _email
    from email.header import decode_header, make_header
    msg = _email.message_from_bytes(raw)
    subject = clean(str(make_header(decode_header(msg.get("Subject", "")))))
    body = ""
    for part in msg.walk():
        if part.get_content_type() in ("text/html", "text/plain"):
            p = part.get_payload(decode=True) or b""
            body += p.decode(part.get_content_charset() or "utf-8", errors="replace")
    # 개인정보 보호: 메일 링크에는 구독자별 추적값이 붙을 수 있으므로
    # 추적 링크를 풀어 www.cisa.gov 주소만 꺼내고, ?뒤(추적값)·#뒤는 모두 잘라 공개 자료에 남기지 않는다.
    cands = []
    for raw_link in re.findall(r'https?://[^\s"\'<>]+', html.unescape(body)):
        u = urllib.parse.unquote(raw_link)
        m = re.search(r"https://www\.cisa\.gov/[^\s\"'<>?#&]*", u)
        if m:
            cands.append(m.group(0).rstrip("/"))
    news = [c for c in cands if "/news-events/" in c]
    link = news[0] if news else "https://www.cisa.gov/news-events/cybersecurity-advisories"
    return {"title": subject, "link": link, "date": parse_date(msg.get("Date")), "summary": ""}


def get_imap(src):
    """전용 Gmail(SMTP_USER) 받은편지함에서 CISA가 보낸 최근 메일을 읽기 전용으로 가져옴.
    메일 상태(읽음 표시 등)는 바꾸지 않음."""
    import imaplib
    user, pw = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASS")
    if not (user and pw):
        return []
    since = (NOW - dt.timedelta(days=3)).strftime("%d-%b-%Y")
    out = []
    with imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=30) as m:
        m.login(user, pw)
        m.select("INBOX", readonly=True)
        # 보내는 주소: cisa@messages.cisa.gov (2026-12-18 구독 확인 메일로 확인)
        _, data = m.search(None, f'(SINCE {since} FROM "messages.cisa.gov")')
        for num in data[0].split()[-30:]:
            _, msg_data = m.fetch(num, "(BODY.PEEK[])")
            it = parse_cisa_mail(msg_data[0][1])
            # 구독 안내·변경 확인 같은 관리 메일은 뺌
            if re.search(r"subscri|welcome|confirm|preferences|unsubscribe", it["title"], re.I):
                continue
            out.append(it)
    return out


KIND = {"rss": get_rss, "board": get_board, "kev": get_kev, "nvd": get_nvd, "imap": get_imap}


def hit(w, text):
    """낱말 찾기. 영어 낱말은 낱말 첫머리에서만 맞춤 ('flaws' 속 'law', 'define' 속 'fine' 오분류 방지)."""
    if w.isascii() and w[:1].isalpha():
        return re.search(r"(?<![a-z])" + re.escape(w), text) is not None
    return w in text


def classify(item, src):
    low = (re.sub(r"^\[[^\]]*\]\s*", "", item["title"]) + " " + item["summary"]).lower()  # [치명적 9.8] 같은 머리표는 점수에서 뺌
    cat = src.get("cat")
    if not cat:  # 제목으로 먼저 분류, 제목에 단서가 없을 때만 요약문까지 봄
        cat = "일반"
        for text in (item["title"].lower(), low):
            best = max(CAT_KW, key=lambda k: sum(hit(w, text) for w in CAT_KW[k]))
            if any(hit(w, text) for w in CAT_KW[best]):
                cat = best
                break
    score = src.get("boost", 0)
    score += 2 * sum(hit(w, low) for w in HOT_KW)
    if any(hit(w, low) for w in KR_KW):
        score += 1
    if re.search(r"cve-\d{4}-\d+", low):
        score += 1
    if src["kind"] == "imap" and re.search(r"\bics\b|industrial control", low):
        score -= 2  # CISA 산업제어 권고는 주 10건 넘게 와서 중요도를 낮춤 (텔레그램 상위를 덮지 않게)
    return cat, score


def risk(item, src, cat):
    """위험도 H/M/L (기준: 작업기록 2026-12-19 위험도 절). 어느 기준에도 안 걸리면 ''.
    반환: (등급, 이유)"""
    text = (item["title"] + " " + item.get("summary", "")).lower()
    if src.get("lv"):
        return src["lv"], src.get("why", "")
    if any(hit(w, text) for w in BIZ_KW):
        return "H", "통신 관련"
    vuln = cat == "취약점" or re.search(r"cve-\d{4}-\d+", text)
    # 커널은 윈도우 커널 글도 있어 윈도우가 같이 나오면 리눅스로 보지 않음
    if vuln and (any(hit(w, text) for w in ("linux", "리눅스"))
                 or (any(hit(w, text) for w in ("커널", "kernel")) and not re.search(r"windows|윈도우", text))):
        return "H", "리눅스"
    # 실제 공격에 쓰이는 취약점은 CISA KEV와 같은 급으로 H
    if vuln and re.search(r"exploited|in the wild|under (?:active )?attack|targeted in attacks|zero-day|0-day|제로데이|공격에 악용|실제 악용|악용 중|악용되고", text):
        return "H", "실제 악용"
    m = re.search(r"\[(?:치명적|위험 높음) (\d+(?:\.\d+)?)\]", item["title"])
    if m:
        scores = [float(m.group(1))]
    else:  # 기사 속 'CVSS 9.8', 'CVSS score: 9.8' — 'CVSS 3.1'·'CVSS v4.0' 같은 판 번호는 빼고 가장 높은 점수
        t2 = re.sub(r"cvss\s*v?[234]\.[01](?![0-9])", "cvss ", text)
        scores = [float(x) for x in re.findall(r"cvss[^0-9]{0,30}(\d{1,2}\.\d)", t2)]
    scores = [x for x in scores if 0 < x <= 10]
    if scores:
        s = max(scores)
        return ("H" if s >= 7 else "M" if s >= 4 else "L"), f"CVSS {s:g}"
    if vuln:
        return "M", "취약점"
    if cat == "사고":
        return "M", "해킹 사례"
    if cat == "규제":
        return ("M", "국내 규제") if item.get("region", src.get("region")) == "국내" else ("L", "해외 규제")
    return "", ""


def norm_title(t):
    t = re.sub(r"\s+-\s+[^-]{1,30}$", "", t)  # 구글뉴스 " - 매체명" 제거
    return re.sub(r"[\W_]+", "", t.lower())[:60]


LV_ORDER = {"H": 0, "M": 1, "L": 2}


def rebuild_page():
    """수집·발송 없이 docs/news.json 의 글마다 위험도를 다시 매기고 docs/index.html 을 다시 만든다.
    (밤·이른 아침에 화면만 고칠 때 사용: python collect.py --rebuild-page)"""
    hist_file = os.path.join(DOCS, "news.json")
    with open(hist_file, encoding="utf-8") as f:
        data = json.load(f)
    by_name = {s["name"]: s for s in SOURCES}
    for r in data["runs"]:
        for it in r["items"]:
            src = by_name.get(it["source"])
            if src:  # 분류 기준이 바뀌었을 수 있으니 분류·점수도 다시 매김
                it["cat"], it["score"] = classify(it, src)
            it["lv"], it["why"] = risk(it, src or {"region": it.get("region", "")}, it.get("cat", "일반"))
    with open(hist_file, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    write_page(data["runs"], data["updated"])
    n = [it["lv"] for r in data["runs"] for it in r["items"]]
    log(f"화면 다시 만듦: H {n.count('H')} · M {n.count('M')} · L {n.count('L')} · 없음 {n.count('')}")


def add_summaries(runs, **kw):
    """규제·H 글 요약 채우기. 요약이 잘못돼도 수집·알림은 멈추지 않는다."""
    try:
        summarize.fill(runs, UA, log, relay=fetch_relay if relay_ready() else None, **kw)
    except Exception as e:
        log(f"요약: 건너뜀 - {type(e).__name__}: {e}")
    for r in runs:
        for it in r["items"]:
            it.pop("_vec", None)


def fill_summaries():
    """수집·발송 없이 이미 모은 글의 요약만 채우고 화면을 다시 만든다: python collect.py --fill-summaries"""
    hist_file = os.path.join(DOCS, "news.json")
    with open(hist_file, encoding="utf-8") as f:
        data = json.load(f)
    add_summaries(data["runs"], budget=3000, nvd_max=200)
    with open(hist_file, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    write_page(data["runs"], data["updated"])


def main():
    if "--rebuild-page" in sys.argv:
        return rebuild_page()
    if "--fill-summaries" in sys.argv:
        return fill_summaries()
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    os.makedirs(DOCS, exist_ok=True)
    first_run = not os.path.exists(STATE_FILE)
    seen = {}
    if not first_run:
        with open(STATE_FILE, encoding="utf-8") as f:
            seen = json.load(f)

    new_items, status = [], []
    seen_titles = set()
    for src in SOURCES:
        try:
            items = KIND[src["kind"]](src)
            status.append({"name": src["name"], "ok": True, "count": len(items)})
            log(f"{src['name']}: {len(items)}건")
        except Exception as e:
            status.append({"name": src["name"], "ok": False, "error": type(e).__name__})
            log(f"{src['name']}: 실패 - {e}")
            continue
        for it in items:
            if not re.match(r"https?://", it["link"] or "", re.I):
                continue  # javascript:·file: 같은 주소가 든 글은 받지 않음
            key = it["link"]
            if key in seen:
                continue
            seen[key] = NOW.isoformat()
            win = 60 if src["kind"] in ("kev", "board") else WINDOW_HOURS  # 날짜만 있는 출처는 넉넉히
            if it["date"] and (NOW - it["date"]).total_seconds() > win * 3600:
                continue
            low = (it["title"] + " " + it["summary"]).lower()
            if src.get("only_kw") and not any(hit(w, low) for w in SEC_KW):
                continue
            nt = norm_title(it["title"])
            if nt in seen_titles:
                continue
            seen_titles.add(nt)
            cat, score = classify(it, src)
            lv, why = risk(it, src, cat)
            new_items.append({"title": it["title"], "link": it["link"], "source": src["name"],
                              "region": src["region"], "cat": cat, "score": score, "lv": lv, "why": why,
                              "date": (it["date"] or NOW).astimezone(KST).strftime("%m-%d %H:%M"),
                              "summary": it["summary"], "_vec": it.get("_vec")})

    new_items.sort(key=lambda x: (LV_ORDER.get(x["lv"], 3), -x["score"]))

    # 오래된 기록 정리 (14일)
    cutoff = NOW - dt.timedelta(days=14)
    seen = {k: v for k, v in seen.items() if dt.datetime.fromisoformat(v) > cutoff}
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(seen, f, ensure_ascii=False)

    run_at = NOW.astimezone(KST).strftime("%Y-%m-%d %H:%M")
    # 최근 7일치 누적 (웹페이지용)
    hist_file = os.path.join(DOCS, "news.json")
    hist = []
    if os.path.exists(hist_file):
        with open(hist_file, encoding="utf-8") as f:
            hist = json.load(f).get("runs", [])
    hist.insert(0, {"run_at": run_at, "items": new_items, "status": status})
    hist = hist[:21]
    add_summaries(hist)
    with open(hist_file, "w", encoding="utf-8") as f:
        json.dump({"updated": run_at, "runs": hist}, f, ensure_ascii=False, indent=1)
    write_page(hist, run_at)

    log(f"새 글 {len(new_items)}건 (첫 실행: {first_run})")
    if "--no-send" in sys.argv:
        return
    send_telegram(new_items, status, run_at)
    send_mail(new_items, status, run_at)


# ---------------- 웹페이지 (위젯) ----------------
def write_page(hist, run_at):
    tpl_path = os.path.join(BASE, "page_template.html")
    with open(tpl_path, encoding="utf-8") as f:
        tpl = f.read()
    data = json.dumps({"updated": run_at, "runs": hist}, ensure_ascii=False).replace("<", "\\u003c")  # 글 속 태그가 화면 코드로 읽히지 않게
    with open(os.path.join(DOCS, "index.html"), "w", encoding="utf-8") as f:
        f.write(tpl.replace("/*__DATA__*/null", data))


# ---------------- 텔레그램 ----------------
CAT_ICON = {"취약점": "🛠", "사고": "🚨", "규제": "📜", "일반": "📰"}


def send_telegram(items, status, run_at):
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not token:
        log("텔레그램: 설정 없음, 건너뜀")
        return
    if not chat:
        # 채팅 ID를 아직 모를 때: 봇에게 말을 건 사람이 딱 한 명이면 그 대화방에 ID를 알려 줌 (로그에는 안 남김)
        try:
            up = json.loads(urllib.request.urlopen(f"https://api.telegram.org/bot{token}/getUpdates", timeout=20).read())
            chats = {u["message"]["chat"]["id"] for u in up.get("result", []) if "message" in u
                     and u["message"]["chat"].get("type") == "private"}
            if len(chats) == 1:
                cid = chats.pop()
                body = urllib.parse.urlencode({"chat_id": cid, "text": f"이 대화방의 채팅 ID: {cid}\n"
                                               "깃허브 비밀값 TELEGRAM_CHAT_ID 칸에 이 숫자를 넣어 주세요."}).encode()
                urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", body, timeout=20).read()
                log("텔레그램: 채팅 ID 안내 메시지를 보냄")
            else:
                # 공개 실행 기록에 봇 아이디 등은 남기지 않음
                log(f"텔레그램: 채팅 ID 없음 (개인 대화방 {len(chats)}곳 - 한 곳이어야 함)")
        except Exception as ex:
            log(f"텔레그램: 채팅 ID 찾기 실패 - {ex}")
        return
    if not items:
        log("텔레그램: 새 글 없음, 안 보냄")
        return
    e = html.escape
    lines = [f"<b>보안 뉴스 {run_at}</b> · 새 글 {len(items)}건"]
    for it in items[:TELEGRAM_TOP]:
        tag = f"<b>[{it['lv']}]</b> " if it.get("lv") else ""
        lines.append(f"{tag}{CAT_ICON.get(it['cat'], '📰')} [{it['region']}·{it['cat']}] "
                     f"<a href=\"{e(it['link'])}\">{e(it['title'][:110])}</a> <i>{e(it['source'])}</i>")
    if len(items) > TELEGRAM_TOP:
        lines.append(f"…외 {len(items) - TELEGRAM_TOP}건")
    page = os.environ.get("PAGE_URL")
    if page:
        lines.append(f"\n<a href=\"{e(page)}\">전체 보기</a>")
    fails = [s["name"] for s in status if not s["ok"]]
    if fails:
        lines.append("⚠ 수집 실패: " + ", ".join(fails))
    text = "\n".join(lines)[:4000]
    body = urllib.parse.urlencode({"chat_id": chat, "text": text, "parse_mode": "HTML",
                                   "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", body, timeout=20).read()
        log("텔레그램: 보냄")
    except Exception as ex:
        log(f"텔레그램: 실패 - {ex}")


# ---------------- 메일 ----------------
def send_mail(items, status, run_at):
    user, pw, to = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASS"), os.environ.get("MAIL_TO")
    if not (user and pw and to):
        log("메일: 설정 없음, 건너뜀")
        return
    if not items:
        log("메일: 새 글 없음, 안 보냄")
        return
    e = html.escape
    lv_style = {"H": "background:#FF6A1A;color:#10306F", "M": "background:#1E5BD8;color:#FFFFFF",
                "L": "color:#1E5BD8;border:1.5px solid #1E5BD8"}

    def tag(lv):
        return (f"<span style='display:inline-block;min-width:20px;padding:1px 5px;border-radius:5px;"
                f"font-weight:800;text-align:center;{lv_style[lv]}'>{lv}</span>" if lv in lv_style else "")
    rows = "".join(
        f"<tr><td style='padding:6px;border:1px solid #2F5FA8;text-align:center'>{tag(it.get('lv'))}</td>"
        f"<td style='padding:6px;border:1px solid #2F5FA8'>{e(it['region'])}·{e(it['cat'])}</td>"
        f"<td style='padding:6px;border:1px solid #2F5FA8'><a href='{e(it['link'])}'>{e(it['title'])}</a></td>"
        f"<td style='padding:6px;border:1px solid #2F5FA8'>{e(it['source'])}</td>"
        f"<td style='padding:6px;border:1px solid #2F5FA8'>{e(it['date'])}</td></tr>" for it in items)
    fails = [s["name"] for s in status if not s["ok"]]
    page = os.environ.get("PAGE_URL", "")
    body = (f"<h2 style='color:#111827'>보안 뉴스 {run_at} · 새 글 {len(items)}건</h2>"
            + (f"<p><a href='{e(page)}'>웹페이지에서 보기</a></p>" if page else "")
            + "<table style='border-collapse:collapse;font-size:14px'>"
              "<tr style='background:#111827;color:#A3E635'><th>위험도</th><th>분류</th><th>제목</th><th>출처</th><th>시각</th></tr>"
            + rows + "</table>"
            + (f"<p style='color:#E8400F'>수집 실패: {e(', '.join(fails))}</p>" if fails else ""))
    msg = MIMEText(body, "html", "utf-8")
    msg["Subject"] = f"[보안뉴스] {run_at} 새 글 {len(items)}건"
    msg["From"], msg["To"] = user, to
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ssl.create_default_context(), timeout=30) as s:
            s.login(user, pw)
            s.sendmail(user, [x.strip() for x in to.split(",")], msg.as_string())
        log("메일: 보냄")
    except Exception as ex:
        log(f"메일: 실패 - {ex}")


if __name__ == "__main__":
    main()
