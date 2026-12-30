# -*- coding: utf-8 -*-
"""요약 만들기: 규제 글과 위험도 H 글의 원문을 열어 핵심 문장과 사실(점수·조치 기한)을 뽑는다.
AI를 쓰지 않는다. 문장은 원문 그대로 골라 오고, 사실은 CISA KEV·NVD 공식 자료에서 가져온다.
결과는 글마다 it["sum"] = {"lines": [문장], "facts": [[이름, 값]], "lang": "ko"|"en"} 로 저장.
못 읽은 글은 it["sum_try"] 횟수만 올리고, 3번까지 다음 수집 때 다시 시도한다.
"""
import html
import io
import ipaddress
import json
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
GOV = {"과기정통부", "개인정보위", "방미통위", "KISA 보도자료", "KISA 공지", "LG유플러스 보도자료"}  # 기관·회사가 직접 낸 글
MAX_TRY = 3
RELAY_HOSTS = (".msit.go.kr", ".pipc.go.kr", ".kmcc.go.kr", ".kisa.or.kr", "news.lguplus.com")  # 집 중계기로 열어도 되는 곳만

NOISE = re.compile(r"사진 설명|사진=|다음과 같다|저작권|무단\s?전재|재배포|구독|뉴스레터|쿠키|로그인|회원가입|첨부파일|바로보기|누리집|게시판|기자\s?=|"
                   r"copyright|all rights reserved|subscribe|newsletter|cookie|sign up|advertisement|follow us|"
                   r"related\s?:|appeared first|javascript|function\s?\(|[\w.]+@[\w.]+|\d{2,4}-\d{3,4}-\d{4}", re.I)
KEY = re.compile(r"과징금|과태료|시정명령|의무|시행|개정|발간|마련|의결|부과|제재|권고|기한|까지|대상|유출|취약점|패치|업데이트|"
                 r"악용|공격|patch|update|exploit|attack|affected|versions?|breach|fine[ds]?\b|regulat|require", re.I)
NUM = re.compile(r"\d[\d,.]*\s?(?:억|만|천|원|명|건|개|곳|%|일|월|년|million|billion|users|records)")


def _text_lines(page):
    """화면 글을 줄 단위로. 문단·줄바꿈 표시를 줄 경계로 본다."""
    page = re.sub(r"<!--.*?-->", " ", page, flags=re.S)
    page = re.sub(r"<(script|style|noscript|header|footer|nav|aside|form|figcaption)\b.*?</\1>", " ", page, flags=re.S | re.I)
    page = re.sub(r"</?(?:p|div|br|li|tr|td|h\d|section|article|ul|table)\b[^>]*>", "\n", page, flags=re.I)
    page = html.unescape(re.sub(r"<[^>]+>", "", page))
    return [re.sub(r"\s+", " ", x).strip() for x in page.split("\n") if x.strip()]


def _sentences(lines):
    out = []
    for ln in lines:
        for s in re.split(r"(?<=[가-힣]\.)\s+|(?<=[a-z0-9)\"”][.!?])\s+(?=[A-Z\"“])", ln):
            s = re.sub(r"^(?:[\[(][^\])]{0,30}(?:기자|뉴스|일보|신문)\s?[\])]|[\s□○◦■▶*※·ㆍ-])+", "", s).strip()
            if 30 <= len(s) <= 420 and re.search(r"(?:[.!?][\"”']?|[음임함됨])$", s) and not NOISE.search(s) and s not in out:
                out.append(s)
    return out


def _words(title):
    t = re.sub(r"\s+-\s+[^-]{1,30}$", "", title)
    return {w[:4].lower() if re.search("[가-힣]", w) else w.lower() for w in re.findall(r"[가-힣]{2,}|[A-Za-z][\w-]{3,}", t)}


def _cut(s, n):
    if len(s) <= n:
        return s
    return re.sub(r"\s+\S*$", "", s[:n]).rstrip(" ,·") + "…"


def pick(lines, title, official):
    """핵심 문장 고르기: 첫 문장(기사 첫머리) + 제목 낱말·숫자·의무 낱말이 많은 문장. 원문 순서를 지킨다.
    언론 기사는 짧게(2문장), 기관·회사가 직접 낸 글은 4문장까지."""
    bare = lambda t: re.sub(r"[\W_]+", "", t)
    head = bare(re.sub(r"\s+-\s+[^-]{1,30}$", "", title))
    sents = [s for s in _sentences(lines) if bare(s) not in head and head not in bare(s)]
    words = _words(title)
    rel = [sum(w in s.lower() for w in words) for s in sents]
    need = 1 if len(words) < 4 else 2
    start = next((k for k, r in enumerate(rel) if r >= need), None)  # 제목과 닿는 첫 문장부터가 본문
    if start is None:
        return []
    pool = list(range(start, min(len(sents), start + 24)))
    score = {k: rel[k] + 1.5 * bool(NUM.search(sents[k])) + min(3, len(KEY.findall(sents[k]))) - (k - start) * .15
             - 2 * bool(re.match(r"[“\"'‘]", sents[k]))  # 인용문은 뒤로
             for k in pool}
    keep, limit = (4, 170) if official else (2, 200)
    best = [start] + sorted(pool[1:], key=lambda k: -score[k])[:keep - 1]
    return [_cut(sents[k], limit) for k in sorted(best)]


class Unsafe(Exception):
    """열면 안 되는 주소"""


def check_url(url):
    """기사 주소는 남이 적어 넣은 값이라 그대로 믿지 않는다. 인터넷의 http(s) 주소만 연다.
    file:// 로 서버 안 파일(비밀값이 든 환경변수 등)을 읽히거나 서버 내부 주소로 들어가는 것을 막는다."""
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.port not in (None, 80, 443):
        raise Unsafe("허용하지 않는 주소")
    for info in socket.getaddrinfo(u.hostname, u.port or 443, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(info[4][0].split("%")[0]).is_global:
            raise Unsafe("내부 주소")


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)  # 다른 주소로 넘길 때도 같은 검사
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(_SafeRedirect)


def _raw(url, ua, data=None, timeout=20):
    check_url(url)
    h = {"User-Agent": ua, "Accept-Language": "ko,en;q=0.8"}
    if data:
        h["Content-Type"] = "application/x-www-form-urlencoded;charset=UTF-8"
    with OPENER.open(urllib.request.Request(url, data, h), timeout=timeout) as r:
        raw = r.read(6_000_000)
        cs = r.headers.get_content_charset()
    return raw, cs


def _decode(raw, cs):
    if not cs:
        m = re.search(rb"charset=[\"']?([\w-]+)", raw[:3000], re.I)
        cs = m.group(1).decode() if m else "utf-8"
    try:
        return raw.decode(cs, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def google_real_url(link, ua):
    """구글뉴스 중간 주소 → 언론사 원래 주소."""
    gid = link.split("/articles/")[1].split("?")[0]
    page = _decode(*_raw("https://news.google.com/rss/articles/" + gid, ua))
    sg, ts = re.search(r'data-n-a-sg="([^"]+)"', page), re.search(r'data-n-a-ts="(\d+)"', page)
    if not (sg and ts):
        raise RuntimeError("구글뉴스 주소 풀기 실패")
    inner = ["garturlreq", [["X", "X", ["X", "X"], None, None, 1, 1, "US:en", None, 1, None, None, None, None, None, 0, 1],
                            "X", "X", 1, [1, 1, 1], 1, 1, None, 0, 0, None, 0], gid, int(ts[1]), sg[1]]
    body = urllib.parse.urlencode({"f.req": json.dumps([[["Fbv4je", json.dumps(inner)]]])}).encode()
    text = _decode(*_raw("https://news.google.com/_/DotsSplashUi/data/batchexecute", ua, body))
    m = re.search(r'\[\["wrb\.fr".*', text)
    res = json.loads(json.loads(m.group(0))[0][2]) if m else []
    if len(res) < 2 or not str(res[1]).startswith("http"):
        raise RuntimeError("구글뉴스 주소 풀기 실패")
    return res[1]


def hwpx_lines(raw):
    """한글(hwpx) 첨부 = 압축 파일 안의 XML. 문단 글자만 읽는다."""
    out, left = [], 30_000_000  # 풀었을 때 크기 합계 한도 (압축 폭탄 방지)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for n in sorted(x for x in z.namelist() if re.match(r"Contents/section\d+\.xml$", x)):
            left -= z.getinfo(n).file_size
            if left < 0:
                break
            xml = z.read(n).decode("utf-8", errors="replace")
            for p in re.split(r"</hp:p>", xml):
                t = "".join(re.findall(r"<hp:t(?: [^>]*)?>(.*?)</hp:t>", p, re.S))
                t = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", t))).strip()
                if t:
                    out.append(t)
    return out


def _p_lines(page):
    """화면 구조가 특이해 본문이 통째로 빠지는 곳(The Hacker News 등)은 문단(p)만 읽는다."""
    page = re.sub(r"<(script|style)\b.*?</\1>", " ", page, flags=re.S | re.I)
    return _text_lines("\n".join(re.findall(r"<p(?:\s[^>]*)?>.*?</p>", page, re.S | re.I)))


def _meta_lines(page):
    """본문을 못 찾으면 기사 스스로 적어 둔 소개글."""
    for tag in re.findall(r"<meta\b[^>]*description[^>]*>", page, re.I):
        m = re.search(r'content="([^"]{40,})"', tag)
        if m:
            t = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
            return [_cut(x, 200) for x in re.split(r"(?<=다\.)\s+", t)[:2] if len(x) > 15]
    return []


class Later(Exception):
    """이번에는 건너뛰고 다음 수집 때 다시 (시도 횟수에 넣지 않음)"""


BLOCKED = []
GOOGLE = threading.Lock()   # 구글은 한 번에 하나씩, 1초 간격 (몰아서 부르면 429)


def lines_of(it, ua, relay=None):
    url, official = it["link"], it["source"] in GOV
    if "news.google.com" in url:
        with GOOGLE:
            if BLOCKED:
                raise Later()
            time.sleep(1)
            try:
                url = google_real_url(url, ua)
            except urllib.error.HTTPError as e:
                if e.code == 429:  # 너무 자주 불렀다는 응답 → 이번 수집에서는 구글을 더 부르지 않음
                    BLOCKED.append(1)
                    raise Later()
                raise
    page, cands = article_page(it, url, ua, relay)
    for lines in cands:
        got = pick(lines, it["title"], official)
        if got:
            return got
    return [] if official else _meta_lines(page)


def article_page(it, url, ua, relay=None):
    try:
        page = _decode(*_raw(url, ua))
    except Unsafe:
        raise
    except Exception:
        host = urllib.parse.urlsplit(url).hostname or ""
        if not (relay and it["source"] in GOV and host.endswith(RELAY_HOSTS)):
            raise
        page = relay(url)
    if it["source"] == "과기정통부":  # 본문이 첨부 한글 파일에만 있음
        m = re.search(r'href="(/ssm/file/fileDown\.do\?[^"]+)"[^>]*data-ext="hwpx"', page)
        if m:
            return page, [hwpx_lines(_raw("https://www.msit.go.kr" + html.unescape(m.group(1)), ua, timeout=40)[0])]
    for pat in (r'<td[^>]*class="(?:table_con|tbl_cnts)"[^>]*>(.*?)</td>',  # 방미통위·개인정보위 본문 칸
                r'<article\b[^>]*itemprop="articleBody"[^>]*>(.*?)</article>'):
        m = re.search(pat, page, re.S)
        if m and len(m.group(1)) > 300:
            return page, [_text_lines(m.group(1))]
    return page, [_text_lines(page), _p_lines(page)]


def cvss_words(vec, score):
    how = [t for k, t in (("AV:N", "인터넷으로 공격 가능"), ("PR:N", "로그인 없이 가능"), ("UI:N", "사용자가 누르지 않아도 됨"))
           if "/" + k in "/" + vec]
    out = [["CVSS 점수", f"{score:g} / 10"]]
    if how:
        out.append(["공격 조건", ", ".join(how)])
    return out


class Facts:
    """CVE 번호 → 사실 줄. KEV는 한 번만 받고, NVD는 30초 5번 제한에 맞춰 쉬며 부른다."""

    def __init__(self, ua, nvd_max):
        self.ua, self.nvd_left, self.kev, self.cache, self.last = ua, nvd_max, None, {}, 0

    def _kev(self, cve):
        if self.kev is None:
            try:
                data = json.loads(_raw(KEV_URL, self.ua, timeout=40)[0])
                self.kev = {v["cveID"]: v for v in data["vulnerabilities"]}
            except Exception:
                self.kev = {}
        return self.kev.get(cve)

    def _nvd(self, cve):
        if cve in self.cache:
            return self.cache[cve]
        if self.nvd_left <= 0:
            return []
        self.nvd_left -= 1
        time.sleep(max(0, 6.5 - (time.time() - self.last)))
        res = []
        try:
            c = json.loads(_raw(NVD_URL + cve, self.ua, timeout=30)[0])["vulnerabilities"][0]["cve"]
            mt = c.get("metrics", {})
            for m in mt.get("cvssMetricV31", []) + mt.get("cvssMetricV30", []) + mt.get("cvssMetricV40", []):
                res = cvss_words(m["cvssData"]["vectorString"], float(m["cvssData"]["baseScore"]))
                break
        except Exception:
            pass
        self.last = time.time()
        self.cache[cve] = res
        return res

    def of(self, text, vec=None):
        cves = list(dict.fromkeys(x.upper() for x in CVE_RE.findall(text)))
        if not cves:
            return []
        out = [["취약점 번호", ", ".join(cves[:3]) + (f" 외 {len(cves) - 3}건" if len(cves) > 3 else "")]]
        kev = next((k for k in map(self._kev, cves) if k), None)
        if kev:
            out.append(["제품", f"{kev['vendorProject']} {kev['product']}"])
            out.append(["실제 악용", "확인됨 (CISA 목록)"])
            out.append(["조치 기한", f"{kev['dueDate']} (미국 연방기관 기준)"])
            if kev.get("knownRansomwareCampaignUse") == "Known":
                out.append(["랜섬웨어", "사용된 적 있음"])
        if len(cves) == 1:  # 여러 건이면 어느 번호의 점수인지 헷갈리므로 적지 않음
            got = cvss_words(*vec) if vec else self._nvd(cves[0])
            m = re.search(r"\[(?:치명적|위험 높음) (\d+(?:\.\d+)?)\]", text)  # 공식 자료를 못 받으면 제목에 있는 점수
            out += got or ([["CVSS 점수", f"{float(m.group(1)):g} / 10"]] if m else [])
        return out


def wants(it):
    return it.get("cat") == "규제" or it.get("lv") == "H"


def fill(runs, ua, log, relay=None, budget=240, nvd_max=8):
    """요약이 필요한데 아직 없는 글을 채운다. budget 초를 넘기면 멈추고 다음 수집 때 이어 한다."""
    t0, facts, ok, bad = time.time(), Facts(ua, nvd_max), 0, 0
    todo = [it for r in runs for it in r["items"]
            if wants(it) and not it.get("sum") and it.get("sum_try", 0) < MAX_TRY]

    def work(it):
        if time.time() - t0 > budget:
            return None  # 시간 초과: 시도 횟수를 올리지 않고 다음 수집 때
        if "nvd.nist.gov" in it["link"]:
            return []
        try:
            return lines_of(it, ua, relay)
        except Later:
            return None
        except Exception as e:
            log(f"요약 실패 {it['source']}: {type(e).__name__} {getattr(e, 'code', '')}")
            return []

    with ThreadPoolExecutor(6) as ex:  # 원문은 서로 다른 사이트라 6개씩 함께 연다
        got = list(ex.map(work, todo))
    for it, lines in zip(todo, got):
        if lines is None:
            continue
        # 원문을 못 열면 출처가 준 짧은 소개글 (구글뉴스 소개글은 제목과 같아서 뺌)
        if not lines and len(it.get("summary", "")) > 60 and "news.google.com" not in it["link"]:
            lines = [_cut(it["summary"], 190)]
        fs = facts.of(it["title"] + " " + it.get("summary", ""), it.get("_vec"))
        if lines or fs:
            ko = bool(re.search("[가-힣]{2}", " ".join(lines)))
            it["sum"] = {"lines": lines, "facts": fs, "lang": "ko" if ko or not lines else "en"}
            it.pop("sum_try", None)
            ok += 1
        else:
            it["sum_try"] = it.get("sum_try", 0) + 1
            bad += 1
    log(f"요약: 새로 {ok}건, 못 읽음 {bad}건, 다음으로 미룸 {got.count(None)}건, {time.time() - t0:.0f}초")
    return ok, bad
