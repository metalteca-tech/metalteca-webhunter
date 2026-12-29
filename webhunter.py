#!/usr/bin/env python3
"""
WebHunter — bot de caça na web (somente biblioteca padrão do Python).

O que ele faz:
  hunt    caça um termo na web aberta (DuckDuckGo), GitHub e Hacker News,
          remove duplicados, pontua relevância e gera relatório .md/.json
  domain  reconhecimento PASSIVO de um domínio: DNS (DoH), subdomínios em
          certificados públicos (crt.sh), histórico (Wayback) e cabeçalhos
          HTTP/de segurança da página inicial. Sem port scan, sem brute
          force, sem exploração — use só em domínio seu ou autorizado.
  user    verifica se um username existe em plataformas públicas (OSINT de
          exposição própria; resultado é pista, não prova de identidade)
  watch   vigia termos e páginas; guarda o que já viu em SQLite e só avisa
          o que é NOVO (ou página que mudou). Opcional: webhook (Discord etc.)

Exemplos:
  python3 webhunter.py hunt "ESP32 automação residencial" --limit 10
  python3 webhunter.py domain exemplo.com.br
  python3 webhunter.py user meuusername
  python3 webhunter.py watch --config config.json --loop
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

VERSION = "1.0.0"
USER_AGENT = f"WebHunter/{VERSION} (bot local de estudo; uso responsavel)"
TIMEOUT = 15
BLOCKED_HOSTS = {"metadata.google.internal", "metadata.goog"}
BLOCKED_IPS = {"169.254.169.254", "fd00:ec2::254"}
# Redes realmente internas. Não usar ip.is_private: ele também marca faixas
# especiais públicas (ex.: 198.18.0.0/15, usada por alguns proxies de DNS),
# o que bloquearia sites legítimos.
PRIVATE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


# --------------------------------------------------------------------------- #
# Infra HTTP segura
# --------------------------------------------------------------------------- #
class FetchError(Exception):
    pass


def _host_is_blocked(host: str, allow_private: bool) -> str | None:
    """Retorna o motivo do bloqueio, ou None se pode buscar."""
    host_l = host.lower().rstrip(".")
    if host_l in BLOCKED_HOSTS:
        return "host de metadados de nuvem bloqueado"
    try:
        ip = ipaddress.ip_address(host_l)
        ips = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host_l, None)
        except socket.gaierror:
            return None  # deixa a busca falhar com o erro real de DNS
        ips = []
        for info in infos:
            try:
                ips.append(ipaddress.ip_address(info[4][0]))
            except ValueError:
                pass
    for ip in ips:
        if str(ip) in BLOCKED_IPS:
            return "IP de metadados de nuvem bloqueado"
        if not allow_private and any(ip in net for net in PRIVATE_NETWORKS):
            return f"{host} resolve para IP interno ({ip}); use --allow-private se for seu"
    return None


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private: bool):
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlparse(newurl).hostname or ""
        reason = _host_is_blocked(host, self.allow_private)
        if reason:
            raise FetchError(f"redirecionamento bloqueado: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class Response:
    status: int
    url: str
    headers: dict
    body: bytes

    @property
    def text(self) -> str:
        charset = "utf-8"
        ctype = self.headers.get("Content-Type", "")
        m = re.search(r"charset=([\w-]+)", ctype)
        if m:
            charset = m.group(1)
        return self.body.decode(charset, errors="replace")

    def json(self):
        return json.loads(self.text)


def fetch(url: str, *, headers: dict | None = None, data: bytes | None = None,
          method: str | None = None, allow_private: bool = False,
          timeout: int = TIMEOUT, max_bytes: int = 2_000_000) -> Response:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise FetchError(f"URL inválida ou esquema não permitido: {url}")
    reason = _host_is_blocked(parsed.hostname, allow_private)
    if reason:
        raise FetchError(reason)
    req_headers = {"User-Agent": USER_AGENT, "Accept-Language": "pt-BR,pt;q=0.9,en;q=0.8"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(_SafeRedirect(allow_private))
    last_error: Exception | None = None
    for attempt in range(2):
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(max_bytes + 1)[:max_bytes]
                return Response(resp.status, resp.geturl(),
                                dict(resp.headers.items()), body)
        except urllib.error.HTTPError as e:
            body = e.read(max_bytes) if e.fp else b""
            if e.code in (429, 502, 503) and attempt == 0:
                wait = min(int(e.headers.get("Retry-After", "2") or 2), 10) \
                    if (e.headers.get("Retry-After", "").isdigit()) else 2
                time.sleep(wait)
                last_error = e
                continue
            return Response(e.code, e.geturl() or url,
                            dict(e.headers.items()) if e.headers else {}, body)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_error = e
            if attempt == 0:
                time.sleep(1)
                continue
    raise FetchError(f"falha ao buscar {url}: {last_error}")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# hunt — caça de termo
# --------------------------------------------------------------------------- #
@dataclass
class Result:
    title: str
    url: str
    source: str
    snippet: str = ""
    score: float = 0.0
    extra: dict = field(default_factory=dict)


def normalize_url(url: str) -> str:
    p = urllib.parse.urlparse(url.strip())
    host = (p.hostname or "").lower().removeprefix("www.")
    path = re.sub(r"/+$", "", p.path) or "/"
    query = urllib.parse.parse_qsl(p.query)
    query = [(k, v) for k, v in query if not k.lower().startswith("utm_")]
    qs = urllib.parse.urlencode(sorted(query))
    return f"{host}{path}" + (f"?{qs}" if qs else "")


class _DDGParser(HTMLParser):
    """Extrai resultados do html.duckduckgo.com (result__a / result__snippet)."""

    def __init__(self):
        super().__init__()
        self.results: list[dict] = []
        self._cur: dict | None = None
        self._capture: str | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class", "")
        if tag == "a" and "result__a" in cls:
            href = a.get("href", "")
            m = re.search(r"[?&]uddg=([^&]+)", href)
            if m:
                href = urllib.parse.unquote(m.group(1))
            self._cur = {"title": "", "url": href, "snippet": ""}
            self._capture = "title"
        elif tag == "a" and "result__snippet" in cls and self._cur is not None:
            self._capture = "snippet"

    def handle_data(self, data):
        if self._cur is not None and self._capture:
            self._cur[self._capture] += data

    def handle_endtag(self, tag):
        if tag == "a" and self._capture == "title":
            self._capture = None
            if self._cur and self._cur["url"].startswith("http"):
                self.results.append(self._cur)
        elif tag == "a" and self._capture == "snippet":
            self._capture = None


def _strip_tags(fragment: str) -> str:
    return html.unescape(re.sub(r"\s+", " ",
                                re.sub(r"<[^>]+>", " ", fragment))).strip()


def parse_bing(page: str, limit: int) -> list[Result]:
    """Resultados do Bing (li.b_algo); desfaz o redirect /ck/a?u=a1<base64>."""
    import base64
    out = []
    for block in re.split(r'class="b_algo"', page)[1:]:
        m = re.search(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                      block, re.S)
        if not m:
            continue
        href, title = html.unescape(m.group(1)), _strip_tags(m.group(2))
        if "bing.com/ck/a" in href:
            u = urllib.parse.parse_qs(urllib.parse.urlparse(href).query).get("u", [""])[0]
            if u.startswith("a1"):
                try:
                    href = base64.urlsafe_b64decode(
                        u[2:] + "=" * (-len(u[2:]) % 4)).decode()
                except Exception:
                    continue
        if not href.startswith("http") or "bing.com" in href:
            continue
        p = re.search(r"<p[^>]*>(.*?)</p>", block, re.S)
        out.append(Result(title, href, "web",
                          _strip_tags(p.group(1)) if p else "",
                          extra={"engine": "bing"}))
        if len(out) >= limit:
            break
    return out


def hunt_web(query: str, limit: int) -> list[Result]:
    """DuckDuckGo primeiro; se ele limitar (HTTP 202/captcha é comum em IP de
    datacenter), cai para o Bing. Nenhum dos dois precisa de chave."""
    errors = []
    try:
        url = "https://html.duckduckgo.com/html/?" + urllib.parse.urlencode(
            {"q": query})
        resp = fetch(url)
        if resp.status == 200:
            parser = _DDGParser()
            parser.feed(resp.text)
            out = [Result(html.unescape(r["title"]).strip(), r["url"], "web",
                          html.unescape(r["snippet"]).strip(),
                          extra={"engine": "duckduckgo"})
                   for r in parser.results[:limit]]
            if out:
                return out
            errors.append("DuckDuckGo sem resultados (possível captcha)")
        else:
            errors.append(f"DuckDuckGo HTTP {resp.status}")
    except Exception as e:
        errors.append(f"DuckDuckGo: {e}")
    url = "https://www.bing.com/search?" + urllib.parse.urlencode(
        {"q": query, "count": max(limit, 10)})
    resp = fetch(url)
    if resp.status != 200:
        raise FetchError("; ".join(errors + [f"Bing HTTP {resp.status}"]))
    out = parse_bing(resp.text, limit)
    if not out:
        raise FetchError("; ".join(errors + ["Bing sem resultados parseáveis"]))
    return out


def hunt_github(query: str, limit: int) -> list[Result]:
    url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
        {"q": query, "sort": "stars", "order": "desc", "per_page": min(limit, 30)})
    resp = fetch(url, headers={"Accept": "application/vnd.github+json"})
    if resp.status == 403:
        raise FetchError("GitHub: limite de busca sem login atingido (tente em ~1 min)")
    if resp.status != 200:
        raise FetchError(f"GitHub respondeu HTTP {resp.status}")
    out = []
    for item in resp.json().get("items", [])[:limit]:
        out.append(Result(
            item.get("full_name", ""), item.get("html_url", ""), "github",
            (item.get("description") or "").strip(),
            extra={"stars": item.get("stargazers_count", 0),
                   "language": item.get("language"),
                   "updated": (item.get("pushed_at") or "")[:10]}))
    return out


def hunt_hn(query: str, limit: int) -> list[Result]:
    url = "https://hn.algolia.com/api/v1/search?" + urllib.parse.urlencode(
        {"query": query, "tags": "story", "hitsPerPage": min(limit, 30)})
    resp = fetch(url)
    if resp.status != 200:
        raise FetchError(f"Hacker News respondeu HTTP {resp.status}")
    out = []
    for hit in resp.json().get("hits", [])[:limit]:
        link = hit.get("url") or f"https://news.ycombinator.com/item?id={hit.get('objectID')}"
        out.append(Result(
            hit.get("title") or "(sem título)", link, "hackernews", "",
            extra={"points": hit.get("points", 0),
                   "comments": hit.get("num_comments", 0),
                   "date": (hit.get("created_at") or "")[:10]}))
    return out


SOURCES = {"web": hunt_web, "github": hunt_github, "hackernews": hunt_hn}


def score_results(query: str, results: list[Result]) -> list[Result]:
    """Pontuação transparente: termo no título vale mais que no resumo;
    GitHub ganha por estrelas (log), HN por pontos (log)."""
    import math
    terms = [t.lower() for t in re.findall(r"[\wÀ-ÿ]{3,}", query)]
    for r in results:
        title, snippet = r.title.lower(), r.snippet.lower()
        score = 0.0
        for t in terms:
            if t in title:
                score += 3.0
            if t in snippet:
                score += 1.0
        if r.source == "web":
            score += 2.0
        if r.source == "github":
            score += min(math.log10(r.extra.get("stars", 0) + 1) * 1.5, 6.0)
        if r.source == "hackernews":
            score += min(math.log10(r.extra.get("points", 0) + 1) * 1.5, 4.5)
        r.score = round(score, 2)
    return sorted(results, key=lambda r: -r.score)


def dedupe(results: list[Result]) -> list[Result]:
    seen, out = set(), []
    for r in results:
        key = normalize_url(r.url)
        if key and key not in seen:
            seen.add(key)
            out.append(r)
    return out


def run_hunt(query: str, sources: list[str], limit: int) -> tuple[list[Result], list[str]]:
    results, errors = [], []
    for name in sources:
        try:
            results.extend(SOURCES[name](query, limit))
        except Exception as e:  # uma fonte fora do ar não mata a caçada
            errors.append(f"{name}: {e}")
    return score_results(query, dedupe(results)), errors


def hunt_report_md(query: str, results: list[Result], errors: list[str]) -> str:
    lines = [f"# WebHunter — caça: {query}", "",
             f"Gerado em {now_iso()} · {len(results)} resultados únicos "
             f"(ordenados por relevância)", ""]
    for i, r in enumerate(results, 1):
        extra = ""
        if r.source == "github":
            extra = (f" · ★ {r.extra.get('stars', 0)}"
                     f" · {r.extra.get('language') or '—'}"
                     f" · atualizado {r.extra.get('updated') or '—'}")
        elif r.source == "hackernews":
            extra = (f" · {r.extra.get('points', 0)} pontos"
                     f" · {r.extra.get('comments', 0)} comentários"
                     f" · {r.extra.get('date') or '—'}")
        lines.append(f"{i}. **[{r.title}]({r.url})** — `{r.source}`"
                     f" · score {r.score}{extra}")
        if r.snippet:
            lines.append(f"   {r.snippet[:280]}")
    if errors:
        lines += ["", "## Fontes que falharam nesta rodada", ""]
        lines += [f"- {e}" for e in errors]
    lines += ["", "_Score: termo no título (+3), no resumo (+1), web (+2), "
              "GitHub/HN por popularidade (log). Pista de relevância, não verdade._"]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# domain — reconhecimento passivo
# --------------------------------------------------------------------------- #
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0].rstrip(".")
    d = d.removeprefix("www.")
    try:
        d = d.encode("idna").decode()
    except UnicodeError:
        raise ValueError(f"domínio inválido: {raw}")
    if not DOMAIN_RE.match(d):
        raise ValueError(f"domínio inválido: {raw} (ex.: exemplo.com.br)")
    return d


def dns_records(domain: str) -> dict[str, list[str]]:
    """DNS-over-HTTPS (Cloudflare) — não precisa de dig/nslookup instalado."""
    out: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode(
            {"name": domain, "type": rtype})
        try:
            resp = fetch(url, headers={"Accept": "application/dns-json"})
            answers = resp.json().get("Answer", []) if resp.status == 200 else []
            values = sorted({a.get("data", "").strip('"') for a in answers if a.get("data")})
            if values:
                out[rtype] = values
        except Exception:
            pass
    return out


def crt_subdomains(domain: str, cap: int = 300) -> tuple[list[str], str | None]:
    """Subdomínios em certificados públicos: crt.sh, com Cert Spotter de reserva
    (o crt.sh oscila bastante)."""
    errors = []
    url = "https://crt.sh/?" + urllib.parse.urlencode(
        {"q": f"%.{domain}", "output": "json"})
    try:
        resp = fetch(url, timeout=30, max_bytes=8_000_000)
        if resp.status != 200:
            errors.append(f"crt.sh HTTP {resp.status}")
        else:
            names = set()
            for entry in resp.json():
                for name in (entry.get("name_value") or "").splitlines():
                    name = name.strip().lower().removeprefix("*.")
                    if name.endswith("." + domain) or name == domain:
                        names.add(name)
            if names:
                return sorted(names)[:cap], None
            errors.append("crt.sh sem registros")
    except Exception as e:
        errors.append(f"crt.sh: {e}")
    url = "https://api.certspotter.com/v1/issuances?" + urllib.parse.urlencode(
        {"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
    try:
        resp = fetch(url, timeout=20, max_bytes=4_000_000)
        if resp.status != 200:
            return [], "; ".join(errors + [f"Cert Spotter HTTP {resp.status}"])
        names = set()
        for entry in resp.json():
            for name in entry.get("dns_names") or []:
                name = name.strip().lower().removeprefix("*.")
                if name.endswith("." + domain) or name == domain:
                    names.add(name)
        return sorted(names)[:cap], None
    except Exception as e:
        return [], "; ".join(errors + [f"Cert Spotter: {e}"])


def wayback_sample(domain: str, limit: int = 20) -> tuple[list[dict], str | None]:
    url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode({
        "url": f"{domain}/*", "output": "json",
        "fl": "timestamp,original,statuscode", "collapse": "urlkey",
        "limit": str(limit), "from": "2000"})
    try:
        resp = fetch(url, timeout=30)
        if resp.status != 200:
            raise FetchError(f"CDX HTTP {resp.status}")
        rows = resp.json()
        sample = [{"date": r[0][:8], "url": r[1], "status": r[2]}
                  for r in rows[1:]]
        if sample:
            return sample, None
        raise FetchError("CDX sem capturas")
    except Exception as cdx_error:
        # Reserva: API simples de "captura mais próxima" (1 registro).
        try:
            url = "https://archive.org/wayback/available?" + urllib.parse.urlencode(
                {"url": domain})
            resp = fetch(url, timeout=20)
            snap = (resp.json().get("archived_snapshots") or {}).get("closest")
            if snap:
                return [{"date": snap.get("timestamp", "")[:8],
                         "url": snap.get("url", ""),
                         "status": snap.get("status", "")}], None
            return [], f"Wayback: {cdx_error}; sem captura próxima"
        except Exception as e:
            return [], f"Wayback: {cdx_error}; reserva falhou ({e})"


SECURITY_HEADERS = {
    "Strict-Transport-Security": "força HTTPS (HSTS)",
    "Content-Security-Policy": "limita scripts/conteúdo (CSP)",
    "X-Content-Type-Options": "impede sniffing de tipo (nosniff)",
    "X-Frame-Options": "impede embutir em iframe (clickjacking)",
    "Referrer-Policy": "controla o que vaza no Referer",
    "Permissions-Policy": "limita câmera/microfone/etc.",
}


def evaluate_security_headers(headers: dict) -> dict[str, bool]:
    present = {k.lower() for k in headers}
    result = {h: h.lower() in present for h in SECURITY_HEADERS}
    # CSP com frame-ancestors substitui X-Frame-Options
    csp = next((v for k, v in headers.items()
                if k.lower() == "content-security-policy"), "")
    if "frame-ancestors" in csp.lower():
        result["X-Frame-Options"] = True
    return result


def http_profile(domain: str, allow_private: bool) -> dict:
    profile: dict = {}
    resp = None
    for scheme in ("https", "http"):
        try:
            resp = fetch(f"{scheme}://{domain}/", allow_private=allow_private)
            break
        except Exception as e:
            profile.setdefault("errors", []).append(f"{scheme}: {e}")
    if resp is None:
        return profile
    title_m = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.I | re.S)
    profile.update({
        "status": resp.status,
        "final_url": resp.url,
        "server": resp.headers.get("Server", "—"),
        "title": html.unescape(re.sub(r"\s+", " ", title_m.group(1)).strip())
                 if title_m else "—",
        "security_headers": evaluate_security_headers(resp.headers),
    })
    base = f"{urllib.parse.urlparse(resp.url).scheme}://{domain}"
    for name in ("robots.txt", "sitemap.xml"):
        try:
            r = fetch(f"{base}/{name}", allow_private=allow_private,
                      max_bytes=200_000)
            profile[name] = {"status": r.status, "bytes": len(r.body)}
        except Exception as e:
            profile[name] = {"status": None, "error": str(e)}
    return profile


def run_domain(domain: str, allow_private: bool = False) -> dict:
    subs, subs_err = crt_subdomains(domain)
    wayback, wb_err = wayback_sample(domain)
    return {
        "domain": domain,
        "generated_at": now_iso(),
        "dns": dns_records(domain),
        "subdomains_from_certificates": subs,
        "subdomains_error": subs_err,
        "wayback_sample": wayback,
        "wayback_error": wb_err,
        "http": http_profile(domain, allow_private),
    }


def domain_report_md(data: dict) -> str:
    d = data["domain"]
    lines = [f"# WebHunter — domínio: {d}", "",
             f"Gerado em {data['generated_at']} · reconhecimento passivo "
             f"(fontes públicas + página inicial)", "", "## DNS", ""]
    if data["dns"]:
        for rtype, values in data["dns"].items():
            for v in values:
                lines.append(f"- **{rtype}** `{v}`")
    else:
        lines.append("- Nenhum registro retornado (domínio sem DNS público?)")
    subs = data["subdomains_from_certificates"]
    lines += ["", f"## Subdomínios em certificados públicos ({len(subs)})", ""]
    if subs:
        lines += [f"- `{s}`" for s in subs[:100]]
        if len(subs) > 100:
            lines.append(f"- … e mais {len(subs) - 100} (lista completa no JSON)")
    elif data["subdomains_error"]:
        lines.append(f"- Não deu para consultar: {data['subdomains_error']}")
    else:
        lines.append("- Nenhum certificado público encontrado.")
    lines += ["", "_Subdomínio em certificado ≠ no ar. Confira um a um antes "
              "de concluir qualquer coisa._", "", "## Página inicial", ""]
    http = data["http"]
    if "status" in http:
        lines += [f"- Status: **{http['status']}** → {http['final_url']}",
                  f"- Título: {http['title']}",
                  f"- Servidor (header): `{http['server']}`", "",
                  "### Cabeçalhos de segurança", ""]
        for header, ok in http["security_headers"].items():
            mark = "✅ presente" if ok else "❌ ausente"
            lines.append(f"- {mark} — **{header}** ({SECURITY_HEADERS[header]})")
        for name in ("robots.txt", "sitemap.xml"):
            info = http.get(name, {})
            lines.append(f"- `{name}`: HTTP {info.get('status')}"
                         + (f" · {info.get('bytes')} bytes" if info.get("bytes") else ""))
    else:
        lines.append("- Página inicial inacessível: "
                     + "; ".join(http.get("errors", ["erro desconhecido"])))
    lines += ["", f"## Histórico (Wayback, amostra de {len(data['wayback_sample'])})", ""]
    if data["wayback_sample"]:
        for row in data["wayback_sample"][:20]:
            lines.append(f"- {row['date']} · HTTP {row['status']} · {row['url']}")
    elif data["wayback_error"]:
        lines.append(f"- Não deu para consultar: {data['wayback_error']}")
    else:
        lines.append("- Sem capturas arquivadas.")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# user — presença pública de username
# --------------------------------------------------------------------------- #
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{2,39}$")

# (plataforma, URL de perfil, URL de checagem, marcador de "não existe" no corpo)
USER_SITES = [
    ("GitHub", "https://github.com/{u}", "https://api.github.com/users/{u}", None),
    ("GitLab", "https://gitlab.com/{u}",
     "https://gitlab.com/api/v4/users?username={u}", "[]"),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}",
     "https://hacker-news.firebaseio.com/v0/user/{u}.json", "null"),
    ("dev.to", "https://dev.to/{u}", "https://dev.to/api/users/by_username?url={u}", None),
    ("Keybase", "https://keybase.io/{u}",
     "https://keybase.io/_/api/1.0/user/lookup.json?username={u}",
     '"code":205|"code":100'),
    ("Docker Hub", "https://hub.docker.com/u/{u}",
     "https://hub.docker.com/v2/users/{u}/", None),
    ("Hugging Face", "https://huggingface.co/{u}",
     "https://huggingface.co/api/users/{u}/overview", None),
    ("PyPI", "https://pypi.org/user/{u}/", "https://pypi.org/user/{u}/", None),
    ("YouTube", "https://www.youtube.com/@{u}", "https://www.youtube.com/@{u}", None),
    ("Steam", "https://steamcommunity.com/id/{u}",
     "https://steamcommunity.com/id/{u}",
     "could not be found|:: Erro|:: Error"),
    ("Medium", "https://medium.com/@{u}", "https://medium.com/@{u}", None),
]


def check_username_site(site: tuple, username: str) -> dict:
    name, profile_tpl, check_tpl, absent_marker = site
    profile = profile_tpl.format(u=urllib.parse.quote(username))
    check = check_tpl.format(u=urllib.parse.quote(username))
    try:
        resp = fetch(check, timeout=12)
        # API limitada (ex.: GitHub sem login) → tenta a página pública.
        if resp.status in (403, 429) and check != profile:
            resp = fetch(profile, timeout=12)
    except Exception as e:
        if check != profile:
            try:
                resp = fetch(profile, timeout=12)
            except Exception:
                return {"site": name, "profile": profile,
                        "status": "inconclusivo", "detail": str(e)}
        else:
            return {"site": name, "profile": profile,
                    "status": "inconclusivo", "detail": str(e)}
    body = resp.text[:50_000]
    # Página de desafio anti-bot responde 200 sem ser perfil: inconclusivo.
    if any(m in body for m in ("Client Challenge", "Just a moment",
                               "Attention Required", "Verifying you are human")):
        return {"site": name, "profile": profile, "status": "inconclusivo",
                "detail": f"HTTP {resp.status} (desafio anti-bot)"}
    absent = absent_marker and any(m in body for m in absent_marker.split("|"))
    if resp.status == 404 or absent:
        status = "não encontrado"
    elif resp.status == 200:
        status = "existe (provável)"
    elif resp.status in (401, 403, 429):
        status = "inconclusivo"
    else:
        status = "inconclusivo"
    return {"site": name, "profile": profile, "status": status,
            "detail": f"HTTP {resp.status}"}


def run_user(username: str) -> list[dict]:
    if not USERNAME_RE.match(username):
        raise ValueError("username inválido (2–39 caracteres: letras, números, _ . -)")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(lambda s: check_username_site(s, username), USER_SITES))


def user_report_md(username: str, rows: list[dict]) -> str:
    lines = [f"# WebHunter — username: {username}", "",
             f"Gerado em {now_iso()}", "",
             "| Plataforma | Resultado | Perfil |", "|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['site']} | {r['status']} ({r['detail']}) "
                     f"| {r['profile']} |")
    lines += ["", "_“Existe” = a plataforma respondeu como perfil válido; "
              "não prova que é a mesma pessoa. Plataformas com login wall "
              "(Instagram/X) ficam de fora de propósito: dariam falso positivo._"]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# watch — vigia termos e páginas, avisa só o novo
# --------------------------------------------------------------------------- #
class State:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS seen ("
            " key TEXT PRIMARY KEY, first_seen TEXT NOT NULL)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS page_state ("
            " url TEXT PRIMARY KEY, hash TEXT NOT NULL, keyword_present INTEGER,"
            " checked_at TEXT NOT NULL)")
        self.db.commit()

    def is_new(self, key: str) -> bool:
        cur = self.db.execute("SELECT 1 FROM seen WHERE key=?", (key,))
        if cur.fetchone():
            return False
        self.db.execute("INSERT INTO seen VALUES (?,?)", (key, now_iso()))
        self.db.commit()
        return True

    def seen_count(self, query: str | None = None) -> int:
        if query is None:
            return self.db.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
        prefix = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return self.db.execute(
            "SELECT COUNT(*) FROM seen WHERE key LIKE ? ESCAPE '\\'",
            (prefix + "|%",)).fetchone()[0]

    def page_change(self, url: str, digest: str,
                    keyword_present: bool | None) -> str | None:
        """None = sem mudança; senão descreve a mudança (1ª vez = 'baseline')."""
        row = self.db.execute(
            "SELECT hash, keyword_present FROM page_state WHERE url=?",
            (url,)).fetchone()
        self.db.execute(
            "INSERT INTO page_state VALUES (?,?,?,?) "
            "ON CONFLICT(url) DO UPDATE SET hash=excluded.hash,"
            " keyword_present=excluded.keyword_present,"
            " checked_at=excluded.checked_at",
            (url, digest,
             None if keyword_present is None else int(keyword_present),
             now_iso()))
        self.db.commit()
        if row is None:
            return "baseline"
        changes = []
        if row[0] != digest:
            changes.append("conteúdo mudou")
        if keyword_present is not None and row[1] is not None \
                and bool(row[1]) != keyword_present:
            changes.append("palavra-chave " +
                           ("APARECEU" if keyword_present else "SUMIU"))
        return "; ".join(changes) if changes else None


def page_digest(text: str) -> str:
    """Hash do texto visível (ignora scripts/estilos e espaços), para não
    alertar por mudança de banner/token dinâmico no HTML cru."""
    cleaned = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", text, flags=re.I | re.S)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", html.unescape(cleaned)).strip().lower()
    return hashlib.sha256(cleaned.encode()).hexdigest()


def notify_webhook(webhook: str, message: str) -> str | None:
    payload = json.dumps({"content": message[:1900], "text": message[:1900]}).encode()
    try:
        resp = fetch(webhook, data=payload,
                     headers={"Content-Type": "application/json"}, method="POST")
        if resp.status >= 300:
            return f"webhook respondeu HTTP {resp.status}"
    except Exception as e:
        return f"webhook falhou: {e}"
    return None


def run_watch_once(config: dict, state: State) -> tuple[list[str], list[str]]:
    """Retorna (alertas, erros). Na primeira rodada de cada termo, registra a
    base sem alertar (a menos que config['show_first'] seja true)."""
    alerts, errors = [], []
    limit = int(config.get("limit_per_query", 10))
    sources = config.get("sources", ["web", "github", "hackernews"])
    for query in config.get("queries", []):
        first_run = state.seen_count(query) == 0
        results, errs = run_hunt(query, sources, limit)
        errors.extend(f"[{query}] {e}" for e in errs)
        new = [r for r in results
               if state.is_new(f"{query}|{normalize_url(r.url)}")]
        if first_run and not config.get("show_first"):
            alerts.append(f"📌 Base registrada para “{query}”: "
                          f"{len(new)} resultados guardados; daqui em diante "
                          f"só aviso o que aparecer de novo.")
        else:
            for r in new:
                alerts.append(f"🆕 [{query}] {r.title} — {r.url} ({r.source})")
    for page in config.get("pages", []):
        url = page["url"]
        keyword = (page.get("keyword") or "").lower() or None
        try:
            resp = fetch(url, allow_private=bool(config.get("allow_private")))
            if resp.status != 200:
                errors.append(f"[página {url}] HTTP {resp.status}")
                continue
            present = keyword in resp.text.lower() if keyword else None
            change = state.page_change(url, page_digest(resp.text), present)
            if change and change != "baseline":
                alerts.append(f"🔔 {page.get('name', url)}: {change} — {url}")
            elif change == "baseline":
                alerts.append(f"📌 Base registrada da página {page.get('name', url)}"
                              + (f" (palavra-chave {'presente' if present else 'ausente'})"
                                 if keyword else ""))
        except Exception as e:
            errors.append(f"[página {url}] {e}")
    return alerts, errors


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def save_outputs(md: str, data, out: str | None, json_out: str | None,
                 default_name: str) -> list[str]:
    saved = []
    md_path = Path(out or f"{default_name}.md")
    md_path.write_text(md, encoding="utf-8")
    saved.append(str(md_path))
    if json_out is not None:
        json_path = Path(json_out or f"{default_name}.json")
        json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                             encoding="utf-8")
        saved.append(str(json_path))
    return saved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webhunter",
        description="Bot de caça na web: termo, domínio, username e vigia.")
    parser.add_argument("--version", action="version",
                        version=f"WebHunter {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("hunt", help="caça um termo na web/GitHub/Hacker News")
    p.add_argument("query")
    p.add_argument("--limit", type=int, default=10, help="resultados por fonte")
    p.add_argument("--sources", default="web,github,hackernews",
                   help="fontes separadas por vírgula")
    p.add_argument("--out", help="arquivo .md (padrão: webhunter-hunt.md)")
    p.add_argument("--json", nargs="?", const="", help="também salvar JSON")

    p = sub.add_parser("domain", help="reconhecimento passivo de um domínio")
    p.add_argument("domain")
    p.add_argument("--allow-private", action="store_true",
                   help="permitir domínio que resolve para IP interno (o seu)")
    p.add_argument("--out", help="arquivo .md (padrão: webhunter-domain.md)")
    p.add_argument("--json", nargs="?", const="", help="também salvar JSON")

    p = sub.add_parser("user", help="verifica username em plataformas públicas")
    p.add_argument("username")
    p.add_argument("--out", help="arquivo .md (padrão: webhunter-user.md)")
    p.add_argument("--json", nargs="?", const="", help="também salvar JSON")

    p = sub.add_parser("watch", help="vigia termos/páginas e avisa só o novo")
    p.add_argument("--config", default="config.json")
    p.add_argument("--db", default="webhunter.db")
    p.add_argument("--loop", action="store_true",
                   help="rodar sem parar (intervalo do config)")
    p.add_argument("--show-first", action="store_true",
                   help="mostrar também os resultados da primeira rodada")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "hunt":
            sources = [s.strip() for s in args.sources.split(",") if s.strip()]
            unknown = [s for s in sources if s not in SOURCES]
            if unknown:
                parser.error(f"fontes desconhecidas: {unknown} "
                             f"(válidas: {', '.join(SOURCES)})")
            results, errors = run_hunt(args.query, sources, args.limit)
            md = hunt_report_md(args.query, results, errors)
            print(md)
            saved = save_outputs(md, [asdict(r) for r in results],
                                 args.out, args.json, "webhunter-hunt")
            print("Salvo em:", ", ".join(saved))

        elif args.cmd == "domain":
            domain = normalize_domain(args.domain)
            data = run_domain(domain, args.allow_private)
            md = domain_report_md(data)
            print(md)
            saved = save_outputs(md, data, args.out, args.json, "webhunter-domain")
            print("Salvo em:", ", ".join(saved))

        elif args.cmd == "user":
            rows = run_user(args.username)
            md = user_report_md(args.username, rows)
            print(md)
            saved = save_outputs(md, rows, args.out, args.json, "webhunter-user")
            print("Salvo em:", ", ".join(saved))

        elif args.cmd == "watch":
            config_path = Path(args.config)
            if not config_path.exists():
                print(f"Config não encontrado: {args.config}\n"
                      f"Copie config.example.json para {args.config} e edite.",
                      file=sys.stderr)
                return 2
            config = json.loads(config_path.read_text(encoding="utf-8"))
            if args.show_first:
                config["show_first"] = True
            webhook = os.environ.get("WEBHUNTER_WEBHOOK") or config.get("webhook_url")
            state = State(args.db)
            interval = max(int(config.get("interval_minutes", 60)), 5) * 60
            while True:
                alerts, errors = run_watch_once(config, state)
                stamp = now_iso()
                if alerts:
                    message = "\n".join(alerts)
                    print(f"[{stamp}]\n{message}")
                    if webhook:
                        problem = notify_webhook(webhook, "🕸️ WebHunter\n" + message)
                        if problem:
                            print(problem, file=sys.stderr)
                else:
                    print(f"[{stamp}] Nada novo.")
                for e in errors:
                    print(f"  ⚠️ {e}", file=sys.stderr)
                if not args.loop:
                    break
                time.sleep(interval)
    except (ValueError, FetchError) as e:
        print(f"Erro: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nParado.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
