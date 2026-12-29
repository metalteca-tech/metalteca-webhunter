# WebHunter 🕸️ — projeto do @metalteca

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue) ![Dependências: nenhuma](https://img.shields.io/badge/depend%C3%AAncias-nenhuma-brightgreen) ![Licença MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-orange)

Bot de caça na web em **um arquivo Python, sem instalar nada** (só biblioteca
padrão, Python 3.10+). Roda no seu Ubuntu, Windows ou Mac.

## Começar em 30 segundos

```bash
git clone https://github.com/metalteca-tech/metalteca-webhunter.git
cd metalteca-webhunter
python3 webhunter.py hunt "ESP32 automação" --limit 10
```

## Os 4 modos

### 1. `hunt` — caçar um termo
Busca na web aberta (DuckDuckGo), em repositórios do GitHub e no Hacker News,
remove duplicados, pontua relevância e gera relatório.

```bash
python3 webhunter.py hunt "ESP32 automação residencial" --limit 10
python3 webhunter.py hunt "inversor de solda barato" --sources web --json
```

Serve para: achar projeto/tutorial, monitorar assunto do @metalteca, caçar
ferramenta nova, pesquisar antes de comprar.

### 2. `domain` — reconhecimento passivo de domínio
DNS completo, subdomínios que aparecem em certificados públicos (crt.sh),
histórico no Wayback e os cabeçalhos de segurança da página inicial.

```bash
python3 webhunter.py domain exemplo.com.br --json
```

É **passivo**: sem port scan, sem brute force, sem tentar invadir. Use em
domínio seu ou que você tem autorização para analisar (bug bounty dentro do
escopo, estudo). Subdomínio em certificado não significa que está no ar.

### 3. `user` — onde um username existe
Verifica GitHub, GitLab, Hacker News, dev.to, Keybase, Docker Hub, Hugging Face, PyPI,
YouTube, Steam e Medium.

```bash
python3 webhunter.py user meuusername
```

Serve para auditar sua própria exposição (OPSEC) ou ver se um nome está livre.
"Existe" não prova que é a mesma pessoa.

### 4. `watch` — vigia que só avisa o novo
Você lista termos e páginas no `config.json`; o bot guarda o que já viu
(SQLite) e nas próximas rodadas só mostra o que **apareceu de novo** ou a
página que **mudou** (incluindo palavra-chave que apareceu/sumiu, ex.:
"estoque", "promoção", "inscrições abertas").

```bash
cp config.example.json config.json   # edite os termos/páginas
python3 webhunter.py watch                    # uma rodada
python3 webhunter.py watch --loop             # vigia contínua
```

Na primeira rodada ele registra a base sem te inundar; depois, só novidade.
Para receber no Discord/Telegram, ponha a URL do webhook em
`WEBHUNTER_WEBHOOK` (variável de ambiente) ou `webhook_url` no config —
**nunca compartilhe essa URL**, quem tem ela posta no seu canal.

Para rodar sozinho no Ubuntu a cada hora, via cron:

```cron
0 * * * * cd /home/SEU_USUARIO/webhunter && /usr/bin/python3 webhunter.py watch >> watch.log 2>&1
```

## Limites honestos

- Sem chave de API: GitHub limita busca sem login (~10/min) e o DuckDuckGo
  pode limitar se você caçar sem parar. O bot espera e avisa, não força.
- Resultado é pista, não prova: confira a fonte antes de agir.
- Ele não faz login em nada, não quebra captcha, não coleta dado privado.
  Caçar informação pública de pessoa para expor/assédiar é ilegal (LGPD) —
  o uso certo é o seu estudo, seu domínio, sua exposição, seu nicho.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

## Licença

MIT — pode usar, modificar e compartilhar, mantendo o aviso de copyright.
Projeto aberto do [@metalteca](https://www.instagram.com/metalteca/):
máquinas, ferramentas e automação explicados com número e lógica.
