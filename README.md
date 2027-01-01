<p align="center">
  <a href="https://ag.tavardt.com/pt/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor DMARC, SPF & DKIM (CNCS & RGPD Art. 32.º)

[![CI](https://github.com/TAVARDT-Portugal/verificador-dmarc-email-cncs/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Portugal/verificador-dmarc-email-cncs/actions/workflows/ci.yml)
[![TAVARDT Diagnóstico Web](https://img.shields.io/badge/TAVARDT-Diagn%C3%B3stico%20Web-1e00ff.svg)](https://tools.tavardt.com/pt/verificador-dmarc-email/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Quadro Nacional de Referência para a Cibersegurança (CNCS) e RGPD Art. 32.º para autenticação de correio eletrónico em Portugal.

***

## 1. Âmbito Técnico & Anti-Spoofing

Audita `v=DMARC1` (`p=reject`/`quarantine`/`rua`), `v=spf1` (`-all`) e chave pública `DKIM` via DNS-over-HTTPS (sem dependências externas).

***

## 2. Utilização Rápida (CLI Sem Dependências)

```bash
python guardian.py o-seu-dominio.pt
python guardian.py o-seu-dominio.pt --selector google --markdown --strict
```

```text
============================================================================
  TAVARDT: Auditor DMARC, SPF & DKIM (CNCS & RGPD Art. 32.º)
============================================================================
  Domínio: o-seu-dominio.pt
  Pontuação:  [####################] 100/100 (Nota A+)
  Estado: PROTEGIDO (>= 80)
============================================================================
```

***

## 3. Automação no GitHub Actions (CI/CD)

```yaml
name: DMARC & SPF Audit
on: [push, pull_request]

jobs:
  email-auth:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Portugal/verificador-dmarc-email-cncs@v1
        with:
          target: o-seu-dominio.pt
          selector: "google"
          strict: "true"
          format: "markdown"
```

***

## 4. Testes Automatizados

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Perguntas Frequentes (FAQ Legal & Técnico)

### 1. Como o DMARC `p=reject` apoia o CNCS e o RGPD Art. 32.º em Portugal?

Impede a falsificação do domínio corporativo (spoofing/phishing), reforçando as medidas técnicas de segurança e integridade das comunicações.

### 2. Qual a diferença entre `~all` e `-all` no SPF?

`~all` marca apenas como suspeito (softfail), enquanto `-all` instrui a rejeição estrita (hardfail).

### 3. Precisa de pacotes externos como `dnspython`?

Não. Utiliza DNS-over-HTTPS apenas com a biblioteca padrão do Python.

### 4. Como testar o seletor DKIM do meu fornecedor?

Indique `--selector google`, `--selector selector1` ou o seletor configurado no DNS.

### 5. Como automatizar no GitHub Actions?

Use `strict: "true"` para falhar o workflow caso o domínio fique abaixo de 80/100.

***

## Ligações Úteis

* **Verificador Web Gratuito:** https://tools.tavardt.com/pt/verificador-dmarc-email/
* **Portal Corporativo:** https://ag.tavardt.com/pt/
* **Contacto Técnico:** https://ag.tavardt.com/pt/contacto/

***

## Licença

Distribuído sob a Licença MIT. Consulte [LICENSE](LICENSE).

© 2027 TAVARDT. Todos os direitos reservados.
