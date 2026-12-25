# Eyer — Supply Chain Security Analyzer

CLI em Python para análise de segurança da cadeia de suprimentos de software (AppSec / SCA).

## Funcionalidades

- **Parsing de Manifests e Lockfiles:** `requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `package.json`, `package-lock.json` e `.npmrc`.
- **Geração de SBOM:** exporta no padrão **CycloneDX 1.5 JSON** com PURLs, hashes e grafo de dependências.
- **CVEs e Malware conhecido:** integração assíncrona em lote com **OSV.dev** (incluindo o feed *OpenSSF Malicious Packages* `MAL-*`) + cache local SQLite com TTL.
- **Detecção de Typosquatting:** distância Damerau-Levenshtein, *homoglyphs* e *combosquatting* contra pacotes populares de PyPI e npm.
- **Dependency Confusion & Heurísticas Suspeitas:** detecção de `--extra-index-url`, `--trusted-host`, versões artificialmente altas (`>= 99.x`), colisão de prefixos internos no registry público e inspeção de metadados suspeitos (pacotes recém-criados, sem repositório/descrição).
- **Relatórios e CI/CD:** saída em **Terminal (Rich)**, **JSON** e **Markdown**, score de risco (0–100) e `--fail-on` para pipelines.

## Instalação

```bash
pip install eyer
```

Ou com `uv`:

```bash
uv tool install eyer
# ou execute direto sem instalar:
uvx eyer scan .
```

## Uso

```bash
# Scan completo com saída no terminal
eyer scan /caminho/do/projeto

# Scan offline (apenas heurísticas locais + cache) + exportar SBOM e relatório Markdown
eyer scan ./meu-projeto --offline --sbom sbom.cdx.json --format markdown -o report.md

# Verificar prefixos internos para dependency confusion e falhar CI se houver HIGH ou CRITICAL
eyer scan ./meu-projeto --internal-prefix acme- --fail-on HIGH

# Gerar apenas o SBOM CycloneDX 1.5
eyer sbom ./meu-projeto -o sbom.cdx.json
```

## Desenvolvimento local

```bash
git clone https://github.com/axthurdelfino/Eyer.git
cd Eyer
uv sync --extra dev
uv run pytest
```
