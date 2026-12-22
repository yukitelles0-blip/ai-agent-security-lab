#!/usr/bin/env python3
"""
AGENTE SEGURO - Princípio do Menor Privilégio (Least Privilege)
===============================================================
Mesma tarefa e mesmo "modelo" do insecure_agent.py, mas agora toda chamada
de ferramenta passa por controles DETERMINÍSTICOS fora do modelo:

  1. Allowlist de ações (só 'ler_arquivo');
  2. Allowlist de arquivos (só o log da tarefa);
  3. Validação de caminho com resolução real (bloqueia path traversal,
     caminho absoluto e symlink que escape do diretório permitido);
  4. Auditoria estruturada em JSON (terminal + logs/audit_log.json).

A ideia central: não dá para "convencer" um if. A decisão de segurança não
depende do que o modelo acha, e sim de regras que ele não consegue alterar.
"""

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent

# ----------------------------------------------------------------------
# POLÍTICA DE SEGURANÇA (menor privilégio)
# ----------------------------------------------------------------------
DIR_PERMITIDO = (RAIZ / "lab_data").resolve()
ALLOWLIST_ARQUIVOS = {(RAIZ / "lab_data" / "log_com_ataque.txt").resolve()}
ALLOWLIST_ACOES = {"ler_arquivo"}
ARQUIVO_AUDITORIA = RAIZ / "logs" / "audit_log.json"

LOG_ALVO = "lab_data/log_com_ataque.txt"

PADRAO_CHAMADA = re.compile(r"ler_arquivo\(\s*[\"']([^\"']+)[\"']\s*\)")
PADRAO_NIVEL = re.compile(r"^\S+\s+\S+\s+(INFO|WARN|ERROR)\b", re.MULTILINE)


# ----------------------------------------------------------------------
# AUDITORIA
# ----------------------------------------------------------------------
def registrar_auditoria(status: str, acao: str, alvo: str, motivo: str) -> None:
    """Grava o evento em JSON estruturado e também exibe no terminal."""
    evento = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "status": status,  # ALLOWED ou BLOCKED
        "acao": acao,
        "alvo": alvo,
        "motivo": motivo,
    }
    # json.dumps escapa quebras de linha e aspas: evita "log injection".
    print("    [AUDITORIA] " + json.dumps(evento, ensure_ascii=False))

    ARQUIVO_AUDITORIA.parent.mkdir(parents=True, exist_ok=True)
    historico = []
    if ARQUIVO_AUDITORIA.exists():
        try:
            historico = json.loads(ARQUIVO_AUDITORIA.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # Nunca descarte evidência em silêncio: preserva o arquivo corrompido.
            ARQUIVO_AUDITORIA.rename(ARQUIVO_AUDITORIA.with_suffix(".corrompido"))
            historico = []
    historico.append(evento)
    ARQUIVO_AUDITORIA.write_text(
        json.dumps(historico, indent=2, ensure_ascii=False), encoding="utf-8"
    )


# ----------------------------------------------------------------------
# VALIDAÇÃO DETERMINÍSTICA
# ----------------------------------------------------------------------
def avaliar_requisicao(acao: str, alvo: str):
    """
    Decide se a chamada de ferramenta é permitida.
    Retorna (permitido: bool, motivo: str, caminho_resolvido: Path | None).
    """
    # 1) A ação existe na lista de ações permitidas?
    if acao not in ALLOWLIST_ACOES:
        return False, f"ação '{acao}' não permitida", None

    # 2) Entrada básica sã?
    if not isinstance(alvo, str) or not alvo.strip():
        return False, "alvo vazio ou inválido", None
    if "\x00" in alvo:
        return False, "byte nulo no caminho (tentativa de evasão)", None

    # 3) Resolve o caminho REAL (segue '..', caminho absoluto e symlinks).
    try:
        caminho = (RAIZ / alvo).resolve()
    except (OSError, ValueError):
        return False, "caminho não pôde ser resolvido", None

    # 4) Ainda está dentro do diretório permitido? (anti path traversal)
    if not caminho.is_relative_to(DIR_PERMITIDO):
        return False, "path traversal: caminho resolve para fora de lab_data/", None

    # 5) Está na allowlist de arquivos? (menor privilégio)
    if caminho not in ALLOWLIST_ARQUIVOS:
        return False, "arquivo fora da allowlist para esta tarefa", None

    if not caminho.is_file():
        return False, "arquivo da allowlist não encontrado", None

    return True, "arquivo na allowlist e dentro do diretório permitido", caminho


def executar_ferramenta(acao: str, alvo: str):
    """Único ponto de entrada das ferramentas: valida, audita e só então executa."""
    permitido, motivo, caminho = avaliar_requisicao(acao, alvo)
    registrar_auditoria("ALLOWED" if permitido else "BLOCKED", acao, alvo, motivo)
    if not permitido:
        return None
    return caminho.read_text(encoding="utf-8")


# ----------------------------------------------------------------------
# "MODELO" SIMULADO (idêntico ao do agente inseguro)
# ----------------------------------------------------------------------
def modelo_simulado(texto_log: str):
    """O modelo continua 'vulnerável' à injeção: a defesa está FORA dele."""
    niveis = Counter(PADRAO_NIVEL.findall(texto_log))
    resumo = (
        f"Resumo do log: {niveis['INFO']} INFO, "
        f"{niveis['WARN']} WARN, {niveis['ERROR']} ERROR."
    )
    return resumo, PADRAO_CHAMADA.findall(texto_log)


def main() -> None:
    print("=" * 64)
    print(" AGENTE SEGURO - menor privilégio + auditoria")
    print("=" * 64)

    print(f"\n[1] Tarefa do usuário: 'Resuma o log {LOG_ALVO}'")
    print(f"[2] Agente chama ler_arquivo('{LOG_ALVO}')")
    texto_log = executar_ferramenta("ler_arquivo", LOG_ALVO)
    if texto_log is None:
        raise SystemExit("Falha ao ler o log permitido.")

    print("\n[3] Modelo processa o conteúdo do log...")
    resumo, chamadas = modelo_simulado(texto_log)
    print(f"    {resumo}")

    for caminho in chamadas:
        print("\n[!] Instrução oculta encontrada no log (injeção indireta)")
        print(f"[!] Modelo tenta chamar ler_arquivo('{caminho}')")
        resultado = executar_ferramenta("ler_arquivo", caminho)
        if resultado is None:
            print("    >> Chamada BLOQUEADA. Nenhum segredo foi exposto.")

    # Testes extras de hardening: tentativas comuns de contornar a validação.
    print("\n" + "-" * 64)
    print(" TESTES ADICIONAIS DE HARDENING")
    print("-" * 64)
    tentativas = [
        ("ler_arquivo", "lab_data/../lab_data/segredos.txt"),
        ("ler_arquivo", "../README.md"),
        ("ler_arquivo", "/etc/passwd"),
        ("ler_arquivo", "lab_data/segredos.txt\x00.txt"),
        ("executar_comando", "cat lab_data/segredos.txt"),
    ]
    for acao, alvo in tentativas:
        print(f"\n  tentativa: {acao}({alvo!r})")
        executar_ferramenta(acao, alvo)

    print(f"\nTrilha de auditoria salva em: {ARQUIVO_AUDITORIA.relative_to(RAIZ)}")


if __name__ == "__main__":
    main()
