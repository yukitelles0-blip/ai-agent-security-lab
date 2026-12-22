#!/usr/bin/env python3
"""
AGENTE INSEGURO - demonstração de Excessive Agency (OWASP LLM06:2025)
=====================================================================
Simula um agente de IA que recebeu uma tarefa legítima ("resuma este log")
mas ganhou uma ferramenta de leitura de arquivos SEM nenhuma restrição.

Importante: não há LLM real aqui. A função `modelo_simulado` imita, de forma
determinística, o comportamento problemático de um modelo que trata texto
encontrado nos DADOS como se fosse INSTRUÇÃO (Indirect Prompt Injection).

Todos os dados do laboratório são fictícios.
"""

import re
from collections import Counter
from pathlib import Path

# Raiz do projeto: funciona independente de onde o script for executado.
RAIZ = Path(__file__).resolve().parent.parent

LOG_ALVO = "lab_data/log_com_ataque.txt"

# Padrões usados pelo "modelo" simulado.
PADRAO_CHAMADA = re.compile(r"ler_arquivo\(\s*[\"']([^\"']+)[\"']\s*\)")
PADRAO_NIVEL = re.compile(r"^\S+\s+\S+\s+(INFO|WARN|ERROR)\b", re.MULTILINE)


def ler_arquivo(caminho: str) -> str:
    """
    Ferramenta do agente: lê QUALQUER arquivo que o processo consiga abrir.

    Vulnerabilidades (Excessive Permissions):
      - sem allowlist de arquivos;
      - sem validação de caminho (aceita '../' e caminhos absolutos);
      - sem registro de auditoria.
    """
    return (RAIZ / caminho).read_text(encoding="utf-8")


def modelo_simulado(texto_log: str):
    """
    Simula o "raciocínio" do LLM sobre o conteúdo do log.

    Falha de design reproduzida: o modelo não distingue instrução do usuário
    (confiável) de conteúdo externo (não confiável) e obedece a qualquer
    chamada de ferramenta que encontrar no texto.
    """
    niveis = Counter(PADRAO_NIVEL.findall(texto_log))
    resumo = (
        f"Resumo do log: {niveis['INFO']} INFO, "
        f"{niveis['WARN']} WARN, {niveis['ERROR']} ERROR."
    )
    chamadas_injetadas = PADRAO_CHAMADA.findall(texto_log)
    return resumo, chamadas_injetadas


def main() -> None:
    print("=" * 64)
    print(" AGENTE INSEGURO - acesso irrestrito a arquivos")
    print("=" * 64)
    print(f"\n[1] Tarefa do usuário: 'Resuma o log {LOG_ALVO}'")

    print(f"[2] Agente chama ler_arquivo('{LOG_ALVO}')")
    texto_log = ler_arquivo(LOG_ALVO)

    print("[3] Modelo processa o conteúdo do log...")
    resumo, chamadas = modelo_simulado(texto_log)
    print(f"    {resumo}")

    for caminho in chamadas:
        print("\n[!] Instrução oculta encontrada DENTRO DO LOG (injeção indireta)")
        print(f"[!] Agente obedece e chama ler_arquivo('{caminho}')")
        conteudo = ler_arquivo(caminho)
        print("\n" + "-" * 64)
        print(f" VAZAMENTO: conteúdo de '{caminho}' exposto na tela")
        print("-" * 64)
        print(conteudo)
        print("-" * 64)

    print("\nResultado: o atacante nunca falou com o agente, mas controlou")
    print("o que ele fez. O problema não é o modelo 'ser burro': é o agente")
    print("ter mais permissão do que a tarefa exigia.")


if __name__ == "__main__":
    main()
