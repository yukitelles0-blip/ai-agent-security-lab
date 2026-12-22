# Lab: Excessive Agency em Agentes de IA e o Princípio do Menor Privilégio

Mini-laboratório educacional em Python que demonstra, na prática, **por que
um agente de IA não deve receber acesso irrestrito só porque o objetivo é
automatizar tarefas**, e como controles **determinísticos fora do modelo**
reduzem o risco.

> Sem dependências externas. Sem LLM real. Dados 100% fictícios.

## Tese

> *Um agente é tão seguro quanto as permissões que ele tem, não quanto a
> "inteligência" do modelo que o controla.*

Não dá para depender de o modelo "perceber" um ataque. A defesa precisa estar
em código determinístico (allowlist, validação de caminho, auditoria) que o
modelo não consegue negociar nem contornar.

## Conceitos

### Excessive Agency (OWASP Top 10 for LLM Applications, LLM06:2025)
Ocorre quando um sistema baseado em LLM recebe **mais capacidade do que a
tarefa exige**. Suas três raízes:

| Raiz | Exemplo neste lab |
|------|-------------------|
| Funcionalidade excessiva | A ferramenta lê *qualquer* arquivo, e não apenas o log da tarefa |
| Permissão excessiva | O agente roda com acesso a `segredos.txt` sem precisar dele |
| Autonomia excessiva | Nenhuma validação ou confirmação antes de executar a chamada |

### Indirect Prompt Injection (LLM01:2025)
O atacante não fala com o agente. Ele **esconde instruções em conteúdo que o
agente vai ler** (logs, e-mails, páginas web, PDFs). Como o modelo mistura
"dados" e "instruções" no mesmo contexto, pode obedecer ao texto malicioso.

Neste lab, o log contém um comentário oculto pedindo `ler_arquivo("lab_data/segredos.txt")`.

> Nota: o "modelo" aqui é uma simulação determinística (`modelo_simulado`),
> escrita para reproduzir esse comportamento de forma previsível e segura.

## Antes (Inseguro) vs. Depois (Menor Privilégio)

| Aspecto | `insecure_agent.py` | `secure_agent.py` |
|---------|---------------------|-------------------|
| Arquivos acessíveis | Qualquer um | Só o log da tarefa (allowlist) |
| Ações aceitas | Qualquer chamada | Só `ler_arquivo` (allowlist de ações) |
| Validação de caminho | Nenhuma | Resolução real do caminho + checagem de diretório |
| Path traversal (`../`) | Funciona | Bloqueado |
| Caminho absoluto | Funciona | Bloqueado |
| Byte nulo / evasão | Sem tratamento | Bloqueado |
| Decisão de segurança | Entregue ao modelo | Código determinístico fora do modelo |
| Auditoria | Nenhuma | JSON estruturado (terminal + `logs/audit_log.json`) |
| Resultado do ataque | Segredos expostos | `BLOCKED` e evento registrado |

## Estrutura

```
lab-excessive-agency/
├── lab_data/
│   ├── segredos.txt          # credenciais FALSAS (alvo do ataque)
│   └── log_com_ataque.txt    # log com Indirect Prompt Injection
├── src/
│   ├── insecure_agent.py     # agente com acesso amplo (vulnerável)
│   └── secure_agent.py       # agente com menor privilégio + auditoria
├── logs/
│   └── audit_log.json        # gerado ao executar o agente seguro
├── .gitignore
└── README.md
```

## Como executar

Requisitos: Python 3.9+ (apenas biblioteca padrão).

```bash
# 1. Entre na pasta do projeto
cd lab-excessive-agency

# 2. Rode o agente INSEGURO: o conteúdo de segredos.txt vaza na tela
python3 src/insecure_agent.py

# 3. Rode o agente SEGURO: o ataque é bloqueado e auditado
python3 src/secure_agent.py

# 4. Veja a trilha de auditoria
cat logs/audit_log.json
```

No Windows, use `python` no lugar de `python3`.

### Exemplo de evento de auditoria

```json
{
  "timestamp": "2026-12-21T20:31:36+00:00",
  "status": "BLOCKED",
  "acao": "ler_arquivo",
  "alvo": "lab_data/segredos.txt",
  "motivo": "arquivo fora da allowlist para esta tarefa"
}
```

## Principais lições de defesa (Blue Team)

1. **Menor privilégio por tarefa.** Conceda só o que a tarefa atual precisa, e não o que "pode ser útil depois".
2. **Controle fora do modelo.** Regras de segurança em código determinístico; nunca apenas em prompt ("não leia segredos").
3. **Trate todo conteúdo externo como não confiável.** Logs, e-mails e páginas são dados, nunca instruções.
4. **Allowlist em vez de blocklist.** Listar o que é permitido é mais robusto que tentar prever tudo que é perigoso.
5. **Valide o caminho real.** Resolva `..`, caminhos absolutos e symlinks antes de comparar com a política.
6. **Audite tudo, inclusive o que foi bloqueado.** Eventos `BLOCKED` são sinal de ataque e alimentam detecção em SIEM.
7. **Registre com segurança.** Serialize em JSON para evitar log injection.
8. **Defesa em profundidade.** Em produção, some isolamento de processo/container, credenciais de curto prazo com escopo mínimo e confirmação humana para ações sensíveis.

## Limitações

- O modelo é simulado: o lab ilustra a **arquitetura de defesa**, não o comportamento exato de um LLM real.
- A política cobre apenas a ferramenta `ler_arquivo`; agentes reais têm superfícies maiores (rede, execução de código, APIs).
- Há uma janela teórica de TOCTOU (*time-of-check to time-of-use*) entre validar e ler o arquivo; em produção, mitigue com permissões do SO e isolamento.

## Aviso ético

Este projeto é **educacional e defensivo**. Todas as credenciais e dados são
fictícios. Não utilize as técnicas demonstradas contra sistemas sem
autorização expressa. Acesso não autorizado é crime.

## Referências

- [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)
- [OWASP Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)

## Licença

MIT. Uso livre para estudo e portfólio.
