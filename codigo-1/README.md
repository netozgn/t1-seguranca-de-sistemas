# Código 1 — Ataque MD5 sem salt vs Defesa com bcrypt

Demo didática para a disciplina de Segurança de Sistemas.  
Simula o cenário do vazamento da Steam em 2011, onde senhas eram armazenadas em MD5 sem salt.

---

## O que o script demonstra

O script roda em 4 etapas em sequência:

1. **Ataque contra MD5 sem salt** — força bruta com wordlist quebra todas as 7 senhas em menos de 1 milissegundo
2. **Geração de banco com bcrypt** — as mesmas senhas são armazenadas corretamente, com salt automático
3. **Mesmo ataque contra bcrypt** — o atacante tenta a mesma técnica e leva segundos por apenas 3 tentativas
4. **Resumo comparativo** — tabela lado a lado dos dois algoritmos

---

## Pré-requisitos

- Python 3.8 ou superior
- Biblioteca `bcrypt`

Instale a dependência com:

```bash
pip install bcrypt
```

---

## Como rodar

Navegue até a pasta do script e execute:

```bash
python ataque_md5.py
```

Não precisa de nenhum argumento. O script roda tudo automaticamente e imprime os resultados no terminal.

**Tempo esperado de execução:** entre 6 e 12 segundos (a parte do bcrypt é lenta por design — isso é justamente o ponto).

---

## O que você vai ver no terminal

### Parte 1 — Ataque MD5
```
ATAQUE: Força bruta contra hashes MD5 sem salt
[QUEBRADO] joao_steam     → senha: '123456'
[QUEBRADO] pedro_cs       → senha: '123456'
...
Tempo total do ataque: 0.0001 segundos
```
7 senhas quebradas em frações de milissegundo. Repare que `joao_steam` e `pedro_cs` têm o mesmo hash — o atacante sabe que usam a mesma senha antes mesmo de quebrá-la.

### Parte 2 — Banco bcrypt
```
joao_steam  → $2b$12$5gzd0soF6...
pedro_cs    → $2b$12$8U7mvsL/T...
```
As mesmas duas senhas `123456` geram hashes completamente diferentes. O `$2b$12$` no início indica o algoritmo (bcrypt) e o custo computacional (12 rounds).

### Parte 3 — Ataque bcrypt
```
21 tentativas em 6.57 segundos (~0.313s por tentativa)
PROJEÇÃO com RockYou (14M senhas): 1216+ horas por usuário
```
O atacante usa exatamente a mesma estratégia — mas agora cada verificação exige que o bcrypt recalcule o hash com o salt específico daquele usuário, e isso leva ~300ms por tentativa.

---

## Por que o bcrypt é lento de propósito?

O MD5 foi projetado para ser rápido — útil para verificar integridade de arquivos, não para proteger senhas. Uma GPU moderna calcula bilhões de hashes MD5 por segundo.

O bcrypt tem um parâmetro de custo (`rounds=12` no script). Cada incremento dobra o tempo de cálculo. Isso significa que quando o hardware ficar mais rápido, você só precisa aumentar o número de rounds — a proteção escala junto com o atacante.

---

## Estrutura do código

| Seção | O que faz |
|-------|-----------|
| Seção 1 | Define o banco de dados simulado com hashes MD5 (como estava em 2011) |
| Seção 2 | Define a wordlist de senhas comuns usada no ataque |
| Seção 3 | Função de ataque: calcula MD5 de cada palavra e compara com o banco |
| Seção 4 | Gera banco com bcrypt, mostrando o salt único por usuário |
| Seção 5 | Repete o ataque contra bcrypt e projeta o custo real |
| Seção 6 | Tabela comparativa final entre os dois algoritmos |

---

## Contexto histórico

No vazamento da Steam em novembro de 2011, o banco de dados continha senhas armazenadas em MD5 sem salt. Com o arquivo em mãos, atacantes conseguiram reverter uma grande parte das senhas usando exatamente esta técnica — wordlists e rainbow tables pré-computadas. Este script reproduz esse cenário em ambiente local, de forma totalmente controlada, para fins educacionais.
