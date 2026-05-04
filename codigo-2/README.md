# Código 2 — Implementação do TOTP do Steam Guard do zero

Demo didática para a disciplina de Segurança de Sistemas.  
Implementa o gerador de códigos do Steam Guard Mobile usando apenas
a biblioteca padrão do Python — sem nenhuma dependência externa.

---

## O que o script demonstra

O script roda 3 demonstrações em sequência:

1. **Janela de tempo** — mostra o código da janela anterior (expirado), o atual (válido) e o próximo (ainda não vale), e conecta isso com o relay attack do Slide 5
2. **Segredo errado = código inválido** — mostra que mudar apenas 1 bit do shared_secret gera um código completamente diferente, sem nenhuma relação com o correto
3. **Verificação do lado do servidor** — simula como a Valve valida o código recebido, incluindo a tolerância de ±30s para diferenças de relógio

---

## Pré-requisitos

- Python 3.8 ou superior
- **Zero dependências externas** — usa apenas `hmac`, `hashlib`, `struct`, `base64` e `time`, todas da stdlib do Python

---

## Como rodar

```bash
python steam_totp.py
```

Não precisa de nenhum argumento nem instalação. O script roda tudo automaticamente.

**Tempo esperado de execução:** menos de 1 segundo.

---

## O que você vai ver no terminal

### Cabeçalho
```
Shared secret simulado : AAECAwQFBgcICQoLDA0ODxAREhM=
Alfabeto Steam (base-26): 23456789BCDFGHJKMNPQRTVWXY
Combinações possíveis  : 11,881,376 (26^5)
```
O shared_secret é o segredo compartilhado entre o dispositivo e o servidor.
O alfabeto tem 26 caracteres — sem vogais, sem 0/O, sem 1/I, pra evitar confusão na digitação.

### Demonstração 1 — Janela de tempo
```
Janela anterior  (expirado)  : RJYGC  ← já inválido
Janela ATUAL     (válida)    : RR7VM  ← válido por 17s
Próxima janela   (futura)    : 5JP29  ← ainda não vale
```
Os três códigos são completamente diferentes entre si. Não há como prever o próximo a partir do atual sem o shared_secret.

### Demonstração 2 — Segredo errado
```
Segredo correto          : AAECAwQFBgcICQoLDA0O...
Código gerado            : RR7VM  ← válido

Segredo com 1 bit errado : AQECAwQFBgcICQoLDA0O...
Código gerado            : JD3N9  ← inválido
```
Um único bit diferente no segredo gera um código completamente diferente. Isso é uma propriedade fundamental do HMAC — pequenas mudanças na chave produzem saídas radicalmente diferentes (efeito avalanche).

### Demonstração 3 — Verificação do servidor
```
Verificando 'RR7VM'  → ✓ VÁLIDO (aceito via janela atual)
Verificando 'XXXXX'  → ✗ INVÁLIDO
```

---

## Algoritmo passo a passo

| Passo | Operação | Por quê |
|-------|----------|---------|
| 1 | Decodifica shared_secret de base64 | Formato de armazenamento padrão |
| 2 | Calcula `janela = floor(unix_time / 30)` | Define a "senha do momento" |
| 3 | Empacota janela como big-endian 64-bit | Formato exigido pelo RFC 6238 |
| 4 | `HMAC-SHA1(shared_secret, janela_empacotada)` | Vincula o código ao segredo |
| 5 | Truncamento dinâmico: `offset = mac[-1] & 0x0F` | Extrai 4 bytes do HMAC |
| 6 | Converte para base-26 com 5 caracteres | Formato proprietário do Steam |

---

## Variáveis principais

| Variável | O que é |
|----------|---------|
| `SHARED_SECRET_SIMULADO` | 20 bytes aleatórios em base64 — no app real, gerado pela Valve no cadastro |
| `ALPHABET` | Os 26 caracteres do alfabeto Steam — sem vogais e sem ambíguos |
| `janela` | `floor(timestamp / 30)` — muda a cada 30 segundos |
| `mac` | Resultado do HMAC-SHA1 — 20 bytes |
| `offset` | Último nibble do HMAC — define onde extrair os 4 bytes do código |
| `codigo_int` | Número extraído do HMAC após o truncamento |

---

## Conexão com os ataques

**Por que o TOTP mobile é melhor que o Guard por e-mail:**
- Guard por e-mail: código válido por vários minutos → relay attack automatizado funciona com folga
- TOTP mobile: código válido por no máximo 30s → relay precisa acontecer em menos de 30s, muito mais difícil

**Por que WebAuthn/FIDO2 é a solução real:**
O TOTP ainda gera um código que trafega pelo usuário — e pode ser interceptado num site falso. O WebAuthn não gera código nenhum: a chave criptográfica é vinculada ao domínio do site durante o registro. Um site falso como `steam-login.com` simplesmente não consegue completar o handshake, porque a chave foi criada para `store.steampowered.com`. Não há código para interceptar.

---

## Contexto histórico

O Steam Guard Mobile Authenticator foi lançado em 2015, como segunda camada de proteção após os ataques de phishing que bypassavam o Guard por e-mail. O algoritmo é uma variante do TOTP definido na RFC 6238, com duas diferenças proprietárias da Valve: o uso de SHA-1 no lugar de SHA-256 (ainda seguro neste contexto pois o shared_secret é necessário para o ataque) e o alfabeto base-26 no lugar de dígitos numéricos.
