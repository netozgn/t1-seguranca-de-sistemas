"""
=============================================================================
  DEMO DIDÁTICA — Segurança de Sistemas
  Código 2: Implementação do TOTP do Steam Guard do zero

  Implementa o gerador de códigos do Steam Guard Mobile sem usar
  nenhuma biblioteca pronta de TOTP — apenas primitivas da stdlib Python.

  Referência: RFC 6238 (TOTP) + variações proprietárias da Valve
              reverse-engineered pela comunidade (SteamAuth, steam-totp)

  ATENÇÃO: O shared_secret usado aqui é simulado para fins didáticos.
           Um shared_secret real só existe após ativar o Steam Guard
           Mobile em uma conta real.
=============================================================================
"""

import hmac
import hashlib
import struct
import base64
import time


# =============================================================================
# SEÇÃO 1 — CONFIGURAÇÃO
#
# O shared_secret é o coração de toda a segurança do Steam Guard.
# Ele é gerado pela Valve no momento em que você ativa o Mobile Authenticator
# e é armazenado em dois lugares apenas:
#   - No servidor da Valve
#   - No seu dispositivo (dentro do keychain seguro do Android/iOS)
#
# Ele tem 20 bytes de comprimento e é codificado em base64 para armazenamento.
# Após o registro inicial, ele NUNCA mais trafega pela rede.
#
# Aqui usamos um valor simulado para a demonstração.
# =============================================================================

# Shared secret simulado (20 bytes em base64 — mesmo formato do app real)
SHARED_SECRET_SIMULADO = base64.b64encode(bytes(range(20))).decode()

# Alfabeto proprietário do Steam (base-26)
# Diferente do Google Authenticator que usa números, o Steam usa letras
# O alfabeto exclui vogais e caracteres ambíguos (sem 0/O, sem 1/I)
# para facilitar a digitação sem erros
ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"


# =============================================================================
# SEÇÃO 2 — GERAÇÃO DO CÓDIGO TOTP
#
# Esta é a implementação central do algoritmo. Os passos são:
#
#   1. Decodificar o shared_secret de base64 para bytes brutos
#   2. Calcular a "janela de tempo" atual: floor(unix_timestamp / 30)
#      Isso significa que o código muda a cada 30 segundos exatos
#   3. Empacotar a janela como inteiro de 8 bytes big-endian (padrão RFC 6238)
#   4. Calcular HMAC-SHA1(shared_secret, janela_empacotada)
#      O HMAC garante que sem o shared_secret é impossível reproduzir o resultado
#   5. Aplicar truncamento dinâmico: o último nibble do HMAC define o offset
#      onde os 4 bytes do código serão extraídos
#   6. Converter o número resultante para o alfabeto base-26 do Steam
# =============================================================================

def gerar_codigo(shared_secret_b64, timestamp=None):
    """
    Gera um código Steam Guard para o timestamp fornecido.
    Se timestamp=None, usa o tempo atual.

    Retorna: (codigo, segundos_restantes, janela_atual)
    """
    # Passo 1: decodificar o segredo
    secret_bytes = base64.b64decode(shared_secret_b64)

    # Passo 2: calcular a janela de 30 segundos
    ts = timestamp if timestamp is not None else time.time()
    janela = int(ts) // 30
    segundos_restantes = 30 - (int(ts) % 30)

    # Passo 3: empacotar a janela como big-endian unsigned 64-bit integer
    # ">Q" = big-endian, unsigned long long (8 bytes)
    mensagem = struct.pack(">Q", janela)

    # Passo 4: HMAC-SHA1
    # O shared_secret é a chave; a janela empacotada é a mensagem
    mac = hmac.new(secret_bytes, mensagem, hashlib.sha1).digest()

    # Passo 5: truncamento dinâmico (RFC 6238)
    # O último nibble (4 bits) do HMAC define o offset de extração
    offset = mac[-1] & 0x0F
    # Extraímos 4 bytes a partir do offset e zeramos o bit mais significativo
    # para garantir que o resultado seja sempre positivo
    codigo_int = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF

    # Passo 6: converter para base-26 (alfabeto Steam)
    # Pegamos 5 "dígitos" na base do tamanho do alfabeto (26 caracteres)
    codigo = ""
    for _ in range(5):
        codigo += ALPHABET[codigo_int % len(ALPHABET)]
        codigo_int //= len(ALPHABET)

    return codigo, segundos_restantes, janela


# =============================================================================
# SEÇÃO 3 — DEMONSTRAÇÃO DA JANELA DE TEMPO
#
# Aqui mostramos como o código muda a cada 30 segundos e por que isso
# dificulta o relay attack descrito no Slide 5.
#
# No Steam Guard por E-MAIL (pré-2015):
#   - Código válido por vários minutos
#   - Tempo suficiente para um bot fazer o relay com folga
#
# No TOTP Mobile (2015 em diante):
#   - Código válido por no máximo 30 segundos
#   - O relay precisa acontecer em menos de 30s (ainda possível, mas muito
#     mais difícil de automatizar de forma confiável)
# =============================================================================

def demonstrar_janela_de_tempo(shared_secret_b64):
    print("\n" + "="*60)
    print("  DEMONSTRAÇÃO: Janela de tempo de 30 segundos")
    print("="*60)

    ts_atual = time.time()
    codigo_atual, segundos_restantes, janela_atual = gerar_codigo(shared_secret_b64, ts_atual)

    # Código da janela anterior (30s atrás)
    codigo_anterior, _, _ = gerar_codigo(shared_secret_b64, ts_atual - 30)

    # Código da próxima janela (daqui 30s)
    codigo_proximo, _, _ = gerar_codigo(shared_secret_b64, ts_atual + 30)

    print(f"\n  Janela anterior  (expirado)  : {codigo_anterior}  ← já inválido")
    print(f"  Janela ATUAL     (válida)    : {codigo_atual}  ← válido por {segundos_restantes}s")
    print(f"  Próxima janela   (futura)    : {codigo_proximo}  ← ainda não vale")

    print(f"""
  CONEXÃO COM O ATAQUE (Slide 5):
  ┌─────────────────────────────────────────────────────┐
  │  Guard por e-mail  → código válido por ~5 minutos   │
  │  Bot tem tempo de sobra para fazer o relay           │
  │                                                      │
  │  TOTP Mobile       → código válido por {segundos_restantes:2d} segundos  │
  │  Bot precisa capturar E usar em menos de 30s         │
  │  Muito mais difícil, mas tecnicamente ainda possível │
  │                                                      │
  │  WebAuthn/FIDO2    → não há código para interceptar  │
  │  Chave vinculada ao domínio — relay é impossível     │
  └─────────────────────────────────────────────────────┘
""")


# =============================================================================
# SEÇÃO 4 — DEMONSTRAÇÃO DE SEGURANÇA: SEGREDO ERRADO
#
# Um dos pontos mais importantes do sistema: sem o shared_secret correto,
# é computacionalmente inviável gerar um código válido.
#
# Aqui mostramos que um segredo diferente — mesmo que parecido — gera
# um código completamente diferente. Não há como "adivinhar" ou aproximar.
# =============================================================================

def demonstrar_segredo_errado(shared_secret_correto, timestamp=None):
    print("\n" + "="*60)
    print("  DEMONSTRAÇÃO: Segredo errado = código inválido")
    print("="*60)

    ts = timestamp if timestamp is not None else time.time()

    codigo_correto, _, _ = gerar_codigo(shared_secret_correto, ts)

    # Segredo com apenas 1 byte diferente
    bytes_correto = base64.b64decode(shared_secret_correto)
    bytes_errado = bytearray(bytes_correto)
    bytes_errado[0] ^= 0x01  # flipa apenas 1 bit do primeiro byte
    segredo_errado_1bit = base64.b64encode(bytes(bytes_errado)).decode()
    codigo_1bit, _, _ = gerar_codigo(segredo_errado_1bit, ts)

    # Segredo completamente diferente
    segredo_aleatorio = base64.b64encode(bytes(range(19, -1, -1))).decode()
    codigo_aleatorio, _, _ = gerar_codigo(segredo_aleatorio, ts)

    print(f"\n  Segredo correto          : {shared_secret_correto[:20]}...")
    print(f"  Código gerado            : {codigo_correto}  ← válido")

    print(f"\n  Segredo com 1 bit errado : {segredo_errado_1bit[:20]}...")
    print(f"  Código gerado            : {codigo_1bit}  ← inválido (completamente diferente)")

    print(f"\n  Segredo totalmente errado: {segredo_aleatorio[:20]}...")
    print(f"  Código gerado            : {codigo_aleatorio}  ← inválido")

    print(f"""
  CONCLUSÃO:
  O HMAC-SHA1 é projetado para ser sensível a qualquer mudança na chave.
  Não há relação matemática visível entre o código correto e os errados.
  Um atacante sem o shared_secret não tem nenhum ponto de partida —
  teria que testar 26^5 = 11.881.376 combinações por janela de 30s,
  e o servidor bloqueia tentativas em excesso.
""")


# =============================================================================
# SEÇÃO 5 — VERIFICAÇÃO (lado do servidor)
#
# O servidor da Valve faz exatamente a mesma operação HMAC-SHA1 com o
# shared_secret que ele armazena e compara com o código recebido.
#
# Para tolerar pequenas diferenças de relógio entre o dispositivo e o
# servidor, ele aceita também as janelas vizinhas (±1 janela = ±30s).
# =============================================================================

def verificar_codigo(shared_secret_b64, codigo_informado):
    """
    Simula a verificação do lado do servidor.
    Aceita a janela atual e as duas vizinhas (±30s) para tolerar clock skew.
    """
    ts_atual = time.time()

    for delta in [-1, 0, 1]:  # janela anterior, atual e próxima
        ts_testado = ts_atual + (delta * 30)
        codigo_esperado, _, janela = gerar_codigo(shared_secret_b64, ts_testado)

        if codigo_informado.upper() == codigo_esperado:
            descricao = {-1: "janela anterior", 0: "janela atual", 1: "próxima janela"}
            return True, descricao[delta]

    return False, None


def demonstrar_verificacao(shared_secret_b64):
    print("\n" + "="*60)
    print("  DEMONSTRAÇÃO: Verificação do lado do servidor")
    print("="*60)

    codigo_atual, segundos_restantes, _ = gerar_codigo(shared_secret_b64)

    print(f"\n  Código atual gerado: {codigo_atual} ({segundos_restantes}s restantes)")

    # Testa código correto
    valido, janela_desc = verificar_codigo(shared_secret_b64, codigo_atual)
    print(f"\n  Verificando '{codigo_atual}'  → {'✓ VÁLIDO' if valido else '✗ INVÁLIDO'}", end="")
    if valido:
        print(f" (aceito via {janela_desc})")

    # Testa código inventado
    codigo_falso = "XXXXX"
    valido2, _ = verificar_codigo(shared_secret_b64, codigo_falso)
    print(f"  Verificando '{codigo_falso}'  → {'✓ VÁLIDO' if valido2 else '✗ INVÁLIDO'}")

    print(f"""
  NOTA SOBRE CLOCK SKEW:
  O servidor aceita ±1 janela (±30s) para compensar diferenças de relógio
  entre o dispositivo do usuário e os servidores da Valve.
  Isso não compromete a segurança — a janela de exposição continua curta.
""")


# =============================================================================
# PONTO DE ENTRADA — executa todas as seções em ordem
# =============================================================================

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  DEMO: Implementação do TOTP do Steam Guard")
    print("  Disciplina: Segurança de Sistemas")
    print("="*60)

    print(f"\n  Shared secret simulado : {SHARED_SECRET_SIMULADO}")
    print(f"  Alfabeto Steam (base-26): {ALPHABET}")
    print(f"  Tamanho do alfabeto    : {len(ALPHABET)} caracteres")
    print(f"  Combinações possíveis  : {len(ALPHABET)**5:,} (26^5)")

    # Executa as demonstrações em ordem
    demonstrar_janela_de_tempo(SHARED_SECRET_SIMULADO)
    demonstrar_segredo_errado(SHARED_SECRET_SIMULADO)
    demonstrar_verificacao(SHARED_SECRET_SIMULADO)

    print("="*60)
    print("  FIM DA DEMO")
    print("="*60 + "\n")
