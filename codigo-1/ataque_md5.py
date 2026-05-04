"""
=============================================================================
  DEMO DIDÁTICA — Segurança de Sistemas
  Código 1: O problema do MD5 sem salt e a defesa com bcrypt

  ATENÇÃO: Este script é exclusivamente educacional.
           Simula um cenário de banco de dados vazado em ambiente local,
           sem qualquer conexão com sistemas reais.
=============================================================================
"""

import hashlib
import sys
import time
import bcrypt

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


# =============================================================================
# SEÇÃO 1 — BANCO DE DADOS SIMULADO
#
# Imagine que este dicionário representa a tabela de usuários que um
# atacante obteve após invadir um servidor.
#
# Situação REAL da Steam em 2011:
#   - Senhas armazenadas como MD5 puro, sem nenhum salt
#   - Isso significa que hash("123456") é sempre o mesmo valor,
#     não importa em qual servidor ou banco de dados esteja
#
# Formato: { "usuario": "hash_md5_da_senha" }
# =============================================================================

banco_vazado_md5 = {
    "joao_steam":   "e10adc3949ba59abbe56e057f20f883e",  # senha: 123456
    "maria_gamer":  "5f4dcc3b5aa765d61d8327deb882cf99",  # senha: password
    "carlos99":     "d8578edf8458ce06fbc5bb76a58c5ca4",  # senha: qwerty
    "ana_player":   "96e79218965eb72c92a549dd5a330112",  # senha: 111111
    "pedro_cs":     "e10adc3949ba59abbe56e057f20f883e",  # senha: 123456 (mesma que joao!)
    "lucas_top":    "827ccb0eea8a706c4c34a16891f84e7b",  # senha: 12345
    "fernanda_rpg": "25f9e794323b453885f5181f1b624d0b",  # senha: 123456789
}

# Observe que joao_steam e pedro_cs têm o MESMO hash — mesma senha, imediatamente
# visível para o atacante sem precisar quebrar nada.


# =============================================================================
# SEÇÃO 2 — WORDLIST (dicionário de ataque)
#
# Na vida real, atacantes usam wordlists com dezenas de milhões de senhas
# comuns (ex: RockYou — 14 milhões de senhas vazadas em 2009).
#
# Aqui usamos uma lista pequena para demonstração, mas o princípio é idêntico:
# calcular o MD5 de cada palavra e comparar com os hashes vazados.
# =============================================================================

wordlist = [
    "123456", "password", "qwerty", "111111", "12345",
    "123456789", "iloveyou", "admin", "letmein", "welcome",
    "monkey", "dragon", "master", "sunshine", "princess",
    "abc123", "shadow", "superman", "michael", "football",
]


# =============================================================================
# SEÇÃO 3 — FUNÇÃO DE ATAQUE POR FORÇA BRUTA (MD5 sem salt)
#
# Para cada senha da wordlist:
#   1. Calcula o MD5
#   2. Compara com todos os hashes do banco vazado
#   3. Se encontrar correspondência, registra a senha descoberta
#
# Isso é possível porque sem salt, o mesmo input sempre gera o mesmo hash.
# Não há nenhuma variável aleatória protegendo o cálculo.
# =============================================================================

def atacar_banco_md5(banco, wordlist):
    print("\n" + "="*60)
    print("  ATAQUE: Força bruta contra hashes MD5 sem salt")
    print("="*60)
    print(f"  Usuários no banco vazado : {len(banco)}")
    print(f"  Senhas na wordlist        : {len(wordlist)}")
    print("-"*60)

    senhas_descobertas = {}
    inicio = time.time()

    for palavra in wordlist:
        # Calcula o MD5 da palavra atual
        hash_tentativa = hashlib.md5(palavra.encode()).hexdigest()

        # Compara com TODOS os hashes do banco de uma vez
        # (sem salt = um único cálculo serve pra comparar com todos os usuários)
        for usuario, hash_banco in banco.items():
            if hash_tentativa == hash_banco:
                senhas_descobertas[usuario] = palavra

    tempo_total = time.time() - inicio

    # Exibe resultados
    print(f"\n  Senhas quebradas: {len(senhas_descobertas)} de {len(banco)}\n")
    for usuario, senha in senhas_descobertas.items():
        print(f"  [QUEBRADO] {usuario:20s} → senha: '{senha}'")

    print(f"\n  Tempo total do ataque: {tempo_total:.4f} segundos")
    print("\n  OBSERVAÇÃO: joao_steam e pedro_cs têm o mesmo hash.")
    print("  O atacante sabe que usam a mesma senha ANTES de quebrá-la.\n")

    return senhas_descobertas


# =============================================================================
# SEÇÃO 4 — BANCO DE DADOS COM bcrypt (defesa correta)
#
# Agora simulamos como um sistema SEGURO armazenaria as mesmas senhas.
#
# bcrypt faz três coisas automaticamente:
#   1. Gera um salt aleatório único para cada senha
#   2. Aplica uma função de hash lenta e custosa (ao contrário do MD5)
#   3. Embute o salt dentro do hash resultante (não precisa guardar separado)
#
# O resultado é que mesmo duas senhas idênticas geram hashes completamente
# diferentes, e cada tentativa de quebra leva ~200ms em vez de microsegundos.
# =============================================================================

def gerar_banco_bcrypt(senhas_originais):
    """
    Simula o cadastro de usuários num sistema que usa bcrypt.
    Na prática, isso acontece quando o usuário cria a conta.
    """
    print("\n" + "="*60)
    print("  DEFESA: Gerando banco de dados com bcrypt + salt")
    print("="*60)

    banco_bcrypt = {}
    for usuario, senha in senhas_originais.items():
        # bcrypt.hashpw() gera o salt e faz o hash em uma única chamada
        # O parâmetro 'rounds' define o custo computacional (12 é padrão atual)
        hash_seguro = bcrypt.hashpw(senha.encode(), bcrypt.gensalt(rounds=12))
        banco_bcrypt[usuario] = hash_seguro
        print(f"  {usuario:20s} → {hash_seguro[:40].decode()}...")

    print("\n  OBSERVAÇÃO: mesmo joao_steam e pedro_cs (mesma senha '123456')")
    print("  têm hashes completamente diferentes. O atacante não consegue")
    print("  identificar que são iguais sem quebrar cada um individualmente.\n")

    return banco_bcrypt


# =============================================================================
# SEÇÃO 5 — TENTATIVA DE ATAQUE CONTRA bcrypt
#
# Repetimos o mesmo ataque de força bruta, mas agora contra o banco bcrypt.
#
# O atacante ainda tem a wordlist e os hashes — mas agora cada verificação
# exige que bcrypt recalcule o hash com o salt específico daquele usuário,
# e isso leva ~200ms por tentativa.
#
# Matemática simples:
#   MD5:    20 senhas × ~0.000001s = praticamente instantâneo
#   bcrypt: 20 senhas × 7 usuários × ~0.2s = ~28 segundos só com nossa
#           wordlist pequena. Com 14 milhões de senhas (RockYou): anos.
# =============================================================================

def atacar_banco_bcrypt(banco, wordlist):
    print("\n" + "="*60)
    print("  ATAQUE: Força bruta contra hashes bcrypt")
    print("="*60)
    print(f"  Usuários no banco         : {len(banco)}")
    print(f"  Senhas na wordlist        : {len(wordlist)}")
    print(f"  Testando apenas as 3 primeiras senhas da wordlist")
    print(f"  (o script ficaria lento demais com todas)\n")
    print("-"*60)

    senhas_descobertas = {}
    inicio = time.time()

    # Limitamos a 3 palavras para a demo não demorar demais
    for i, palavra in enumerate(wordlist[:3]):
        print(f"  Testando '{palavra}'...")
        for usuario, hash_banco in banco.items():
            # bcrypt.checkpw() extrai o salt do hash e refaz o cálculo
            # Isso é o que torna o ataque lento — não tem atalho
            if bcrypt.checkpw(palavra.encode(), hash_banco):
                senhas_descobertas[usuario] = palavra

    tempo_total = time.time() - inicio
    tentativas = 3 * len(banco)

    print(f"\n  {tentativas} tentativas em {tempo_total:.2f} segundos")
    print(f"  (~{tempo_total/tentativas:.3f}s por tentativa)")

    if senhas_descobertas:
        for usuario, senha in senhas_descobertas.items():
            print(f"  [QUEBRADO] {usuario} → '{senha}'")
    else:
        print(f"\n  Nenhuma senha quebrada nas 3 primeiras tentativas.")

    # Projeção do custo real
    tempo_por_tentativa = tempo_total / tentativas
    total_wordlist_completa = tempo_por_tentativa * len(wordlist) * len(banco)
    print(f"\n  PROJEÇÃO: com a wordlist completa ({len(wordlist)} senhas) × {len(banco)} usuários:")
    print(f"  Estimativa: {total_wordlist_completa:.1f} segundos ({total_wordlist_completa/60:.1f} minutos)")
    print(f"  Com RockYou (14M senhas): {tempo_por_tentativa * 14_000_000 / 3600:.0f}+ horas por usuário\n")


# =============================================================================
# SEÇÃO 6 — COMPARAÇÃO FINAL
#
# Resumo visual do que foi demonstrado.
# =============================================================================

def resumo_comparativo():
    print("\n" + "="*60)
    print("  RESUMO COMPARATIVO")
    print("="*60)
    print(f"  {'Característica':<30} {'MD5 sem salt':<15} {'bcrypt'}")
    print("-"*60)
    comparacoes = [
        ("Salt automático",           "Não",           "Sim"),
        ("Senhas iguais = hash igual", "Sim (perigo!)", "Não"),
        ("Tempo por hash",            "< 0.001ms",     "~200ms"),
        ("Resistente a rainbow table","Não",           "Sim"),
        ("GPU crack (109 h/s)",       "Trivial",       "Inviável"),
        ("Recomendado hoje",          "Nunca",         "Sim"),
    ]
    for caract, md5, bc in comparacoes:
        print(f"  {caract:<30} {md5:<15} {bc}")
    print("="*60 + "\n")


# =============================================================================
# PONTO DE ENTRADA — executa todas as seções em ordem
# =============================================================================

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  DEMO: MD5 sem salt vs bcrypt")
    print("  Disciplina: Segurança de Sistemas")
    print("="*60)

    # Mapa usuario → senha original (só pra gerar o banco bcrypt)
    senhas_originais = {
        "joao_steam":   "123456",
        "maria_gamer":  "password",
        "carlos99":     "qwerty",
        "ana_player":   "111111",
        "pedro_cs":     "123456",
        "lucas_top":    "12345",
        "fernanda_rpg": "123456789",
    }

    # 1. Ataque contra MD5
    atacar_banco_md5(banco_vazado_md5, wordlist)

    # 2. Gera banco com bcrypt
    banco_bcrypt = gerar_banco_bcrypt(senhas_originais)

    # 3. Mesmo ataque contra bcrypt
    atacar_banco_bcrypt(banco_bcrypt, wordlist)

    # 4. Resumo
    resumo_comparativo()
