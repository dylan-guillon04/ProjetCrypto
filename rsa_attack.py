# Attaque RSA par facteur premier partagé (« PGCD en lot »)
# =========================================================
# 
# Idée : une clé RSA publique contient un module N = p * q.
# Retrouver p et q à partir de N (factoriser) est impossible en pratique
# pour des tailles réelles (1024 bits et plus).
# 
# MAIS si un générateur aléatoire de mauvaise qualité fait que deux clés
# utilisent le même nombre premier p :
#         N1 = p * q1      et      N2 = p * q2
# alors un simple PGCD(N1, N2) = p, calculé en quelques microsecondes,
# révèle p, puis q1 = N1 / p et q2 = N2 / p : les deux clés sont cassées.
# 
# Ce script est une démonstration pédagogique sur des clés générées par nous-mêmes. 
# Aucune clé réelle n'est utilisée.
#
# Utilisation :
#     python rsa_attack.py           # tout s'affiche d'un coup
#     python rsa_attack.py --pause   # attend « Entrée » entre chaque étape (présentation)


import argparse
import os
import sys
import time
from itertools import combinations
from math import gcd
from random import sample, seed

from Crypto.Util.number import getPrime

# Paramètres de la démonstration
TAILLE_PREMIER = 512   # bits de chaque premier -> modules N d'environ 1024 bits
NB_PREMIERS = 10       # PRNG faible : seulement 10 premiers possibles...
NB_CLES = 20           # ... pour fabriquer 20 clés RSA
E = 65537              # exposant public standard
MESSAGE_SECRET = "Code du coffre-fort : 4821"


# Affichage (couleurs dans le terminal, désactivées si non supportées)
if os.name == "nt":
    os.system("")
try:
    sys.stdout.reconfigure(encoding="utf-8")  # caractères spéciaux sous Windows
except AttributeError:
    pass

COULEURS = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def couleur(texte, code): return f"\033[{code}m{texte}\033[0m" if COULEURS else str(texte)
def rouge(t):  return couleur(t, "1;31")
def vert(t):   return couleur(t, "1;32")
def jaune(t):  return couleur(t, "1;33")
def bleu(t):   return couleur(t, "1;36")
def gris(t):   return couleur(t, "2")
def gras(t):   return couleur(t, "1")


PAUSE = False


def titre_etape(numero, texte):
    """Affiche un grand titre d'étape (et attend Entrée en mode --pause)."""
    if PAUSE:
        input(gris("\n[Entrée pour continuer]"))
    print()
    print(bleu("═" * 72))
    print(bleu(f"  ÉTAPE {numero} — {texte}"))
    print(bleu("═" * 72))


def abrege(x, chiffres=8):
    """Raccourcit un grand nombre : 12345678…87654321 (1024 bits)."""
    s = str(x)
    if len(s) <= 2 * chiffres + 1:
        return s
    return f"{s[:chiffres]}…{s[-chiffres:]} {gris(f'({x.bit_length()} bits)')}"


# --------------------------------------------------------------------------
# Étape 1 : génération des clés avec un aléa défaillant
# --------------------------------------------------------------------------
def generer_modulos() -> list[tuple[int, int, int]]:
    """ 
    Simule un générateur défaillant : 
    au lieu de tirer des premiers vraiment uniques,
    il pioche dans une petite réserve de NB_PREMIERS premiers.
    seed(1) rend le tirage des paires reproductible d'une exécution à l'autre.
    Retourne la liste des clés (p, q, N) et la réserve de premiers.
    """
    seed(1)
    pool = [getPrime(TAILLE_PREMIER) for _ in range(NB_PREMIERS)]
    modulo = []
    for _ in range(NB_CLES):
        p, q = sample(pool, 2)          # 2 premiers distincts de la réserve
        modulo.append((p, q, p * q))    # clé = (p, q, N = p*q)
    return modulo, pool


def afficher_generation(modulo, pool):
    titre_etape(1, "Génération de 20 clés RSA avec un aléa FAIBLE")
    print(f"""
            Un bon générateur produit des premiers tous différents (2^{TAILLE_PREMIER} choix possibles). 
            Le nôtre est {rouge('défaillant')} : 
            il ne dispose que de {rouge(NB_PREMIERS)} premiers 
            et fabrique {NB_CLES} clés en les combinant deux à deux.
            """)
    nom = {p: f"P{i}" for i, p in enumerate(pool)}  # étiquette lisible par premier
    print(gris("  Vue \"interne\" » du générateur :"))
    print(f"  {'Clé':<5} {'p':<4} {'q':<4} Module public N = p * q")
    print(f"  {'-' * 5} {'-' * 4} {'-' * 4} {'-' * 40}")
    for i, (p, q, n) in enumerate(modulo):
        print(f"  N{i:02d}   {jaune(f'{nom[p]:<4}')} {jaune(f'{nom[q]:<4}')} {abrege(n)}")
    print(gris("\n  Remarque : on voit déjà que les mêmes P0…P9 reviennent souvent !"))


# --------------------------------------------------------------------------
# Étape 2 : l'attaquant compare toutes les paires de modules publics
# --------------------------------------------------------------------------
def afficher_collisions(modulo):
    """
    L'attaquant ne connaît QUE les modules N publics.
    Pour chaque paire (Ni, Nj) il calcule PGCD(Ni, Nj) :
      - = 1      -> aucun premier en commun (cas normal)
      - = Ni     -> les deux clés sont identiques (même p et même q)
      - autre    -> facteur premier partagé : les deux clés sont cassées !
    Retourne l'ensemble des indices de clés cassées.
    """
    titre_etape(2, "L'attaquant calcule PGCD(Ni, Nj) pour chaque paire")
    nb_paires = len(modulo) * (len(modulo) - 1) // 2
    print(f"\n  Il ne voit que les {len(modulo)} modules publics -> {nb_paires} paires à tester.\n")

    debut = time.perf_counter()
    partage, identique = [], []
    for (i, a), (j, b) in combinations(enumerate(modulo), 2):
        pgcd = gcd(a[2], b[2])
        if pgcd == a[2]:
            identique.append((i, j))
        elif pgcd > 1:
            partage.append((i, j, pgcd))
    duree = time.perf_counter() - debut

    # Matrice visuelle des collisions : une case par paire de clés
    marque = {}
    char_partage = rouge('■')
    char_identique = jaune('▲')
    char_rien = gris('·')
    for i, j, _ in partage:
        marque[(i, j)] = marque[(j, i)] = char_partage
    for i, j in identique:
        marque[(i, j)] = marque[(j, i)] = char_identique
    print("  Matrice des PGCD   " + gris(f"({char_partage} facteur partagé   "
                                         f"{char_identique} clé identique   "
                                         f"{char_rien} rien)"))
    print("       " + " ".join(f"{j:02d}" for j in range(len(modulo))))
    for i in range(len(modulo)):
        cases = []
        for j in range(len(modulo)):
            cases.append(gris(" \\") if i == j else " " + marque.get((i, j), char_rien))
        print(f"   N{i:02d} " + " ".join(cases))

    # Quelques exemples concrets
    print(f"\n  Exemples de collisions trouvées :")
    for i, j, pgcd in partage[:5]:
        print(f"    PGCD(N{i:02d}, N{j:02d}) = {abrege(pgcd)}  {rouge('<- premier commun !')}")
    if len(partage) > 5:
        print(gris(f"    ... + {len(partage) - 5} autres"))

    casses = {k for i, j, _ in partage for k in (i, j)}
    print(f"""
  {gras('Résultat')} : {rouge(len(partage))} paires partagent un premier, {jaune(len(identique))} paires sont identiques.
  {gras('Temps total')} : {vert(f'{duree * 1000:.2f} ms')} pour {nb_paires} PGCD.""")
    return casses


# --------------------------------------------------------------------------
# Étape 3 : on casse complètement une clé (la clé N00)
# --------------------------------------------------------------------------
def retrouver_facteur_partage(modulo):
    """
    Reconstitue la clé privée de la victime N00 :
      1. p = PGCD(N00, Nj) pour une autre clé Nj qui partage un premier
      2. q = N00 / p
      3. phi(N) = (p - 1)(q - 1)
      4. d = e^(-1) mod phi(N)   <- clé privée !
    """
    titre_etape(3, "Reconstruction de la clé privée de la victime N00")
    e = E
    p_original, q_original, n = modulo[0]
    print(f"\n  Clé publique de la victime : N00 = {abrege(n)}, e = {e}\n")

    p = None
    for j, (_, _, other_N) in enumerate(modulo[1:], start=1):
        pgcd = gcd(n, other_N)
        if 1 < pgcd < n:
            p = pgcd
            print(f"{f'  (1) p = PGCD(N00, N{j:02d})':<30} = {abrege(p)}")
            break

    if p is None:
        raise ValueError("Aucun facteur partagé trouvé pour N00")

    q = n // p                    # division exacte : N = p * q
    phi = (p - 1) * (q - 1)       # indicatrice d'Euler
    d = pow(e, -1, phi)           # inverse modulaire de e : la clé privée

    print(f"{f'  (2) q = N00 / p':<30} = {abrege(q)}")
    print(f"{f'  (3) Phi(N) = (p-1)(q-1)':<30} = {abrege(phi)}")
    print(f"{f'  (4) d = e^-1 mod Phi(N)':<30} = {rouge(abrege(d))}")
    print(f"\n  {rouge('-> La clé privée d est retrouvée SANS jamais factoriser N directement.')}")
    return p_original, q_original, n, p, q, e, d


# --------------------------------------------------------------------------
# Étape 4 : preuve que la clé retrouvée fonctionne
# --------------------------------------------------------------------------
def valider_cle_privee(modulo, p, q, n, e, d):
    """
    Un correspondant chiffre un message pour la victime avec sa clé
    PUBLIQUE (N, e). L'attaquant le déchiffre avec la clé privée d volée.
    (RSA « manuel » sans padding, suffisant pour la démonstration.)
    """
    titre_etape(4, "Preuve : l'attaquant déchiffre un message secret")
    p_original, q_original, _ = modulo[0]

    m = int.from_bytes(MESSAGE_SECRET.encode(), "big")      # texte -> nombre
    c = pow(m, e, n)                                        # chiffrement  c = m^e mod N
    m_dechiffre = pow(c, d, n)                              # déchiffrement m = c^d mod N
    texte = m_dechiffre.to_bytes((m_dechiffre.bit_length() + 7) // 8, "big").decode()

    print(f"\n  Message envoyé à la victime : \"{MESSAGE_SECRET}\"")
    print(f"  Chiffré intercepté (c = m^e mod N) : {abrege(c)}")
    print(f"  Déchiffré par l'attaquant (c^d mod N) : \"{rouge(texte)}\"\n")

    assert m_dechiffre == m
    assert sorted((p, q)) == sorted((p_original, q_original))
    print(f"  {vert('OK')}  Le message déchiffré est identique à l'original.")
    print(f"  {vert('OK')}  Les facteurs p, q retrouvés sont exactement ceux du générateur.")


# --------------------------------------------------------------------------
# Étape 5 : bilan et contre-mesures
# --------------------------------------------------------------------------
def afficher_bilan(modulo, casses):
    titre_etape(5, "Bilan")
    total = len(modulo)
    pct = 100 * len(casses) / total
    barre = rouge("█" * len(casses)) + vert("█" * (total - len(casses)))
    print(f"""
  Clés compromises : {barre}  {rouge(f'{len(casses)}/{total}')} ({pct:.0f} %)

  {gras('Pourquoi c’est grave ?')}
    • Factoriser un N de 1024 bits : des années de calcul sur un supercalculateur.
    • Un PGCD entre deux N         : quelques microsecondes sur un portable.
    -> La sécurité de RSA s'effondre uniquement à cause d'un mauvais aléa.

  {gras('Cas réel')} : en 2012 (Heninger et al., Lenstra et al.), des milliers de clés
  RSA sur Internet partageaient un premier, à cause d'appareils embarqués
  générant leurs clés au démarrage, sans assez d'entropie.

  {gras('Contre-mesures')} :
    {vert('OK')}  utiliser un CSPRNG (os.urandom, secrets, /dev/urandom)
    {vert('OK')}  vérifier qu'il y a assez d'entropie avant de générer des clés
    {vert('OK')}  ne pas générer les clés au tout premier démarrage d'un appareil
""")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Démonstration : attaque RSA par facteur partagé")
    parser.add_argument("--pause", action="store_true",
                        help="attendre « Entrée » entre chaque étape (mode présentation)")
    PAUSE = parser.parse_args().pause

    print(bleu(gras("""
  ====================================================================
  |   ATTAQUE RSA : quand deux clés partagent un nombre premier      |
  |                                                                  |
  |      N1 = p · q1    N2 = p · q2    ==>    PGCD(N1, N2) = p       |
  ====================================================================""")))

    modulo, pool = generer_modulos()
    afficher_generation(modulo, pool)
    casses = afficher_collisions(modulo)
    p_original, q_original, n, p, q, e, d = retrouver_facteur_partage(modulo)
    valider_cle_privee(modulo, p, q, n, e, d)
    afficher_bilan(modulo, casses)
