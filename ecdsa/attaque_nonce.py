# Attaque ECDSA par réutilisation du nonce
# ========================================
#
# Idée : chaque signature ECDSA doit utiliser un nonce k secret et NOUVEAU.
# Si le même k sert à signer deux messages différents (hachés h1 ≠ h2),
# les deux signatures ont le même r et on obtient deux équations :
#         s1 = k⁻¹·(h1 + r·d)      s2 = k⁻¹·(h2 + r·d)      (mod n)
# En les soustrayant, d disparaît : s1 − s2 = k⁻¹·(h1 − h2), donc
#         k = (h1 − h2)·(s1 − s2)⁻¹ mod n
# puis on isole d dans la première équation :
#         d = (s1·k − h1)·r⁻¹ mod n
#
# Ce script est une démonstration pédagogique sur une clé générée par nous-mêmes.
# Aucune clé réelle n'est utilisée.
#
# Utilisation :
#     python attaque_nonce.py           # tout s'affiche d'un coup
#     python attaque_nonce.py --pause   # attend « Entrée » entre chaque étape (présentation)


import argparse
import os
import sys

from courbe import G, N, multiplication
from ecdsa_simple import generer_cles, hacher, nombre_aleatoire, signer, verifier

# Paramètres de la démonstration
MESSAGE_1 = "Premier message signé"
MESSAGE_2 = "Deuxième message signé"
FAUX_MESSAGE = "Message choisi par l'attaquant"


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
    """Raccourcit un grand nombre : 12345678…87654321 (256 bits)."""
    s = str(x)
    if len(s) <= 2 * chiffres + 1:
        return s
    return f"{s[:chiffres]}…{s[-chiffres:]} {gris(f'({x.bit_length()} bits)')}"


# --------------------------------------------------------------------------
# Formules de l'attaque
# --------------------------------------------------------------------------
def retrouver_k(h1, s1, h2, s2):
    """k = (h1 − h2)·(s1 − s2)⁻¹ mod n"""
    return (h1 - h2) * pow(s1 - s2, -1, N) % N


def retrouver_d(h, r, s, k):
    """d = (s·k − h)·r⁻¹ mod n   (on isole d dans s = k⁻¹·(h + r·d))"""
    return (s * k - h) * pow(r, -1, N) % N


# --------------------------------------------------------------------------
# Étape 1 : la victime signe deux messages avec le même nonce
# --------------------------------------------------------------------------
def signer_avec_nonce_fixe():
    """
    Simule une implémentation défaillante : le nonce k est tiré une seule fois,
    puis réutilisé pour signer deux messages différents.
    Retourne la clé (d, Q), le nonce k et les deux signatures.
    """
    titre_etape(1, "La victime signe deux messages avec le MÊME nonce k")
    d, Q = generer_cles()
    k = nombre_aleatoire()
    signature1 = signer(MESSAGE_1, d, k)
    signature2 = signer(MESSAGE_2, d, k)

    print(f"""
  Une bonne implémentation tire un nouveau k secret pour {vert('chaque')} signature.
  La nôtre est {rouge('défaillante')} : k est tiré {rouge('une seule fois')} puis réutilisé.
""")
    print(gris("  Vue \"interne\" de la victime :"))
    print(f"    Clé privée d  = {jaune(abrege(d))}")
    print(f"    Nonce k       = {jaune(abrege(k))}  {rouge('<- le même pour les deux signatures')}")
    print(f"    Clé publique Q = d·G (publiée)")
    return d, Q, k, signature1, signature2


# --------------------------------------------------------------------------
# Étape 2 : l'attaquant observe les signatures publiques
# --------------------------------------------------------------------------
def afficher_signatures(signature1, signature2):
    """
    L'attaquant ne voit que les messages, les signatures (r, s) et Q.
    Puisque r = (k·G).x mod n, deux signatures du même k ont le même r.
    """
    titre_etape(2, "L'attaquant compare les signatures publiques")
    (r1, s1), (r2, s2) = signature1, signature2
    print(f"""
  Signature de "{MESSAGE_1}" :
    r1 = {abrege(r1)}
    s1 = {abrege(s1)}
  Signature de "{MESSAGE_2}" :
    r2 = {abrege(r2)}
    s2 = {abrege(s2)}
""")
    if r1 == r2:
        print(f"  {rouge('r1 = r2  ->  le même nonce k a servi deux fois !')}")
    else:
        print(f"  {vert('r1 ≠ r2  ->  nonces différents, l’attaque ne s’applique pas.')}")


# --------------------------------------------------------------------------
# Étape 3 : on retrouve k, puis la clé privée d
# --------------------------------------------------------------------------
def retrouver_cle_privee(signature1, signature2):
    """
    Reconstitue la clé privée de la victime :
      1. h1, h2 = SHA-256 des deux messages (publics)
      2. k = (h1 − h2)·(s1 − s2)⁻¹ mod n
      3. d = (s1·k − h1)·r⁻¹ mod n   <- clé privée !
    """
    titre_etape(3, "Reconstruction du nonce k puis de la clé privée d")
    (r, s1), (_, s2) = signature1, signature2
    h1, h2 = hacher(MESSAGE_1), hacher(MESSAGE_2)
    k = retrouver_k(h1, s1, h2, s2)
    d = retrouver_d(h1, r, s1, k)

    print()
    print(f"{'  (1) h1 = SHA-256(message 1)':<36} = {abrege(h1)}")
    print(f"{'      h2 = SHA-256(message 2)':<36} = {abrege(h2)}")
    print(f"{'  (2) k = (h1 − h2)·(s1 − s2)⁻¹':<36} = {abrege(k)}")
    print(f"{'  (3) d = (s1·k − h1)·r⁻¹':<36} = {rouge(abrege(d))}")
    print(f"\n  {rouge('-> La clé privée d est retrouvée avec deux soustractions et deux inverses.')}")
    return k, d


# --------------------------------------------------------------------------
# Étape 4 : preuve que la clé retrouvée fonctionne
# --------------------------------------------------------------------------
def valider_cle_privee(d, Q, k, k_trouve, d_trouve):
    """
    L'attaquant signe un message de son choix avec la clé d volée.
    N'importe quel vérificateur l'accepte avec la clé publique Q de la victime.
    """
    titre_etape(4, "Preuve : l'attaquant signe un message à la place de la victime")
    signature_attaquant = signer(FAUX_MESSAGE, d_trouve, nombre_aleatoire())
    valide = verifier(FAUX_MESSAGE, signature_attaquant, Q)

    print(f"\n  Message signé par l'attaquant : \"{FAUX_MESSAGE}\"")
    print(f"  Vérification avec la clé publique Q de la victime : {rouge('VALIDE') if valide else vert('rejetée')}\n")

    assert k_trouve == k
    assert d_trouve == d and multiplication(d_trouve, G) == Q
    assert valide
    print(f"  {vert('OK')}  Le nonce k retrouvé est exactement celui de la victime.")
    print(f"  {vert('OK')}  La clé d retrouvée est exactement la clé privée d'origine (d·G = Q).")
    print(f"  {vert('OK')}  Une signature faite avec d retrouvé est acceptée.")


# --------------------------------------------------------------------------
# Étape 5 : bilan et contre-mesures
# --------------------------------------------------------------------------
def afficher_bilan():
    titre_etape(5, "Bilan")
    print(f"""
  {gras('Pourquoi c’est grave ?')}
    • Retrouver d à partir de Q (logarithme discret, 256 bits) : hors de portée.
    • Deux signatures avec le même k                           : quelques calculs modulo n.
    -> La sécurité d'ECDSA s'effondre uniquement à cause d'un nonce répété.

  {gras('Contre-mesures')} :
    {vert('OK')}  tirer k avec un CSPRNG (secrets, os.urandom), jamais deux fois le même
    {vert('OK')}  ou utiliser des nonces déterministes (RFC 6979) : k = f(d, message)
""")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Démonstration : attaque ECDSA par nonce réutilisé")
    parser.add_argument("--pause", action="store_true",
                        help="attendre « Entrée » entre chaque étape (mode présentation)")
    PAUSE = parser.parse_args().pause

    print(bleu(gras("""
  ====================================================================
  |   ATTAQUE ECDSA : quand deux signatures partagent le nonce k     |
  |                                                                  |
  |     même k  ==>  même r  ==>  k = (h1 − h2)·(s1 − s2)⁻¹ mod n    |
  ====================================================================""")))

    d, Q, k, signature1, signature2 = signer_avec_nonce_fixe()
    afficher_signatures(signature1, signature2)
    k_trouve, d_trouve = retrouver_cle_privee(signature1, signature2)
    valider_cle_privee(d, Q, k, k_trouve, d_trouve)
    afficher_bilan()
