# ECDSA « à la main » sur secp256k1
# =================================
#
# On n'utilise pas de bibliothèque ECDSA : elles choisissent le nonce k elles-mêmes,
# alors que l'attaque a justement besoin de le contrôler. Ici, signer() reçoit k
# en paramètre.
#
#   Clé privée : d au hasard dans [1, n−1]      Clé publique : Q = d·G
#   Signature  : r = (k·G).x mod n     s = k⁻¹·(h + r·d) mod n
#   Vérif.     : w = s⁻¹, u1 = h·w, u2 = r·w (mod n), valide si (u1·G + u2·Q).x mod n == r
#
# Pas de normalisation « low-s » (s -> n − s) : sinon l'attaque simple ne marche plus directement.
#
# Utilisation (petits tests) :
#     python ecdsa_simple.py


import hashlib
import secrets

from courbe import G, N, INFINI, addition, multiplication


def hacher(message):
    """h = SHA-256(message), converti en entier puis réduit modulo n."""
    return int.from_bytes(hashlib.sha256(message.encode()).digest(), "big") % N


def nombre_aleatoire():
    """Entier aléatoire sûr dans [1, n−1] (pour d ou pour un bon nonce k)."""
    return secrets.randbelow(N - 1) + 1


def generer_cles():
    """Retourne (d, Q) : la clé privée d et la clé publique Q = d·G."""
    d = nombre_aleatoire()
    return d, multiplication(d, G)


def signer(message, d, k):
    """
    Signe le message avec la clé privée d et le nonce k (choisi par l'appelant !).
      r = (k·G).x mod n
      s = k⁻¹·(h + r·d) mod n
    Retourne la signature (r, s).
    """
    h = hacher(message)
    r = multiplication(k, G)[0] % N
    s = pow(k, -1, N) * (h + r * d) % N
    return r, s


def verifier(message, signature, Q):
    """
    Vérifie la signature (r, s) du message avec la clé publique Q.
      w = s⁻¹, u1 = h·w, u2 = r·w (mod n)
      X = u1·G + u2·Q ; valide si X.x mod n == r
    """
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):    # signature reçue : on refuse les valeurs hors bornes
        return False
    h = hacher(message)
    w = pow(s, -1, N)
    u1 = h * w % N
    u2 = r * w % N
    X = addition(multiplication(u1, G), multiplication(u2, Q))
    return X is not INFINI and X[0] % N == r


if __name__ == "__main__":
    d, Q = generer_cles()
    message = "Bonjour"
    r, s = signer(message, d, nombre_aleatoire())

    assert verifier(message, (r, s), Q), "une signature correcte doit être acceptée"
    assert not verifier(message, (r, (s + 1) % N), Q), "s modifié : doit être rejeté"
    assert not verifier("Bonjour!", (r, s), Q), "message modifié : doit être rejeté"
    assert not verifier(message, (r, s), generer_cles()[1]), "autre clé publique : doit être rejeté"
    print("OK  signature valide acceptée ; signature, message ou clé modifiés rejetés")
