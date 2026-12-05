# Courbe elliptique secp256k1 (celle de Bitcoin)
# ==============================================
#
# Équation : y² = x³ + 7  dans F_p (tous les calculs se font modulo p).
# Un point est un tuple (x, y) ; le point à l'infini (l'élément neutre) est None.
#
# Ce fichier ne contient que l'arithmétique de la courbe :
#   - addition de deux points
#   - doublement d'un point
#   - multiplication scalaire k·P (méthode « double-and-add »)
#
# Utilisation (vérifie l'arithmétique) :
#     python courbe.py


# Paramètres standard de secp256k1
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F   # corps F_p
A = 0
B = 7
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)  # point générateur
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141   # ordre de G : N·G = infini

INFINI = None


def est_sur_courbe(point):
    """Vérifie y² = x³ + a·x + b (mod p). Le point à l'infini est toujours sur la courbe."""
    if point is INFINI:
        return True
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def doublement(point):
    """
    Calcule 2·point avec la tangente :
      pente = (3·x² + a) / (2·y)
      x3 = pente² − 2·x
      y3 = pente·(x − x3) − y
    """
    if point is INFINI:
        return INFINI
    x, y = point
    if y == 0:                      # tangente verticale : 2·point = infini
        return INFINI
    pente = (3 * x * x + A) * pow(2 * y, -1, P) % P
    x3 = (pente * pente - 2 * x) % P
    y3 = (pente * (x - x3) - y) % P
    return (x3, y3)


def addition(point1, point2):
    """
    Calcule point1 + point2 avec la droite qui passe par les deux points :
      pente = (y2 − y1) / (x2 − x1)
      x3 = pente² − x1 − x2
      y3 = pente·(x1 − x3) − y1
    La division est une multiplication par l'inverse modulo p : pow(v, -1, P).
    """
    if point1 is INFINI:
        return point2
    if point2 is INFINI:
        return point1
    x1, y1 = point1
    x2, y2 = point2
    if x1 == x2:
        if y1 == y2:
            return doublement(point1)   # même point : on prend la tangente
        return INFINI                   # point + (−point) = infini
    pente = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (pente * pente - x1 - x2) % P
    y3 = (pente * (x1 - x3) - y1) % P
    return (x3, y3)


def multiplication(k, point):
    """
    Calcule k·point = point + point + ... (k fois) par « double-and-add » :
    on parcourt les bits de k du plus faible au plus fort ;
    à chaque bit on double le point, et si le bit vaut 1 on l'ajoute au résultat.
    Environ 256 doublements au lieu de k additions.
    """
    resultat = INFINI
    while k > 0:
        if k & 1:
            resultat = addition(resultat, point)
        point = doublement(point)
        k >>= 1
    return resultat


if __name__ == "__main__":
    assert est_sur_courbe(G)
    assert multiplication(2, G) == addition(G, G) == doublement(G)
    # Valeur connue de 2·G (vecteur de test secp256k1)
    assert multiplication(2, G)[0] == 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
    assert est_sur_courbe(multiplication(123456789, G))
    assert multiplication(N, G) is INFINI          # N est l'ordre de G
    assert multiplication(N - 1, G) == (G[0], P - G[1])   # (N−1)·G = −G
    print("OK  arithmétique de secp256k1 vérifiée (G sur la courbe, 2·G connu, N·G = infini)")
